import json
import unittest
from pathlib import Path

from admind.provision.base import (
    PHASE_COMMITTED,
    PHASE_IN_PROGRESS,
    PHASE_WIPING_OLD_SLOTS,
    ProvisionError,
    Provisioner,
    Transaction,
)
from tests.test_provision import ProvisionTestBase


class RecoveryTestBase(ProvisionTestBase):
    def _manifest_path(self):
        return self.root / "var/lib/admind/provision/manifest.json"

    def _manifest(self):
        return json.loads(self._manifest_path().read_text())

    def _snapshot(self):
        manifest = self._manifest_path()
        return {
            "manifest": manifest.read_bytes() if manifest.exists() else None,
            "slots": sorted(self.system.slots),
            "tokens": json.dumps(self.system.tokens, sort_keys=True),
            "config_exists": (self.root / "etc/admind/config.json").exists(),
            "state_exists": self.adapter.state_exists(),
        }

    def _partial_transaction(self):
        state = self.adapter.init_state("alice")
        txn = Transaction(self.adapter, state, "alice")
        txn.save()
        return state, txn


class IrreversiblePhaseTests(RecoveryTestBase):
    def test_wipe_failure_persists_wiping_phase_and_restore_refuses(self):
        self.system.fail_wipe = {"1"}
        with self.assertRaises(ProvisionError) as ctx:
            self._apply()
        self.assertIn("while removing old LUKS keyslots", str(ctx.exception))

        manifest = self._manifest()
        self.assertEqual(manifest["phase"], PHASE_WIPING_OLD_SLOTS)
        self.assertEqual(manifest["luks_old_slots_pending"], ["0", "1"])
        self.assertEqual(sorted(self.system.slots), ["1", "2", "3"])
        before = self._snapshot()

        with self.assertRaises(ProvisionError) as restore_ctx:
            Provisioner(self.adapter).restore()
        self.assertIn("wiping-old-slots", str(restore_ctx.exception))
        self.assertEqual(self._snapshot(), before)
        self.assertTrue((self.root / "etc/admind/config.json").exists())

    def test_failed_persistence_before_wipe_halts_apply_and_restore_is_safe(self):
        original_write = self.adapter.write_raw

        def fail_wiping_manifest(path, data, mode=0o644):
            if (
                Path(path).name == "manifest.json"
                and b'"phase": "wiping-old-slots"' in data
            ):
                raise OSError("simulated persistence failure")
            return original_write(path, data, mode)

        self.adapter.write_raw = fail_wiping_manifest
        with self.assertRaises(ProvisionError) as ctx:
            self._apply()
        self.assertIn("no rollback was attempted", str(ctx.exception))
        # The failed phase write happened before old-slot removal, so both old
        # slots and all new slots are still present and the old passphrase works.
        self.assertEqual(sorted(self.system.slots), ["0", "1", "2", "3"])
        self.assertEqual(self._manifest()["phase"], PHASE_IN_PROGRESS)

        self.adapter.write_raw = original_write
        Provisioner(self.adapter).restore()
        self.assertEqual(sorted(self.system.slots), ["0", "1"])
        self.assertFalse((self.root / "etc/admind/config.json").exists())
        self.assertFalse(self.adapter.state_exists())

        before = self._snapshot()
        with self.assertRaises(ProvisionError) as second:
            Provisioner(self.adapter).restore()
        self.assertIn("no provisioning state", str(second.exception))
        self.assertEqual(self._snapshot(), before)

    def test_failed_commit_persistence_keeps_new_slots_and_refuses_restore(self):
        original_write = self.adapter.write_raw

        def fail_commit_manifest(path, data, mode=0o644):
            if (
                Path(path).name == "manifest.json"
                and b'"phase": "committed"' in data
            ):
                raise OSError("simulated commit persistence failure")
            return original_write(path, data, mode)

        self.adapter.write_raw = fail_commit_manifest
        with self.assertRaises(ProvisionError) as ctx:
            self._apply()
        self.assertIn("no rollback was attempted", str(ctx.exception))
        self.assertEqual(sorted(self.system.slots), ["2", "3"])
        manifest = self._manifest()
        self.assertEqual(manifest["phase"], PHASE_WIPING_OLD_SLOTS)
        self.assertEqual(manifest["luks_old_slots_pending"], ["0", "1"])
        before = self._snapshot()

        self.adapter.write_raw = original_write
        with self.assertRaises(ProvisionError) as restore_ctx:
            Provisioner(self.adapter).restore()
        self.assertIn("wiping-old-slots", str(restore_ctx.exception))
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(sorted(self.system.slots), ["2", "3"])

    def test_phase_transitions_are_validated_and_persisted(self):
        _, txn = self._partial_transaction()
        self.assertEqual(self._manifest()["phase"], PHASE_IN_PROGRESS)
        with self.assertRaises(ProvisionError):
            txn.set_phase("unknown")
        txn.set_phase(PHASE_COMMITTED)
        self.assertEqual(self._manifest()["phase"], PHASE_COMMITTED)
        with self.assertRaises(ProvisionError):
            txn.set_phase(PHASE_IN_PROGRESS)
        self.assertEqual(self._manifest()["phase"], PHASE_COMMITTED)


class UnreadableStateTests(RecoveryTestBase):
    def test_unreadable_or_invalid_manifest_stops_restore_without_changes(self):
        state, txn = self._partial_transaction()
        target = self.root / "etc/example.conf"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("original\n")
        txn.write_file(target, "changed\n", 0o600)
        manifest_path = state / "manifest.json"
        valid = json.loads(manifest_path.read_text())
        corrupt = [
            "{not json",
            json.dumps({**valid, "phase": "mystery"}),
            json.dumps({k: v for k, v in valid.items() if k != "phase"}),
            json.dumps({**valid, "version": 999}),
            json.dumps({**valid, "ops": "not-a-list"}),
            json.dumps({**valid, "luks_slots": [1, 2]}),
        ]
        for payload in corrupt:
            with self.subTest(payload=payload):
                manifest_path.write_text(payload, encoding="utf-8")
                before = self._snapshot()
                with self.assertRaises(ProvisionError):
                    Provisioner(self.adapter).restore()
                self.assertEqual(self._snapshot(), before)
                self.assertEqual(target.read_text(), "changed\n")

    def test_missing_backup_halts_before_any_undo(self):
        state, txn = self._partial_transaction()
        target = self.root / "etc/example.conf"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("original\n")
        txn.write_file(target, "changed\n", 0o600)
        manifest = self._manifest()
        op = [item for item in manifest["ops"] if item.get("path") == str(target)][0]
        (state / "backups" / op["backup"]).unlink()

        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(self.adapter).restore()
        self.assertIn("backup is missing", str(ctx.exception))
        self.assertEqual(target.read_text(), "changed\n")
        self.assertTrue(self.adapter.state_exists())

    def test_restore_refuses_when_no_preexisting_unlock_slot_remains(self):
        _, txn = self._partial_transaction()
        target = self.root / "etc/example.conf"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("original\n")
        txn.write_file(target, "changed\n", 0o600)
        # Simulate every existing slot being one this transaction added.
        txn.record_luks_slot("/dev/nvme0n1p3", ["0", "1"])

        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(self.adapter).restore()
        self.assertIn("no pre-existing LUKS keyslot", str(ctx.exception))
        self.assertEqual(target.read_text(), "changed\n")
        self.assertEqual(sorted(self.system.slots), ["0", "1"])
        self.assertTrue(self.adapter.state_exists())

    def test_restore_retry_after_partial_failure_is_idempotent(self):
        state, txn = self._partial_transaction()
        target = self.root / "etc/example.conf"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("original\n")
        txn.write_file(target, "changed\n", 0o600)

        original_remove = self.adapter.remove_tree

        def fail_remove(path):
            raise OSError("busy")

        self.adapter.remove_tree = fail_remove
        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(self.adapter).restore()
        self.assertIn("state could not be removed", str(ctx.exception))
        # The undo completed but state removal failed: files are restored and
        # the manifest is retained for a safe retry.
        self.assertEqual(target.read_text(), "original\n")
        self.assertTrue((state / "manifest.json").exists())

        self.adapter.remove_tree = original_remove
        Provisioner(self.adapter).restore()
        self.assertFalse(self.adapter.state_exists())
        before = self._snapshot()
        with self.assertRaises(ProvisionError):
            Provisioner(self.adapter).restore()
        self.assertEqual(self._snapshot(), before)


if __name__ == "__main__":
    unittest.main()
