import tempfile
import unittest
from pathlib import Path

from admind import audit, lifecycle
from admind.fake_backend import SoftAuthenticator
from admind.provision.fedora import FedoraAdapter
from admind.recover import RecoveryError, RecoveryTool
from tests.test_provision import FakeSystem


class FakeBackend:
    def __init__(self, key=None):
        self.key = key or SoftAuthenticator.generate()
        self.calls = []

    def enroll(self, label, exclude_ids=()):
        self.calls.append((label, list(exclude_ids)))
        return {"credential_id": self.key.credential_id, "public_key": self.key.public_key}


class RecoveryToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.system = FakeSystem(self.root)
        self.adapter = FedoraAdapter(root=str(self.root), runner=self.system, euid=0)
        self.existing = SoftAuthenticator.generate()
        lifecycle.enroll_key(
            self.adapter.registry(), credential_id=self.existing.credential_id,
            public_key=self.existing.public_key, label="existing key",
            audit_path=str(self.adapter.audit_path()),
        )
        self.backend = FakeBackend()
        self.tool = RecoveryTool(self.adapter, device="/dev/nvme0n1p3",
                                 backend_factory=lambda: self.backend)

    def tearDown(self):
        self.tmp.cleanup()

    def test_list(self):
        info = self.tool.list()
        self.assertEqual(info["credentials"][0]["label"], "existing key")
        self.assertEqual(info["device"], "/dev/nvme0n1p3")
        self.assertEqual(info["luks_slots"], ["0", "1"])
        no_device = RecoveryTool(self.adapter).list()
        self.assertNotIn("luks_slots", no_device)

    def test_enroll_adds_registry_and_luks(self):
        result = self.tool.enroll("new key")
        self.assertEqual(result["luks_slots"], ["2"])
        self.assertEqual(self.backend.calls, [("new key", [self.existing.credential_id])])
        active = self.adapter.registry().active()
        self.assertEqual(sorted(e["label"] for e in active), ["existing key", "new key"])
        events = [e["event"] for e in audit.read(str(self.adapter.audit_path()))]
        self.assertIn("key.enroll", events)
        self.assertIn("recovery.enroll", events)
        self.assertEqual(sorted(self.system.slots), ["0", "1", "2"])

    def test_enroll_cleans_up_registry_when_luks_enrollment_fails(self):
        self.system.fail_fido2_enroll = True
        with self.assertRaises(Exception):
            self.tool.enroll("new key")
        active = self.adapter.registry().active()
        self.assertEqual([e["label"] for e in active], ["existing key"])
        self.assertEqual(sorted(self.system.slots), ["0", "1"])
        events = [e["event"] for e in audit.read(str(self.adapter.audit_path()))]
        self.assertIn("recovery.rollback", events)
        self.system.fail_fido2_enroll = False
        result = self.tool.enroll("new key")
        self.assertEqual(result["luks_slots"], ["2"])

    def test_enroll_passes_unlock_key_to_luks(self):
        tool = RecoveryTool(self.adapter, device="/dev/nvme0n1p3",
                            backend_factory=lambda: self.backend, unlock_key=b"recovery-pass")
        result = tool.enroll("unlocked key")
        self.assertEqual(result["luks_slots"], ["2"])
        calls = [c[0] for c in self.system.calls if c[0][0] == "systemd-cryptenroll"]
        self.assertTrue(any("--unlock-key-file=" in a for a in calls[-1]), calls[-1])

    def test_enroll_registry_only(self):
        tool = RecoveryTool(self.adapter, device=None, backend_factory=lambda: self.backend)
        result = tool.enroll("new key")
        self.assertEqual(result["luks_slots"], [])
        self.assertEqual(sorted(self.system.slots), ["0", "1"])

    def test_revoke(self):
        entry = self.tool.revoke(self.existing.credential_id)
        self.assertEqual(entry["label"], "existing key")
        self.assertEqual(self.adapter.registry().active(), [])
        events = [e["event"] for e in audit.read(str(self.adapter.audit_path()))]
        self.assertIn("recovery.revoke", events)
        with self.assertRaises(Exception):
            self.tool.revoke("missing")

    def test_wipe_slot_guards(self):
        no_device = RecoveryTool(self.adapter)
        with self.assertRaises(RecoveryError):
            no_device.wipe_slot("0")
        with self.assertRaises(RecoveryError):
            self.tool.wipe_slot("99")
        self.assertEqual(self.tool.wipe_slot("0"), ["1"])
        with self.assertRaises(RecoveryError) as ctx:
            self.tool.wipe_slot("1")
        self.assertIn("last LUKS keyslot", str(ctx.exception))
        self.assertEqual(self.tool.wipe_slot("1", force=True), [])
        events = [e["event"] for e in audit.read(str(self.adapter.audit_path()))]
        self.assertIn("recovery.wipe_slot", events)


if __name__ == "__main__":
    unittest.main()
