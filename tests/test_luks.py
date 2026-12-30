import os
import tempfile
import unittest
from pathlib import Path

from admind import audit
from admind.luks import LuksError, LuksTool
from admind.provision.fedora import FedoraAdapter
from tests.test_provision import FakeSystem


class LuksToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.system = FakeSystem(self.root)
        self.adapter = FedoraAdapter(root=str(self.root), runner=self.system, euid=0)
        self.audit_path = str(self.root / "var" / "audit.jsonl")
        self.tool = LuksTool(self.adapter, audit_path=self.audit_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_list(self):
        info = self.tool.list()
        self.assertEqual(info["device"], "/dev/nvme0n1p3")
        self.assertEqual(info["slots"], ["0", "1"])
        self.assertEqual(info["tokens"], [{"type": "luks2", "keyslots": ["0"]}])

    def test_enroll(self):
        new = self.tool.enroll(label="spare")
        self.assertEqual(new, ["2"])
        self.assertEqual(self.system.fido2_enrollments, 1)
        events = audit.read(self.audit_path)
        self.assertEqual(events[-1]["event"], "key.luks_enroll")
        self.assertEqual(events[-1]["slots"], ["2"])

    def test_unlock_key_file_is_passed_and_removed(self):
        new = self.tool.enroll(label="unlock-test", unlock_key=b"existing-passphrase")
        self.assertEqual(new, ["2"])
        call = [c[0] for c in self.system.calls if c[0][0] == "systemd-cryptenroll"][-1]
        unlock = [a for a in call if a.startswith("--unlock-key-file=")][0].split("=", 1)[1]
        self.assertFalse(os.path.exists(unlock))

    def test_wipe_slot_and_last_slot_guard(self):
        remaining = self.tool.wipe_slot("0")
        self.assertEqual(remaining, ["1"])
        with self.assertRaises(LuksError):
            self.tool.wipe_slot("99")
        with self.assertRaises(LuksError) as ctx:
            self.tool.wipe_slot("1")
        self.assertIn("last LUKS keyslot", str(ctx.exception))
        self.assertEqual(self.system.slots, {"1": {"type": "luks2"}})
        remaining = self.tool.wipe_slot("1", force=True)
        self.assertEqual(remaining, [])
        events = [e for e in audit.read(self.audit_path) if e["event"] == "key.luks_wipe"]
        self.assertEqual([e["slot"] for e in events], ["0", "1"])

    def test_recovery_key(self):
        key = self.tool.recovery()
        self.assertEqual(key, self.system.recovery_key)
        self.assertEqual(sorted(self.system.slots), ["0", "1", "2"])
        events = [e for e in audit.read(self.audit_path) if e["event"] == "key.recovery_added"]
        self.assertEqual(events[-1]["slots"], ["2"])


if __name__ == "__main__":
    unittest.main()
