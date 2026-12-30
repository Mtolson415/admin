import os
import stat
import unittest

from admind.doctor import Doctor, token_keyslots
from tests.test_provision import ProvisionTestBase


class DoctorTests(ProvisionTestBase):
    def setUp(self):
        super().setUp()
        self._apply()
        self.doctor = Doctor(self.adapter, offline=True, device="/dev/nvme0n1p3", secure_boot=True)

    def test_clean_after_provisioning(self):
        result = self.doctor.check()
        self.assertEqual(result["issues"], [])
        self.assertTrue(result["ok"])
        self.assertEqual(result["user"], "alice")

    def test_live_service_and_socket_checks(self):
        live = Doctor(self.adapter, offline=False)
        result = live.check()
        self.assertTrue(any("socket" in issue for issue in result["issues"]), result)
        sock = self.root / "run" / "admind" / "sock"
        sock.parent.mkdir(parents=True, exist_ok=True)
        sock.write_text("")
        os.chmod(sock, 0o600)
        result = Doctor(self.adapter, offline=False).check()
        self.assertEqual(result["issues"], [])
        os.chmod(sock, 0o666)
        result = Doctor(self.adapter, offline=False).check()
        self.assertTrue(any("socket mode" in issue for issue in result["issues"]))
        self.system.broker_active = False
        result = Doctor(self.adapter, offline=False).check()
        self.assertTrue(any("not active" in issue for issue in result["issues"]))

    def test_detects_group_drift(self):
        path = self.root / "etc" / "group"
        lines = path.read_text().splitlines()
        for i, line in enumerate(lines):
            if line.startswith("wheel:"):
                lines[i] = "wheel:x:10:alice"
        path.write_text("\n".join(lines) + "\n")
        result = self.doctor.check()
        self.assertFalse(result["ok"])
        self.assertTrue(any("admin-equivalent group wheel" in issue for issue in result["issues"]))

    def test_detects_setuid_root_nopasswd_sudoers_ssh(self):
        os.chmod(self.root / "usr/bin/su", 0o4755)
        self.system.root_locked = False
        self._write("/etc/sudoers.d/bad", "alice ALL=(ALL) NOPASSWD: ALL\n")
        (self.root / "etc/ssh/sshd_config.d/00-admind.conf").unlink()
        result = self.doctor.check()
        joined = "\n".join(result["issues"])
        self.assertIn("setuid remains on /usr/bin/su", joined)
        self.assertIn("root password is not locked", joined)
        self.assertIn("NOPASSWD", joined)
        self.assertIn("sshd PermitRootLogin no", joined)

    def test_detects_file_permission_drift(self):
        os.chmod(self.root / "etc/admind/credentials.json", 0o644)
        os.chmod(self.root / "etc/admind/config.json", 0o644)
        result = self.doctor.check()
        joined = "\n".join(result["issues"])
        self.assertIn("credentials.json has mode 644", joined)
        self.assertIn("config.json has mode 644", joined)

    def test_detects_luks_bypasses(self):
        self.system.slots["9"] = {"type": "luks2"}
        result = self.doctor.check()
        self.assertTrue(any("keyslot 9 is not bound" in issue for issue in result["issues"]), result)
        self.system.tokens["9"] = {"type": "systemd-tpm2", "keyslots": ["9"]}
        result = self.doctor.check()
        self.assertTrue(any("systemd-tpm2" in issue for issue in result["issues"]), result)

    def test_detects_debug_shell_and_secureboot_and_swap(self):
        self.system.debug_masked = False
        result = self.doctor.check()
        self.assertTrue(result["ok"])
        self.assertTrue(any("debug-shell" in warning for warning in result["warnings"]))
        self._write("/etc/fstab", "/dev/sda2 none swap defaults 0 0\n")
        result = self.doctor.check()
        self.assertIn("unencrypted swap", "\n".join(result["issues"]))
        self._write("/etc/fstab", "/dev/mapper/swap none swap defaults 0 0\n")
        self._write("/etc/crypttab", "swap /dev/sda2 - discard\n")
        result = self.doctor.check()
        self.assertEqual(result["issues"], [])
        disabled = Doctor(self.adapter, offline=True, device="/dev/nvme0n1p3", secure_boot=False)
        self.assertIn("Secure Boot", "\n".join(disabled.check()["issues"]))
        from unittest import mock
        with mock.patch.object(self.adapter, "host_secure_boot_state", return_value=None):
            enabled_live = Doctor(self.adapter, offline=True, device="/dev/nvme0n1p3")
            result = enabled_live.check()
        self.assertTrue(any("could not be determined offline" in w for w in result["warnings"]), result)
        with mock.patch.object(self.adapter, "host_secure_boot_state", return_value=False):
            result = Doctor(self.adapter, offline=True, device="/dev/nvme0n1p3").check()
        self.assertIn("Secure Boot is not enabled", "\n".join(result["issues"]))
        self._write("/etc/default/grub", 'GRUB_CMDLINE_LINUX="resume=/dev/mapper/swap"\n')
        self.assertIn("hibernation", "\n".join(self.doctor.check()["issues"]))

    def test_detects_grub_and_missing_files(self):
        (self.root / "boot/grub2/user.cfg").unlink()
        (self.root / "usr/local/bin/admin").unlink()
        result = self.doctor.check()
        joined = "\n".join(result["issues"])
        self.assertIn("GRUB password file", joined)
        self.assertIn("missing file:", joined)
        self.assertIn("usr/local/bin/admin", joined)

    def test_token_keyslots(self):
        self.assertEqual(token_keyslots({"keyslots": ["0", "1"]}), {"0", "1"})
        self.assertEqual(token_keyslots({"keyslot": 2}), {"2"})
        self.assertEqual(token_keyslots({}), set())


if __name__ == "__main__":
    unittest.main()
