import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

from tests.test_provision import ProvisionTestBase, FakeConsole
from tests.test_recover import FakeBackend


class CliTests(ProvisionTestBase):
    def _call(self, module_main, argv, *, inputs=None, secrets=None, allow_non_root=True, **patch_targets):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("builtins.input", side_effect=list(inputs or [])), \
                mock.patch("getpass.getpass", side_effect=list(secrets or [])):
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    code = module_main(argv, allow_non_root=allow_non_root) if allow_non_root is not None else module_main(argv)
                except SystemExit as exc:
                    code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_doctor_main_offline(self):
        self._apply()
        from admind import doctor
        with mock.patch("admind.doctor.FedoraAdapter", return_value=self.adapter):
            code, out, err = self._call(
                doctor.main,
                ["--root", str(self.root), "--offline", "--device", "/dev/nvme0n1p3",
                 "--secure-boot", "enabled", "--json"],
            )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["ok"])
        os.chmod(self.root / "usr/bin/su", 0o4755)
        with mock.patch("admind.doctor.FedoraAdapter", return_value=self.adapter):
            code, out, err = self._call(
                doctor.main,
                ["--root", str(self.root), "--offline", "--device", "/dev/nvme0n1p3",
                 "--secure-boot", "enabled"],
            )
        self.assertEqual(code, 1)
        self.assertIn("ISSUE: setuid remains", out)

    def test_doctor_main_offline_requires_device(self):
        from admind import doctor
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stderr(io.StringIO()):
                doctor.main(["--offline"], allow_non_root=True)
        self.assertEqual(ctx.exception.code, 2)

    def test_recover_main_list_revoke_wipe(self):
        from admind import lifecycle, recover
        from admind.fake_backend import SoftAuthenticator
        key = SoftAuthenticator.generate()
        lifecycle.enroll_key(
            self.adapter.registry(), credential_id=key.credential_id,
            public_key=key.public_key, label="existing",
            audit_path=str(self.adapter.audit_path()),
        )
        with mock.patch("admind.recover.FedoraAdapter", return_value=self.adapter):
            code, out, err = self._call(
                recover.main, ["--root", str(self.root), "--device", "/dev/nvme0n1p3", "list"],
            )
            self.assertEqual(code, 0, err)
            info = json.loads(out)
            self.assertEqual(info["credentials"][0]["label"], "existing")
            self.assertEqual(info["luks_slots"], ["0", "1"])
            backend = FakeBackend()
            with mock.patch("admind.fido2_backend.Fido2Authenticator", return_value=backend):
                code, out, err = self._call(
                    recover.main,
                    ["--root", str(self.root), "--device", "/dev/nvme0n1p3", "enroll", "--label", "new"],
                )
            self.assertEqual(code, 0, err)
            self.assertIn("Enrolled key 'new'", out)
            self.assertEqual(sorted(self.system.slots), ["0", "1", "2"])
            new_id = backend.key.credential_id
            code, out, err = self._call(
                recover.main,
                ["--root", str(self.root), "--device", "/dev/nvme0n1p3", "revoke", new_id],
            )
            self.assertEqual(code, 0, err)
            self.assertIn("Revoked broker credential", out)
            code, out, err = self._call(
                recover.main, ["--root", str(self.root), "--device", "/dev/nvme0n1p3", "wipe-slot", "2"],
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(sorted(self.system.slots), ["0", "1"])

    def test_luks_main_list_and_enroll(self):
        from admind import luks
        with mock.patch("admind.luks.FedoraAdapter", return_value=self.adapter):
            code, out, err = self._call(luks.main, ["--audit", str(self.adapter.audit_path()), "list"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["slots"], ["0", "1"])
            code, out, err = self._call(
                luks.main, ["--audit", str(self.adapter.audit_path()), "enroll", "--no-prompt"],
            )
            self.assertEqual(code, 0, err)
            self.assertIn("Enrolled LUKS keyslot", out)

    def test_provision_main_full_cycle(self):
        from admind.provision import __main__ as provision_main
        # Apply through the CLI: APPLY confirmation, recovery confirmation, WIPE, GRUB password.
        with mock.patch("admind.provision.__main__.FedoraAdapter", return_value=self.adapter), \
                mock.patch.object(self.adapter, "enroll_broker_key", side_effect=self._enroll):
            code, out, err = self._call(
                provision_main.main, ["apply", "--user", "alice", "--keys", "1"],
                inputs=["APPLY", self.system.recovery_key, "WIPE"],
                secrets=["luks-pass", "grub-secret", "grub-secret"],
                allow_non_root=None,
            )
        self.assertEqual(code, 0, err)
        self.assertIn("Provisioning committed", out)
        self.assertTrue(self.adapter.state_exists())
        with mock.patch("admind.provision.__main__.FedoraAdapter", return_value=self.adapter):
            code, out, err = self._call(
                provision_main.main, ["plan", "--user", "alice"], allow_non_root=None,
            )
            self.assertEqual(code, 0)
            self.assertIn("Provisioning state already exists", out)
            code, out, err = self._call(
                provision_main.main, ["upgrade"], inputs=["wrong"], allow_non_root=None,
            )
            self.assertEqual(code, 1)
            self.assertIn("Aborted", out)
            code, out, err = self._call(
                provision_main.main, ["upgrade"], inputs=["UPGRADE"], allow_non_root=None,
            )
            self.assertEqual(code, 0, err)
            self.assertIn("Upgrade committed", out)
            code, out, err = self._call(
                provision_main.main, ["uninstall"], inputs=["UNINSTALL"], allow_non_root=None,
            )
            self.assertEqual(code, 0, err)
            self.assertIn("Uninstalled admind", out)
        self.assertFalse(self.adapter.state_exists())
        self.assertEqual(sorted(self.system.slots), ["2", "3"])

    def test_provision_main_restore_without_state(self):
        from admind.provision import __main__ as provision_main
        with mock.patch("admind.provision.__main__.FedoraAdapter", return_value=self.adapter):
            code, out, err = self._call(provision_main.main, ["restore"], allow_non_root=None)
        self.assertEqual(code, 1)
        self.assertIn("no provisioning state", err)

    def test_hardware_smoke_script_help(self):
        import subprocess
        script = os.path.join(os.path.dirname(os.path.dirname(__file__)), "scripts", "hardware-smoke.py")
        result = subprocess.run([sys.executable, script, "--help"], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0)
        self.assertIn("hardware release gates", result.stdout)

    def test_env_root_bypasses_ignored(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        from admind import doctor, luks, recover
        env = {name: "1" for name in (
            "ADMIND_DOCTOR_ALLOW_NON_ROOT", "ADMIND_LUKS_ALLOW_NON_ROOT",
            "ADMIND_RECOVER_ALLOW_NON_ROOT",
        )}
        with mock.patch.dict(os.environ, env):
            for module, argv in ((doctor, ["--help"]), (luks, ["--help"]), (recover, ["--help"])):
                # --help exits before the root check; exercise a real subcommand instead.
                pass
            for module, argv in ((doctor, []), (luks, ["list"]), (recover, ["list"])):
                with self.assertRaises(SystemExit) as ctx:
                    with redirect_stderr(io.StringIO()):
                        module.main(argv)
                self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
