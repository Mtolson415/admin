import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from admind import audit, keys
from admind.fake_backend import SoftAuthenticator
from admind.provision.base import ProvisionError, Provisioner, Transaction, rollback
from admind.provision.fedora import FedoraAdapter


def default_lsblk():
    return {"blockdevices": [{
        "name": "/dev/nvme0n1", "kname": "/dev/nvme0n1", "type": "disk", "fstype": None,
        "mountpoints": [None],
        "children": [{
            "name": "/dev/nvme0n1p3", "kname": "/dev/nvme0n1p3", "type": "part",
            "fstype": "crypto_LUKS", "mountpoints": [None],
            "children": [{
                "name": "/dev/mapper/luks-1234", "kname": "dm-0", "type": "crypt",
                "fstype": "btrfs", "mountpoints": ["/"],
            }],
        }],
    }]}


class Result:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeSystem:
    """In-memory stand-in for privileged Fedora commands, rooted in a temp dir."""

    def __init__(self, root):
        self.root = Path(root)
        self.calls = []
        self.root_status = "P"
        self.selinux_mismatches = []
        self.restorecon_calls = []
        self.slots = {"0": {"type": "luks2"}, "1": {"type": "luks2"}}
        self.tokens = {"0": {"type": "luks2", "keyslots": ["0"]}}
        self.next_slot = 2
        self.recovery_key = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF"
        self.fido2_enrollments = 0
        self.fail_fido2_enroll = False
        self.wiped = []
        self.fail_wipe = set()
        self.broker_active = False
        self.debug_masked = False
        self.sshd_reloads = 0
        self.self_tests = []
        self.uid = 1000
        self.fail_self_test = False
        self.fail_grub = False
        self.grub_password_input = None
        self.broker_restarts = 0
        self.fail_broker_restart = False
        self.lsblk_data = default_lsblk()

    @property
    def root_locked(self):
        return self.root_status in ("L", "LK")

    @root_locked.setter
    def root_locked(self, value):
        self.root_status = "L" if value else "P"

    def _p(self, path):
        return self.root / str(path).lstrip("/")

    def _ok(self, argv, check, code=0, out="", err=""):
        if check and code != 0:
            raise ProvisionError(f"command failed ({code}): {' '.join(argv)}: {err.strip()}")
        return Result(code, out, err)

    def __call__(self, argv, *, check=True, input_text=None, live=False, as_user=None, timeout=None):
        argv = [str(a) for a in argv]
        self.calls.append((argv, as_user, input_text))
        cmd, args = argv[0], argv[1:]
        if as_user is not None:
            self.self_tests.append((as_user, argv, live))
            if self.fail_self_test:
                return self._ok(["runuser"], check, code=1, err="touch failed")
            return self._ok(["runuser"], check, out=f"{self.uid}\n")
        if cmd == "lsblk":
            return self._ok(argv, check, out=json.dumps(self.lsblk_data))
        if cmd == "restorecon":
            self.restorecon_calls.append(argv)
            if "-n" in args:
                return self._ok(argv, check, out="\n".join(self.selinux_mismatches) + ("\n" if self.selinux_mismatches else ""))
            return self._ok(argv, check)
        if cmd == "cryptsetup":
            if args[0] == "isLuks":
                return self._ok(argv, check)
            if args[0] == "luksDump":
                payload = {"keyslots": {k: {"type": "luks2"} for k in self.slots},
                           "tokens": self.tokens}
                return self._ok(argv, check, out=json.dumps(payload))
            if args[0] == "open":
                if input_text is not None and input_text.strip() == self.recovery_key:
                    return self._ok(argv, check)
                return self._ok(argv, check, code=2, err="No key available with this passphrase.")
        if cmd == "systemd-cryptenroll":
            if "--fido2-device=auto" in args and self.fail_fido2_enroll:
                return self._ok(argv, check, code=1, err="enrollment failed")
            if "--fido2-device=auto" in args:
                self.slots[str(self.next_slot)] = {"type": "systemd-fido2"}
                self.tokens[str(self.next_slot)] = {"type": "systemd-fido2", "keyslots": [str(self.next_slot)]}
                self.next_slot += 1
                self.fido2_enrollments += 1
                return self._ok(argv, check, out="touch confirmed\n")
            if "--recovery-key" in args:
                self.slots[str(self.next_slot)] = {"type": "systemd-recovery"}
                self.tokens[str(self.next_slot)] = {"type": "systemd-recovery", "keyslots": [str(self.next_slot)]}
                self.next_slot += 1
                return self._ok(argv, check, out=f"To unlock: {self.recovery_key}\n")
            wipe = [a for a in args if a.startswith("--wipe-slot=")]
            if wipe:
                slot = wipe[0].split("=", 1)[1]
                if slot in self.fail_wipe or slot not in self.slots:
                    return self._ok(argv, check, code=1, err="wipe failed")
                self.slots.pop(slot, None)
                self.tokens.pop(slot, None)
                self.wiped.append(slot)
                return self._ok(argv, check)
        if cmd == "passwd":
            if args == ["-S", "root"]:
                return self._ok(argv, check, out=f"root {self.root_status} 2026-01-01 0 99999 7 -1\n")
            if args == ["-l", "root"]:
                self.root_status = "L"
                return self._ok(argv, check, out="passwd: password changed.\n")
            if args == ["-u", "root"]:
                self.root_status = "P"
                return self._ok(argv, check)
            if args == ["-d", "root"]:
                self.root_status = "NP"
                return self._ok(argv, check)
        if cmd == "gpasswd":
            return self._modify_group(argv, check, args[2], args[1], add=args[0] == "-a")
        if cmd == "systemctl":
            return self._systemctl(argv, check, args)
        if cmd == "sshd":
            return self._ok(argv, check)
        if cmd == "grub2-setpassword":
            if self.fail_grub:
                return self._ok(argv, check, code=1, err="grub failure")
            self.grub_password_input = input_text
            self._p("/boot/grub2/user.cfg").write_text("GRUB2_PASSWORD=hash\n")
            return self._ok(argv, check)
        if cmd == "grub2-mkconfig":
            self._p("/boot/grub2/grub.cfg").write_text("regenerated grub config\n")
            return self._ok(argv, check)
        raise AssertionError(f"unexpected command {argv}")

    def _modify_group(self, argv, check, group, user, *, add):
        path = self._p("/etc/group")
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            parts = line.split(":")
            if parts[0] != group:
                continue
            members = [m for m in parts[3].split(",") if m]
            if add and user not in members:
                members.append(user)
            if not add and user in members:
                members.remove(user)
            parts[3] = ",".join(members)
            lines[index] = ":".join(parts)
            path.write_text("\n".join(lines) + "\n")
            return self._ok(argv, check)
        return self._ok(argv, check, code=1, err="group not found")

    def _systemctl(self, argv, check, args):
        if args == ["daemon-reload"]:
            return self._ok(argv, check)
        if args[:1] == ["is-enabled"]:
            return self._ok(argv, check, out="masked\n" if self.debug_masked else "disabled\n")
        if args[:1] == ["mask"]:
            self.debug_masked = True
            return self._ok(argv, check)
        if args[:1] == ["unmask"]:
            self.debug_masked = False
            return self._ok(argv, check)
        if args[:2] == ["is-active", "--quiet"]:
            return self._ok(argv, check, code=0 if self.broker_active else 3)
        if args[:2] == ["enable", "--now"] or args[:1] == ["enable"]:
            self.broker_active = True
            return self._ok(argv, check)
        if args[:2] == ["disable", "--now"] or args[:1] == ["disable"]:
            self.broker_active = False
            return self._ok(argv, check)
        if args[:1] == ["restart"]:
            if self.fail_broker_restart:
                return self._ok(argv, check, code=1, err="restart failed")
            self.broker_restarts += 1
            self.broker_active = True
            return self._ok(argv, check)
        if args[:1] == ["try-reload-or-restart"]:
            self.sshd_reloads += 1
            return self._ok(argv, check)
        return self._ok(argv, check)


class FakeConsole:
    def __init__(self, answers=None, secrets=None):
        self.answers = list(answers or [])
        self.secrets = list(secrets or ["luks-pass", "grub-secret", "grub-secret"])
        self.output = []

    def print(self, text=""):
        self.output.append(text)

    def prompt(self, text):
        self.output.append(text)
        if not self.answers:
            raise AssertionError("unexpected prompt: " + text)
        return self.answers.pop(0)

    def secret(self, text):
        self.output.append(text)
        return self.secrets.pop(0)


class ProvisionTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.system = FakeSystem(self.root)
        self._seed_files()
        self.adapter = FedoraAdapter(
            root=str(self.root), runner=self.system, euid=0,
            which=lambda name: f"/usr/bin/{name}", fido2_available=lambda: True,
        )
        self.collected = []
        self.enroller = self._enroll

    def tearDown(self):
        self.tmp.cleanup()

    def _enroll(self, label, exclude_ids):
        key = SoftAuthenticator.generate()
        self.collected.append(key)
        return {"credential_id": key.credential_id, "public_key": key.public_key}

    def _seed_files(self):
        self._write("/etc/fedora-release", "Fedora release 45\n")
        self._write("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
        self._write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n")
        self._write("/etc/group", "root:x:0:\nwheel:x:10:alice\nsudo:x:10:alice\ndocker:x:990:\n")
        self._write("/etc/sudoers", "root ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n")
        self._write("/proc/swaps", "Filename Type Size Used Priority\n/dev/mapper/luks-1234 partition 100 0 -2\n")
        self._write("/sys/power/resume", "0:0\n")
        self._write_bytes("/sys/firmware/efi/efivars/SecureBoot-abc", b"\x06\x00\x00\x00\x01")
        self._write("/boot/grub2/grub.cfg", "original grub config\n")
        self._write("/usr/sbin/sshd", "#!/bin/sh\n")
        self._write_dir("/etc/ssh/sshd_config.d")
        self._write_dir("/etc/sudoers.d")
        self._write_bin("/usr/bin/su", 0o4755)
        self._write_bin("/usr/bin/sudo", 0o4755)
        self._write_bin("/usr/bin/pkexec", 0o4755)

    def _write(self, rel, text, mode=0o644):
        path = self.root / rel.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        os.chmod(path, mode)

    def _write_bytes(self, rel, data, mode=0o644):
        path = self.root / rel.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)

    def _write_dir(self, rel):
        (self.root / rel.lstrip("/")).mkdir(parents=True, exist_ok=True)

    def _write_bin(self, rel, mode):
        self._write(rel, "#!/bin/sh\nexit 0\n", mode)

    def _mode(self, rel):
        return stat.S_IMODE(os.stat(self.root / rel.lstrip("/")).st_mode)

    def _console(self, answers=None, secrets=None):
        return FakeConsole(answers=answers, secrets=secrets)

    def _plan(self):
        return Provisioner(self.adapter).plan("alice", key_count=1)

    def _apply(self, *, keys_count=1, console=None, enroller=None):
        console = console or self._console(
            answers=[self.system.recovery_key, "WIPE"],
        )
        return Provisioner(self.adapter, console=console).apply(
            "alice", key_count=keys_count, enroller=enroller or self.enroller,
        )


class PreflightTests(ProvisionTestBase):
    def test_plan_lists_steps(self):
        lines = self._plan()
        joined = "\n".join(lines)
        self.assertIn("Install admind broker", joined)
        self.assertIn("sudo, wheel", joined)
        self.assertIn("/usr/bin/sudo", joined)
        self.assertIn("Existing LUKS keyslots", joined)

    def test_preflight_refuses_nopasswd(self):
        self._write("/etc/sudoers.d/cloud", "alice ALL=(ALL) NOPASSWD: ALL\n")
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("NOPASSWD", str(ctx.exception))

    def test_preflight_refuses_other_admin(self):
        self._write(
            "/etc/group",
            "root:x:0:\nwheel:x:10:alice,bob\nsudo:x:10:alice\ndocker:x:990:\n",
        )
        self._write(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
            "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
        )
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("bob in group wheel", str(ctx.exception))

    def test_preflight_refuses_uid0_account(self):
        self._write(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\n"
            "toor:x:0:0:toor:/root:/bin/bash\n"
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
        )
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("UID 0 account toor", str(ctx.exception))

    def test_preflight_refuses_polkit_and_autologin(self):
        self._write("/etc/polkit-1/rules.d/10-alice.rules",
                    'polkit.addRule(function(action, subject) { if (subject.user == "alice") { return polkit.Result.YES; } });\n')
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("polkit", str(ctx.exception))
        (self.root / "etc/polkit-1/rules.d/10-alice.rules").unlink()
        self._write("/etc/gdm/custom.conf", "[daemon]\nAutomaticLogin=root\n")
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("autologin", str(ctx.exception))

    def test_preflight_refuses_tpm_token(self):
        self.system.tokens["0"] = {"type": "systemd-tpm2"}
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("systemd-tpm2", str(ctx.exception))

    def test_preflight_refuses_secure_boot_off(self):
        self._write_bytes("/sys/firmware/efi/efivars/SecureBoot-abc", b"\x06\x00\x00\x00\x00")
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("Secure Boot", str(ctx.exception))

    def test_preflight_refuses_unencrypted_swap_and_hibernation(self):
        self._write("/proc/swaps", "Filename Type Size Used Priority\n/dev/sda2 partition 100 0 -2\n")
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("unencrypted swap", str(ctx.exception))
        self._write("/proc/swaps", "Filename Type Size Used Priority\n")
        self._write("/sys/power/resume", "8:1\n")
        with self.assertRaises(ProvisionError) as ctx:
            self._plan()
        self.assertIn("hibernation", str(ctx.exception))

    def test_preflight_refuses_bad_user_and_root(self):
        with self.assertRaises(ProvisionError):
            Provisioner(self.adapter).plan("root")
        with self.assertRaises(ProvisionError):
            Provisioner(self.adapter).plan("nobody")

    def test_preflight_requires_fedora_and_root_and_luks(self):
        (self.root / "etc/fedora-release").unlink()
        with self.assertRaises(ProvisionError):
            self._plan()
        self._write("/etc/fedora-release", "Fedora release 45\n")
        with self.assertRaises(ProvisionError):
            Provisioner(FedoraAdapter(root=str(self.root), runner=self.system, euid=1000)).plan("alice")
        self.system.lsblk_data = {"blockdevices": [{
            "name": "/dev/nvme0n1p3", "kname": "/dev/nvme0n1p3", "type": "part",
            "fstype": "ext4", "mountpoints": ["/"],
        }]}
        adapter = FedoraAdapter(
            root=str(self.root), runner=self.system, euid=0,
            which=lambda name: f"/usr/bin/{name}", fido2_available=lambda: True,
        )
        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(adapter).plan("alice")
        self.assertIn("LUKS", str(ctx.exception))


class ApplyTests(ProvisionTestBase):
    def test_apply_commits(self):
        result = self._apply(keys_count=2)
        self.assertEqual(len(result["added_slots"]), 3)
        self.assertEqual(self.system.fido2_enrollments, 2)
        self.assertEqual(len(self.system.self_tests), 2)
        self.assertTrue(self.system.root_locked)
        self.assertEqual(self._mode("/usr/bin/su") & stat.S_ISUID, 0)
        self.assertEqual(self._mode("/usr/bin/sudo") & stat.S_ISUID, 0)
        self.assertEqual(self._mode("/usr/bin/pkexec") & stat.S_ISUID, 0)
        group_text = (self.root / "etc/group").read_text()
        wheel_line = [l for l in group_text.splitlines() if l.startswith("wheel:")][0]
        self.assertNotIn("alice", wheel_line)
        self.assertTrue(self.system.debug_masked)
        self.assertTrue((self.root / "etc/ssh/sshd_config.d/00-admind.conf").exists())
        self.assertIn("PermitRootLogin no", (self.root / "etc/ssh/sshd_config.d/00-admind.conf").read_text())
        self.assertEqual((self.root / "boot/grub2/user.cfg").read_text(), "GRUB2_PASSWORD=hash\n")
        self.assertTrue(self.system.broker_active)
        self.assertEqual(sorted(self.system.slots), ["2", "3", "4"])
        self.assertEqual(sorted(self.system.wiped), ["0", "1"])
        registry = self.adapter.registry()
        active = registry.active()
        self.assertEqual(len(active), 2)
        self.assertEqual(
            sorted(e["id"] for e in active),
            sorted(k.credential_id for k in self.collected),
        )
        self.assertEqual(self._mode("/etc/admind/config.json"), 0o600)
        config = json.loads((self.root / "etc/admind/config.json").read_text())
        self.assertEqual(config["request_uid"], 1000)
        self.assertEqual(config["host_id"], "0123456789abcdef0123456789abcdef")
        self.assertEqual(self._mode("/usr/local/bin/admin"), 0o755)
        self.assertTrue((self.root / "usr/lib/admind/admind/broker.py").exists())
        self.assertTrue((self.root / "etc/systemd/system/admind.service").exists())
        self.assertTrue((self.root / "var/log/admind/audit.jsonl").exists())
        events = [e["event"] for e in audit.read(str(self.root / "var/log/admind/audit.jsonl"))]
        self.assertEqual(events.count("key.enroll"), 2)
        manifest = json.loads((self.root / "var/lib/admind/provision/manifest.json").read_text())
        self.assertEqual(manifest["phase"], "committed")
        self.assertEqual(sorted(manifest["luks_old_slots_wiped"]), ["0", "1"])
        self.assertIn("firmware administrator password", "\n".join(result["checklist"]))

    def test_apply_uses_temporary_unlock_key_file_for_luks(self):
        self._apply(keys_count=2)
        cryptenroll = [call[0] for call in self.system.calls if call[0][0] == "systemd-cryptenroll"]
        self.assertTrue(cryptenroll)
        unlock_paths = []
        for argv in cryptenroll:
            unlock = [a for a in argv if a.startswith("--unlock-key-file=")]
            self.assertEqual(len(unlock), 1, argv)
            unlock_paths.append(unlock[0].split("=", 1)[1])
            self.assertFalse(os.path.exists(unlock_paths[-1]), "temporary unlock file was not removed")
        # 2 FIDO2 enrollments + recovery + 2 old-slot wipes all used an unlock file.
        self.assertEqual(len(cryptenroll), 5)
        self.assertTrue(len(set(unlock_paths)) >= 4, unlock_paths)

    def test_apply_requires_existing_luks_passphrase(self):
        console = FakeConsole(answers=[], secrets=["", "grub-secret", "grub-secret"])
        with self.assertRaises(ProvisionError) as ctx:
            self._apply(console=console)
        self.assertIn("existing LUKS passphrase", str(ctx.exception))
        self.assertFalse(self.adapter.state_exists())
        self.assertEqual(self.system.fido2_enrollments, 0)

    def test_apply_single_key_and_aborts_when_existing_slots_not_wiped(self):
        console = self._console(answers=[self.system.recovery_key, "no"])
        with self.assertRaises(ProvisionError) as ctx:
            self._apply(console=console)
        self.assertIn("pre-existing LUKS keyslots", str(ctx.exception))
        # Rollback restored everything.
        self.assertFalse(self.system.broker_active)
        self.assertEqual(sorted(self.system.slots), ["0", "1"])
        self.assertFalse({"0", "1"} & set(self.system.wiped))
        self.assertFalse((self.root / "etc/admind/config.json").exists())
        self.assertFalse((self.root / "etc/admind/credentials.json").exists())
        self.assertFalse(self.adapter.state_exists())

    def test_recovery_confirmation_mismatch_rolls_back(self):
        console = self._console(answers=["WRONG-KEY", "WIPE"])
        with self.assertRaises(ProvisionError) as ctx:
            self._apply(console=console)
        self.assertIn("not confirmed", str(ctx.exception))
        self.assertEqual(sorted(self.system.slots), ["0", "1"])
        self.assertFalse(self.adapter.state_exists())
        self.assertFalse((self.root / "etc/admind/config.json").exists())

    def test_self_test_failure_rolls_back(self):
        self.system.fail_self_test = True
        with self.assertRaises(ProvisionError) as ctx:
            self._apply()
        self.assertIn("self-test", str(ctx.exception))
        self.assertFalse(self.system.broker_active)
        self.assertEqual(sorted(self.system.slots), ["0", "1"])
        self.assertFalse(self.adapter.state_exists())
        self.assertFalse(self.system.root_locked)
        self.assertFalse(self.system.debug_masked)
        self.assertTrue({"0", "1"} <= set(self.system.slots))
        self.assertFalse({"0", "1"} & set(self.system.wiped))
        self.assertFalse((self.root / "etc/admind/config.json").exists())

    def test_grub_failure_rolls_back_lockdown(self):
        self.system.fail_grub = True
        with self.assertRaises(ProvisionError):
            self._apply()
        self.assertFalse(self.system.root_locked)
        self.assertFalse(self.system.debug_masked)
        self.assertFalse(self.system.broker_active)
        self.assertEqual(sorted(self.system.slots), ["0", "1"])
        self.assertEqual(self._mode("/usr/bin/su"), 0o4755)
        group_text = (self.root / "etc/group").read_text()
        wheel_line = [l for l in group_text.splitlines() if l.startswith("wheel:")][0]
        self.assertIn("alice", wheel_line)
        self.assertFalse((self.root / "etc/ssh/sshd_config.d/00-admind.conf").exists())
        self.assertEqual((self.root / "boot/grub2/grub.cfg").read_text(), "original grub config\n")
        self.assertFalse((self.root / "boot/grub2/user.cfg").exists())
        self.assertFalse(self.adapter.state_exists())

    def test_old_slot_wipe_failure_is_not_rolled_back_into_lockout(self):
        self.system.fail_wipe = {"1"}
        with self.assertRaises(ProvisionError) as ctx:
            self._apply()
        self.assertIn("while removing old LUKS keyslots", str(ctx.exception))
        # New FIDO2 and recovery slots were kept so the machine stays reachable.
        self.assertTrue({"2", "3"} <= set(self.system.slots))
        self.assertIn("1", self.system.slots)
        self.assertTrue((self.root / "var/lib/admind/provision/manifest.json").exists())

    def test_apply_refuses_when_state_exists(self):
        self._apply()
        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(self.adapter, console=self._console()).apply("alice", enroller=self.enroller)
        self.assertIn("state already exists", str(ctx.exception))


class RestoreTests(ProvisionTestBase):
    def test_restore_without_state(self):
        with self.assertRaises(ProvisionError):
            Provisioner(self.adapter).restore()

    def test_manual_restore_of_in_progress_transaction(self):
        state = self.adapter.init_state("alice")
        txn = Transaction(self.adapter, state, "alice")
        txn.save()
        target = self.root / "etc/example.conf"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("original\n")
        txn.write_file(target, "changed\n", 0o600)
        txn.add_op({"kind": "rmdir", "path": str(self.root / "does-not-exist")})
        self.assertEqual(target.read_text(), "changed\n")
        Provisioner(self.adapter, console=self._console()).restore()
        self.assertEqual(target.read_text(), "original\n")
        self.assertFalse(self.adapter.state_exists())

    def test_committed_state_is_not_rolled_back(self):
        self._apply()
        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(self.adapter, console=self._console()).restore()
        self.assertIn("committed", str(ctx.exception))

    def test_rollback_requires_manifest(self):
        with self.assertRaises(ProvisionError):
            rollback(self.adapter, self.root / "nope")


class StorageAndHardeningTests(ProvisionTestBase):
    def _lvm_tree(self, home_encrypted=True):
        home = {"name": "/dev/mapper/fedora-home", "kname": "dm-1", "type": "lvm",
                "fstype": "xfs", "mountpoints": ["/home"]}
        return {"blockdevices": [{
            "name": "/dev/nvme0n1", "kname": "/dev/nvme0n1", "type": "disk", "fstype": None,
            "mountpoints": [None], "children": [{
                "name": "/dev/nvme0n1p2", "kname": "/dev/nvme0n1p2", "type": "part",
                "fstype": "vfat", "mountpoints": ["/boot/efi"],
                "children": [],
            }, {
                "name": "/dev/nvme0n1p3", "kname": "/dev/nvme0n1p3", "type": "part",
                "fstype": "crypto_LUKS", "mountpoints": [None], "children": [{
                    "name": "/dev/mapper/luks-1234", "kname": "dm-0", "type": "crypt",
                    "fstype": "LVM2_member", "mountpoints": [None], "children": [{
                        "name": "/dev/mapper/fedora-root", "kname": "dm-1", "type": "lvm",
                        "fstype": "btrfs", "mountpoints": ["/"], "children": [],
                    }, home],
                }],
            }],
        }]}

    def test_luks_discovery_walks_lvm_on_luks(self):
        self.system.lsblk_data = self._lvm_tree()
        self.assertEqual(self.adapter.luks_device(), "/dev/nvme0n1p3")
        self.adapter.check_storage_encryption()
        self.adapter.check_swap_hibernation()
        lines = self._plan()
        self.assertEqual(self.adapter.luks_device(), "/dev/nvme0n1p3")

    def test_unencrypted_data_volume_is_refused(self):
        tree = self._lvm_tree()
        tree["blockdevices"].append({
            "name": "/dev/sdb1", "kname": "sdb1", "type": "part", "fstype": "ext4",
            "mountpoints": ["/srv"], "children": [],
        })
        self.system.lsblk_data = tree
        with self.assertRaises(ProvisionError) as ctx:
            self.adapter.check_storage_encryption()
        self.assertIn("/srv", str(ctx.exception))

    def test_unencrypted_swap_under_lvm_is_refused(self):
        self._write("/proc/swaps", "Filename Type Size Used Priority\n/dev/dm-9 partition 1 0 -2\n")
        with self.assertRaises(ProvisionError) as ctx:
            self.adapter.check_swap_hibernation()
        self.assertIn("unencrypted swap", str(ctx.exception))
        # zram swap is allowed.
        self._write("/proc/swaps", "Filename Type Size Used Priority\n/dev/zram0 partition 1 0 -2\n")
        self.adapter.check_swap_hibernation()

    def test_required_tools_and_fido2_preflight(self):
        adapter = FedoraAdapter(
            root=str(self.root), runner=self.system, euid=0,
            which=lambda name: None if name == "cryptsetup" else f"/usr/bin/{name}",
            fido2_available=lambda: True,
        )
        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(adapter).plan("alice")
        self.assertIn("cryptsetup", str(ctx.exception))
        adapter = FedoraAdapter(
            root=str(self.root), runner=self.system, euid=0,
            which=lambda name: f"/usr/bin/{name}", fido2_available=lambda: False,
        )
        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(adapter).plan("alice")
        self.assertIn("python3-fido2", str(ctx.exception))

    def test_apply_relabels_installed_paths(self):
        self._apply()
        relabels = [call for call in self.system.restorecon_calls if "-RF" in call]
        self.assertTrue(relabels, self.system.restorecon_calls)
        self.assertIn(str(self.root / "usr/local/bin/admin"), relabels[-1])
        self.assertIn(str(self.root / "etc/systemd/system/admind.service"), relabels[-1])

    def test_offline_doctor_requires_device(self):
        from admind.doctor import Doctor
        self._apply()
        result = Doctor(self.adapter, offline=True, device=None, secure_boot=True).check()
        self.assertTrue(any("requires --device" in issue for issue in result["issues"]), result)
        result = Doctor(self.adapter, offline=True, device="/dev/nvme0n1p3", secure_boot=True).check()
        self.assertEqual(result["issues"], [])

    def test_selinux_drift_is_detected(self):
        self._apply()
        self._write("/sys/fs/selinux/enforce", "1\n")
        from admind.doctor import Doctor
        self.system.selinux_mismatches = []
        result = Doctor(self.adapter, offline=True, device="/dev/nvme0n1p3", secure_boot=True).check()
        self.assertEqual(result["issues"], [])
        self.system.selinux_mismatches = ["/usr/local/bin/admin has context foo_t, should be bin_t"]
        result = Doctor(self.adapter, offline=True, device="/dev/nvme0n1p3", secure_boot=True).check()
        self.assertIn("SELinux label drift", "\n".join(result["issues"]))

    def test_rollback_leaves_no_lock_file_or_directories(self):
        self.system.fail_grub = True
        with self.assertRaises(ProvisionError):
            self._apply()
        self.assertFalse((self.root / "etc/admind").exists())
        self.assertFalse((self.root / "var/log/admind").exists())
        self.assertFalse((self.root / "etc/systemd/system/admind.service").exists())
        self.assertFalse(list(self.root.rglob("*.lock")))

    def test_rollback_restores_passwordless_root(self):
        self.system.root_status = "NP"
        self.system.fail_grub = True
        with self.assertRaises(ProvisionError):
            self._apply()
        self.assertEqual(self.system.root_status, "NP")
        self.assertTrue(any(call[0][:3] == ["passwd", "-d", "root"] for call in self.system.calls))
        self.assertFalse(any(call[0][:3] == ["passwd", "-u", "root"] for call in self.system.calls))

    def test_rollback_keeps_already_locked_root_locked(self):
        self.system.root_status = "LK"
        self.system.fail_grub = True
        with self.assertRaises(ProvisionError):
            self._apply()
        self.assertEqual(self.system.root_status, "LK")
        self.assertFalse(any(call[0][:2] == ["passwd", "-l"] or call[0][:2] == ["passwd", "-u"]
                             or call[0][:2] == ["passwd", "-d"] for call in self.system.calls))


class UpgradeUninstallTests(ProvisionTestBase):
    def test_upgrade_reinstalls_files_and_keeps_credentials(self):
        self._apply()
        config_before = (self.root / "etc/admind/config.json").read_bytes()
        registry_before = (self.root / "etc/admind/credentials.json").read_bytes()
        broker_file = self.root / "usr/lib/admind/admind/broker.py"
        broker_file.write_text("# broken\n")
        result = Provisioner(self.adapter, console=self._console()).upgrade()
        self.assertTrue(result["restarted"])
        self.assertNotEqual(broker_file.read_text(), "# broken\n")
        self.assertEqual((self.root / "etc/admind/config.json").read_bytes(), config_before)
        self.assertEqual((self.root / "etc/admind/credentials.json").read_bytes(), registry_before)
        self.assertEqual(self.system.broker_restarts, 1)
        self.assertFalse((self.root / "var/lib/admind/upgrade").exists())
        manifest = json.loads((self.root / "var/lib/admind/provision/manifest.json").read_text())
        self.assertEqual(manifest["phase"], "committed")
        self.assertTrue((self.root / "usr/libexec/admind-provision").exists())

    def test_upgrade_failure_rolls_back_previous_files(self):
        self._apply()
        wrapper = self.root / "usr/local/bin/admin"
        wrapper.write_text("old wrapper\n")
        self.system.fail_broker_restart = True
        with self.assertRaises(ProvisionError) as ctx:
            Provisioner(self.adapter, console=self._console()).upgrade()
        self.assertIn("rolled back", str(ctx.exception))
        self.assertEqual(wrapper.read_text(), "old wrapper\n")
        self.assertFalse((self.root / "var/lib/admind/upgrade").exists())
        manifest = json.loads((self.root / "var/lib/admind/provision/manifest.json").read_text())
        self.assertEqual(manifest["phase"], "committed")
        self.assertTrue(self.adapter.registry().active())

    def test_upgrade_requires_committed_state(self):
        with self.assertRaises(ProvisionError):
            Provisioner(self.adapter, console=self._console()).upgrade()

    def test_uninstall_restores_admin_paths_and_keeps_luks_slots(self):
        self._apply()
        self.assertTrue(self.adapter.state_exists())
        result = Provisioner(self.adapter, console=self._console()).uninstall()
        self.assertEqual(result["luks_slots_kept"], ["2", "3"])
        self.assertEqual(self.system.root_status, "P")
        self.assertEqual(self._mode("/usr/bin/su"), 0o4755)
        group_text = (self.root / "etc/group").read_text()
        wheel_line = [l for l in group_text.splitlines() if l.startswith("wheel:")][0]
        self.assertIn("alice", wheel_line)
        self.assertFalse(self.system.broker_active)
        self.assertFalse(self.system.debug_masked)
        self.assertFalse((self.root / "etc/admind/config.json").exists())
        self.assertFalse((self.root / "etc/admind/credentials.json").exists())
        self.assertFalse((self.root / "etc/systemd/system/admind.service").exists())
        self.assertFalse((self.root / "usr/local/bin/admin").exists())
        self.assertFalse((self.root / "etc/ssh/sshd_config.d/00-admind.conf").exists())
        self.assertFalse((self.root / "boot/grub2/user.cfg").exists())
        self.assertEqual((self.root / "boot/grub2/grub.cfg").read_text(), "original grub config\n")
        self.assertEqual(sorted(self.system.slots), ["2", "3"])
        self.assertEqual(self.system.wiped, ["0", "1"])
        self.assertFalse(self.adapter.state_exists())
        self.assertFalse(list(self.root.rglob("*.lock")))

    def test_uninstall_requires_state(self):
        with self.assertRaises(ProvisionError):
            Provisioner(self.adapter, console=self._console()).uninstall()


class AdapterUnitTests(ProvisionTestBase):
    def test_parse_recovery_key(self):
        from admind.provision.fedora import parse_recovery_key
        self.assertEqual(
            parse_recovery_key("blah blah ABC12-DEF34-GHI56-JKL78-MNO90\n"),
            "ABC12-DEF34-GHI56-JKL78-MNO90",
        )
        with self.assertRaises(ProvisionError):
            parse_recovery_key("no key here")

    def test_plan_does_not_change_files(self):
        before = sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file())
        self._plan()
        after = sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file())
        self.assertEqual(before, after)

    def test_lookup_and_groups(self):
        self.assertEqual(self.adapter.lookup_user("alice")["uid"], 1000)
        self.assertEqual(self.adapter.admin_groups_of("alice"), ["sudo", "wheel"])
        self.assertEqual(self.adapter.setuid_files(), ["/usr/bin/su", "/usr/bin/sudo", "/usr/bin/pkexec"])


if __name__ == "__main__":
    unittest.main()
