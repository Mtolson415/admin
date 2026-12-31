"""Fedora implementation of the provisioning adapter."""

import importlib.util
import json
import os
import re
import select
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from .. import __version__
from ..registry import Registry
from .base import ProvisionError

ADMIN_EQUIVALENT_GROUPS = (
    "wheel", "sudo", "admin", "docker", "libpod", "libvirt", "lxd", "disk",
    "input", "adm", "kvm", "systemd-journal",
)
SETUID_TARGETS = (
    "/usr/bin/su", "/bin/su", "/usr/bin/sudo", "/usr/bin/sudoedit",
    "/usr/bin/pkexec", "/usr/bin/doas",
)
REQUIRED_TOOLS = (
    "systemd-cryptenroll", "cryptsetup", "grub2-setpassword", "grub2-mkconfig",
    "passwd", "gpasswd", "restorecon", "runuser", "systemctl", "lsblk",
)
SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-admind.conf"
RECOVERY_KEY_RE = re.compile(r"[A-Za-z0-9]{4,}(?:-[A-Za-z0-9]+){3,}")
BOOT_EXEMPT_MOUNTS = ("/boot", "/boot/efi")
PSEUDO_FSTYPES = {
    "", "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
    "squashfs", "iso9660", "overlay", "ramfs", "pstore", "efivarfs", "debugfs",
    "tracefs", "securityfs", "autofs", "mqueue", "hugetlbfs", "fusectl",
    "configfs", "bpf", "nsfs", "rpc_pipefs", "selinuxfs", "binfmt_misc",
}
RESUME_RE = re.compile(r"\bresume(?:_offset)?=\S+")


def _fido2_installed():
    return importlib.util.find_spec("fido2") is not None


def parse_fstab(text):
    entries = []
    for line in (text or "").splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        fields = stripped.split()
        if len(fields) < 4:
            continue
        entries.append({
            "device": fields[0], "mountpoint": fields[1], "fstype": fields[2],
            "options": fields[3].split(","),
        })
    return entries


def parse_crypttab(text):
    entries = []
    for line in (text or "").splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        fields = stripped.split()
        if len(fields) < 2:
            continue
        target = fields[0].removeprefix("/dev/mapper/")
        entries.append({"target": target, "source": fields[1]})
    return entries


def walk_lsblk(nodes, ancestors=()):
    """Yield (node, ancestor_chain) for an lsblk --json blockdevices list."""
    for node in nodes or []:
        if not isinstance(node, dict):
            continue
        yield node, tuple(ancestors)
        children = node.get("children") or []
        yield from walk_lsblk(children, (*ancestors, node))


def node_mountpoints(node):
    points = node.get("mountpoints")
    if isinstance(points, list):
        return [p for p in points if isinstance(p, str) and p]
    point = node.get("mountpoint")
    return [point] if isinstance(point, str) and point else []


def crypt_chain(node, ancestors):
    return [n for n in (*ancestors, node) if n.get("type") == "crypt"]


def luks_backings_for_mount(tree, mountpoint):
    """Return [{"mapper", "device"}] for the LUKS layers backing a mountpoint."""
    result = []
    for node, ancestors in walk_lsblk(tree):
        if mountpoint not in node_mountpoints(node):
            continue
        chain = list(ancestors) + [node]
        for index, item in enumerate(chain):
            if item.get("type") != "crypt":
                continue
            parent = chain[index - 1] if index > 0 else None
            result.append({
                "mapper": item.get("name"),
                "device": parent.get("name") if parent else None,
            })
        return result
    return result


def device_crypt_layers(tree, device):
    """Return crypt layers for a device path (or None when not found)."""
    for node, ancestors in walk_lsblk(tree):
        names = {node.get("name"), node.get("kname")}
        if node.get("kname") and str(node.get("kname")).startswith("/dev/"):
            names.add(node["kname"])
        if node.get("kname"):
            names.add("/dev/" + str(node["kname"]).lstrip("/"))
        if device in names:
            chain = list(ancestors) + [node]
            layers = []
            for index, item in enumerate(chain):
                if item.get("type") != "crypt":
                    continue
                parent = chain[index - 1] if index > 0 else None
                layers.append({
                    "mapper": item.get("name"),
                    "device": parent.get("name") if parent else None,
                })
            return layers
    return None


class _Result:
    def __init__(self, returncode, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _run_pty(cmd, input_text, *, timeout=None, check=True):
    import pty
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        cmd, stdin=slave, stdout=slave, stderr=slave,
        close_fds=True, start_new_session=True,
    )
    os.close(slave)
    os.set_blocking(master, False)
    pending = input_text.encode("utf-8")
    output = bytearray()
    deadline = time.monotonic() + timeout if timeout is not None else None
    try:
        while True:
            if deadline is not None and time.monotonic() > deadline:
                proc.kill()
                proc.wait()
                raise subprocess.TimeoutExpired(cmd, timeout)
            try:
                readable, writable, _ = select.select(
                    [master], [master] if pending else [], [], 0.1,
                )
            except InterruptedError:
                continue
            if writable and pending:
                try:
                    written = os.write(master, pending)
                    pending = pending[written:]
                except OSError:
                    pending = b""
            if readable:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    output.extend(chunk)
            if proc.poll() is not None:
                try:
                    while True:
                        chunk = os.read(master, 4096)
                        if not chunk:
                            break
                        output.extend(chunk)
                except OSError:
                    pass
                break
    finally:
        try:
            os.close(master)
        except OSError:
            pass
    rc = proc.wait()
    text = output.decode("utf-8", "replace")
    if check and rc != 0:
        raise ProvisionError(
            f"command failed ({rc}): {' '.join(cmd)}: {text.strip()}"
        )
    return _Result(rc, text, "")


def real_runner(argv, *, check=True, input_text=None, live=False, as_user=None, timeout=None):
    cmd = [str(part) for part in argv]
    if as_user is not None:
        cmd = ["runuser", "-u", str(as_user), "--", *cmd]
    kwargs = {"text": True}
    if timeout is not None:
        kwargs["timeout"] = timeout
    if input_text is not None:
        kwargs["input"] = input_text
    if live:
        kwargs["stdout"] = subprocess.PIPE
        kwargs["stderr"] = None
    else:
        kwargs["capture_output"] = True
    # grub2-setpassword calls stty and refuses a pipe on stdin. Run it on a
    # small PTY so the password prompt and terminal checks work without
    # relying on the external `script` utility.
    if input_text is not None and cmd and Path(cmd[0]).name == "grub2-setpassword":
        return _run_pty(cmd, input_text, timeout=timeout, check=check)
    proc = subprocess.run(cmd, **kwargs)
    if check and proc.returncode != 0:
        raise ProvisionError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}: "
            f"{(proc.stderr or '').strip()}"
        )
    return _Result(proc.returncode, proc.stdout or "", proc.stderr or "")


def parse_recovery_key(output):
    matches = RECOVERY_KEY_RE.findall(output or "")
    if not matches:
        raise ProvisionError("could not find a recovery key in systemd-cryptenroll output")
    return max(matches, key=len)


def parse_passwd(text):
    users = []
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            try:
                users.append({
                    "name": parts[0], "uid": int(parts[2]), "gid": int(parts[3]),
                    "home": parts[5], "shell": parts[6],
                })
            except ValueError:
                continue
    return users


def parse_groups(text):
    groups = []
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 4:
            try:
                gid = int(parts[2])
            except ValueError:
                continue
            members = [m for m in parts[3].split(",") if m]
            groups.append({"name": parts[0], "gid": gid, "members": members})
    return groups


class FedoraAdapter:
    def __init__(self, root="/", runner=None, euid=None, which=None, fido2_available=None):
        self.root = Path(root)
        self.runner = runner or real_runner
        self.euid = os.geteuid() if euid is None else euid
        self._which = which or shutil.which
        self._fido2_available = fido2_available or _fido2_installed
        self._registry = Registry(self._p("/etc/admind/credentials.json"))

    # -- path / primitive helpers -----------------------------------------

    def _p(self, path):
        rel = str(path).lstrip("/")
        if self.root == Path("/"):
            return Path("/") / rel
        return self.root / rel

    def system_path(self, path):
        return self._p(path)

    def run(self, argv, **kwargs):
        return self.runner(argv, **kwargs)

    def _read_text(self, system_path):
        raw = self.read_raw(self._p(system_path))
        if raw is None:
            return None
        return raw.decode("utf-8", "replace")

    def path_exists(self, path):
        return Path(path).exists()

    def is_dir(self, path):
        return Path(path).is_dir()

    def stat_mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def read_raw(self, path):
        try:
            return Path(path).read_bytes()
        except (FileNotFoundError, NotADirectoryError):
            return None

    def write_raw(self, path, data, mode=0o644):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.parent / ("." + path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.replace(tmp, path)
        os.chmod(path, mode)

    def remove_raw(self, path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    def mkdir_raw(self, path, mode=0o755):
        os.makedirs(path, mode=mode, exist_ok=True)
        os.chmod(path, mode)

    def remove_tree(self, path):
        shutil.rmtree(path, ignore_errors=True)

    # -- inspection --------------------------------------------------------

    def check_platform(self):
        if not self._p("/etc/fedora-release").exists():
            raise ProvisionError("only Fedora is supported by this adapter")

    def require_root(self):
        if self.euid != 0:
            raise ProvisionError("provisioning must run as root from a trusted console")

    def check_required_tools(self):
        if not self._fido2_available():
            raise ProvisionError(
                "python3-fido2 is required for FIDO2 enrollment (dnf install python3-fido2)"
            )
        missing = [name for name in REQUIRED_TOOLS if self._which(name) is None]
        if missing:
            raise ProvisionError("missing required tools: " + ", ".join(missing))

    def lookup_user(self, user):
        users = parse_passwd(self._read_text("/etc/passwd") or "")
        groups = parse_groups(self._read_text("/etc/group") or "")
        uid = None
        if isinstance(user, int) or (isinstance(user, str) and user.isdigit()):
            uid = int(user)
        for entry in users:
            if entry["name"] == user or (uid is not None and entry["uid"] == uid):
                if entry["name"] == "root" or entry["uid"] == 0:
                    raise ProvisionError("target account must not be root")
                if entry["uid"] < 1000:
                    raise ProvisionError("target account must be a regular user (UID >= 1000)")
                return entry
        raise ProvisionError(f"user not found: {user}")

    def state_dir(self):
        return self._p("/var/lib/admind/provision")

    def state_exists(self):
        return (self.state_dir() / "manifest.json").exists()

    def init_state(self, user):
        state = self.state_dir()
        if (state / "manifest.json").exists():
            raise ProvisionError(f"provisioning state already exists at {state}")
        os.makedirs(state / "backups", mode=0o700, exist_ok=True)
        os.chmod(self._p("/var/lib/admind"), 0o700)
        return state

    def registry(self):
        return self._registry

    def upgrade_state_dir(self):
        return self._p("/var/lib/admind/upgrade")

    def init_upgrade_state(self, user):
        state = self.upgrade_state_dir()
        if (state / "manifest.json").exists():
            raise ProvisionError(f"upgrade state already exists at {state}")
        os.makedirs(state / "backups", mode=0o700, exist_ok=True)
        os.chmod(self._p("/var/lib/admind"), 0o700)
        return state

    def restart_broker(self, *, check=True):
        proc = self.run(["systemctl", "restart", "admind.service"], check=check)
        if check and not self.service_active():
            raise ProvisionError("admind.service did not become active after restart")
        return proc

    def audit_path(self):
        return self._p("/var/log/admind/audit.jsonl")

    def admin_groups_of(self, user):
        try:
            info = self.lookup_user(user)
        except ProvisionError:
            info = None
        result = []
        for group in self._group_list():
            if group["name"] not in ADMIN_EQUIVALENT_GROUPS:
                continue
            if user in group["members"]:
                result.append(group["name"])
            elif info is not None and info["gid"] == group["gid"]:
                result.append(group["name"])
        return sorted(set(result))

    def _group_list(self):
        return parse_groups(self._read_text("/etc/group") or "")

    def other_admin_users(self, target):
        issues = []
        users = parse_passwd(self._read_text("/etc/passwd") or "")
        for entry in users:
            if entry["uid"] == 0 and entry["name"] != "root":
                issues.append(f"UID 0 account {entry['name']}")
        groups = self._group_list()
        target_groups = set()
        try:
            target_groups.add(self.lookup_user(target)["gid"])
        except ProvisionError:
            pass
        for group in groups:
            if group["name"] not in ADMIN_EQUIVALENT_GROUPS:
                continue
            for member in group["members"]:
                if member != target:
                    issues.append(f"{member} in group {group['name']}")
            if group["gid"] in target_groups:
                continue
            for entry in users:
                if entry["uid"] >= 1000 and entry["gid"] == group["gid"] and entry["name"] != target:
                    issues.append(f"{entry['name']} has primary group {group['name']}")
        return sorted(set(issues))

    def nopasswd_rules(self):
        files = [self._p("/etc/sudoers")]
        drop = self._p("/etc/sudoers.d")
        if drop.is_dir():
            files.extend(sorted(p for p in drop.iterdir() if p.is_file()))
        found = []
        for path in files:
            text = self.read_raw(path)
            if text is None:
                continue
            for line in text.decode("utf-8", "replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if "NOPASSWD" in stripped:
                    found.append(f"{path}: {stripped}")
        return found

    def polkit_admin_rules(self, user):
        directory = self._p("/etc/polkit-1/rules.d")
        if not directory.is_dir():
            return []
        found = []
        for path in sorted(directory.glob("*.rules")):
            text = self._read_text_from_path(path) or ""
            if "polkit.Result.YES" in text and (str(user) in text or "subject.isInGroup" in text):
                found.append(path.name)
        return found

    def _read_text_from_path(self, path):
        raw = self.read_raw(path)
        return None if raw is None else raw.decode("utf-8", "replace")

    def root_autologin(self):
        candidates = [
            self._p("/etc/gdm/custom.conf"),
            self._p("/etc/sddm.conf"),
            self._p("/etc/lightdm/lightdm.conf"),
        ]
        for pattern in ("/etc/sddm.conf.d/*.conf", "/etc/lightdm/lightdm.conf.d/*.conf"):
            base = self._p(pattern.rsplit("/", 1)[0])
            if base.is_dir():
                candidates.extend(sorted(base.glob("*.conf")))
        pattern = re.compile(r"(?i)^\s*(?:AutomaticLogin|User|autologin-user)\s*=\s*root\s*$")
        found = []
        for path in candidates:
            text = self._read_text_from_path(path)
            if text is None:
                continue
            for line in text.splitlines():
                if pattern.match(line):
                    found.append(f"{path.name}: {line.strip()}")
        return found

    def root_password_status(self):
        proc = self.run(["passwd", "-S", "root"])
        fields = proc.stdout.split()
        if len(fields) < 2:
            raise ProvisionError("could not read root password status")
        return fields[1]

    def root_locked(self):
        return self.root_password_status() in ("L", "LK")

    @staticmethod
    def _secure_boot_from(base):
        directory = Path(base) / "sys/firmware/efi/efivars"
        if not directory.is_dir():
            return None
        matches = sorted(directory.glob("SecureBoot-*"))
        if not matches:
            return None
        data = matches[0].read_bytes()
        if len(data) < 5:
            return None
        return data[-1] == 1

    def secure_boot_state(self):
        return self._secure_boot_from(self.root)

    def host_secure_boot_state(self):
        return self._secure_boot_from("/")

    def check_secure_boot(self):
        state = self.secure_boot_state()
        if state is None:
            raise ProvisionError("system was not booted in UEFI mode; Secure Boot cannot be verified")
        if not state:
            raise ProvisionError("Secure Boot is not enabled")

    def _lsblk_tree(self):
        proc = self.run([
            "lsblk", "-J", "-b", "--paths",
            "-o", "NAME,KNAME,TYPE,FSTYPE,MOUNTPOINTS",
        ])
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise ProvisionError("could not parse lsblk output") from exc
        devices = data.get("blockdevices") if isinstance(data, dict) else None
        if not isinstance(devices, list):
            raise ProvisionError("unexpected lsblk output")
        return devices

    def active_swap_sources(self):
        swaps = self._read_text("/proc/swaps") or ""
        sources = []
        for line in swaps.splitlines()[1:]:
            parts = line.split()
            if parts:
                sources.append(parts[0])
        return sources

    def check_storage_encryption(self):
        tree = self._lsblk_tree()
        for node, ancestors in walk_lsblk(tree):
            mountpoints = node_mountpoints(node)
            if not mountpoints:
                continue
            fstype = (node.get("fstype") or "").lower()
            if fstype in PSEUDO_FSTYPES or fstype.startswith("fuse"):
                continue
            for mountpoint in mountpoints:
                if mountpoint in BOOT_EXEMPT_MOUNTS:
                    continue
                if mountpoint.startswith(("/run", "/proc", "/sys", "/dev")):
                    continue
                if not crypt_chain(node, ancestors):
                    raise ProvisionError(
                        f"mounted volume {mountpoint} ({node.get('name')}) is not encrypted"
                    )
        for source in self.active_swap_sources():
            if source.startswith("/dev/zram") or source.startswith("zram"):
                continue
            layers = device_crypt_layers(tree, source)
            if not layers:
                raise ProvisionError(f"unencrypted swap device: {source}")

    def check_swap_hibernation(self):
        tree = self._lsblk_tree()
        for source in self.active_swap_sources():
            if source.startswith("/dev/zram") or source.startswith("zram"):
                continue
            layers = device_crypt_layers(tree, source)
            if not layers:
                raise ProvisionError(f"unencrypted swap is active: {source}")
        resume = self._read_text("/sys/power/resume")
        if resume is not None and resume.strip() not in ("", "0:0"):
            raise ProvisionError("hibernation resume device is configured")

    def check_offline_swap_hibernation(self):
        """Check fstab/crypttab/GRUB for unencrypted swap or hibernation offline."""
        crypttab = parse_crypttab(self._read_text("/etc/crypttab") or "")
        crypt_targets = {entry["target"] for entry in crypttab}
        fstab = parse_fstab(self._read_text("/etc/fstab") or "")
        for entry in fstab:
            options = set(entry["options"])
            is_swap = entry["fstype"] == "swap" or "swap" in options
            if is_swap:
                device = entry["device"]
                if device.startswith(("/dev/zram", "zram")):
                    continue
                if device in ("none", "swap", "tmpfs"):
                    continue
                name = None
                if device.startswith("/dev/mapper/"):
                    name = device.removeprefix("/dev/mapper/")
                elif device.startswith("/dev/"):
                    name = device.removeprefix("/dev/")
                if name is None or name not in crypt_targets:
                    raise ProvisionError(
                        f"unencrypted swap: fstab entry {device} is not an encrypted mapper defined in crypttab"
                    )
        for system_path in (
            "/etc/default/grub", "/etc/kernel/cmdline", "/boot/grub2/grub.cfg",
            "/boot/grub/grub.cfg",
        ):
            text = self._read_text(system_path)
            if not text:
                continue
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if RESUME_RE.search(stripped):
                    raise ProvisionError(
                        f"hibernation resume= is configured in {system_path}"
                    )

    # -- LUKS --------------------------------------------------------------

    def luks_device(self):
        tree = self._lsblk_tree()
        backings = luks_backings_for_mount(tree, "/")
        if not backings:
            raise ProvisionError(
                "root filesystem is not backed by a LUKS device (full-disk encryption required)"
            )
        device = backings[-1].get("device")
        if not device:
            raise ProvisionError("could not find the backing device for the root LUKS mapping")
        self.run(["cryptsetup", "isLuks", "--type", "luks2", device])
        return device

    def luks_dump(self, device):
        proc = self.run(["cryptsetup", "luksDump", "--dump-json-metadata", device])
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise ProvisionError("could not parse LUKS metadata") from exc
        if not isinstance(data, dict) or not isinstance(data.get("keyslots", {}), dict):
            raise ProvisionError("unexpected LUKS metadata layout")
        return data

    def luks_slots(self, device):
        data = self.luks_dump(device)
        return {str(slot) for slot in (data.get("keyslots") or {})}

    def luks_tokens(self, device):
        data = self.luks_dump(device)
        tokens = data.get("tokens") or {}
        return [dict(value) for value in tokens.values() if isinstance(value, dict)]

    def _run_cryptenroll(self, options, device, unlock_key=None, timeout=120):
        args = ["systemd-cryptenroll"]
        temp_path = None
        if unlock_key is not None:
            fd, temp_path = tempfile.mkstemp(prefix="admind-unlock-")
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, bytes(unlock_key))
            finally:
                os.close(fd)
            args.append(f"--unlock-key-file={temp_path}")
        args.extend(options)
        args.append(device)
        try:
            return self.run(args, timeout=timeout)
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def luks_enroll_fido2(self, device, label="", unlock_key=None):
        self._run_cryptenroll([
            "--fido2-device=auto",
            "--fido2-with-user-presence=yes",
            "--fido2-with-user-verification=no",
        ], device, unlock_key=unlock_key)

    def luks_enroll_recovery(self, device, unlock_key=None):
        proc = self._run_cryptenroll(["--recovery-key"], device, unlock_key=unlock_key)
        return parse_recovery_key(proc.stdout)

    def luks_wipe_slot(self, device, slot, unlock_key=None):
        self._run_cryptenroll([f"--wipe-slot={slot}"], device, unlock_key=unlock_key, timeout=60)

    def verify_recovery_key(self, device, key):
        self.run(
            ["cryptsetup", "open", "--test-passphrase", "--key-file", "-", device],
            input_text=key if key.endswith("\n") else key + "\n",
        )

    # -- SELinux -----------------------------------------------------------

    def selinux_enabled(self):
        return self._p("/sys/fs/selinux/enforce").exists()

    def relabel_paths(self, paths):
        existing = [str(path) for path in paths if Path(path).exists()]
        if not existing:
            return
        self.run(["restorecon", "-RF", *existing], timeout=120)

    def selinux_mislabeled(self, paths):
        if not self.selinux_enabled():
            return []
        existing = [str(path) for path in paths if Path(path).exists()]
        if not existing:
            return []
        proc = self.run(["restorecon", "-n", "-v", *existing], check=False)
        if proc.returncode != 0:
            detail = (proc.stderr or "").strip() or f"exit {proc.returncode}"
            return [f"restorecon check failed: {detail}"]
        return [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]

    # -- broker installation ----------------------------------------------

    def _wrapper(self, module, function="main"):
        return (
            "#!/usr/bin/python3 -I\n"
            "import sys\n"
            'sys.path.insert(0, "/usr/lib/admind")\n'
            f"from admind.{module} import {function}\n"
            'if __name__ == "__main__":\n'
            "    sys.exit(main())\n"
        )

    def install_broker(self, txn, user_info):
        source = Path(__file__).resolve().parent.parent
        txn.ensure_dir(self._p("/usr/lib/admind"))
        destination = self._p("/usr/lib/admind/admind")
        txn.ensure_dir(destination)
        txn.ensure_dir(self._p("/usr/lib/admind/admind/provision"))
        for path in sorted(source.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            rel = path.relative_to(source)
            target = destination / rel
            if target.parent != destination:
                txn.ensure_dir(target.parent)
            txn.write_file(target, path.read_bytes(), 0o644)
        txn.ensure_dir(self._p("/usr/libexec"))
        txn.ensure_dir(self._p("/usr/local/bin"))
        txn.write_file(self._p("/usr/libexec/admind-broker"), self._wrapper("broker"), 0o755)
        txn.write_file(self._p("/usr/libexec/admind-keys"), self._wrapper("keys"), 0o755)
        txn.write_file(self._p("/usr/libexec/admind-luks"), self._wrapper("luks"), 0o755)
        txn.write_file(self._p("/usr/libexec/admind-recover"), self._wrapper("recover"), 0o755)
        txn.write_file(self._p("/usr/libexec/admind-doctor"), self._wrapper("doctor"), 0o755)
        txn.write_file(
            self._p("/usr/libexec/admind-provision"),
            self._wrapper("provision.__main__"), 0o755,
        )
        txn.write_file(self._p("/usr/local/bin/admin"), self._wrapper("client"), 0o755)
        txn.ensure_dir(self._p("/etc/admind"), 0o755)
        txn.ensure_dir(self._p("/var/log/admind"), 0o700)
        txn.ensure_dir(self._p("/etc/systemd/system"), 0o755)
        host_id = (self._read_text("/etc/machine-id") or "").strip() or "unknown-host"
        config = {
            "version": 1,
            "request_uid": user_info["uid"],
            "socket_path": "/run/admind/sock",
            "registry_path": "/etc/admind/credentials.json",
            "audit_path": "/var/log/admind/audit.jsonl",
            "host_id": host_id,
            "nonce_ttl": 60,
            "cleanup_grace": 0.2,
            "max_connections": 16,
            "challenges_per_minute": 60,
            "audit_max_bytes": 10 * 1024 * 1024,
            "audit_backups": 5,
        }
        txn.write_file(
            self._p("/etc/admind/config.json"),
            json.dumps(config, sort_keys=True, indent=2) + "\n",
            0o600,
        )
        unit = (
            "[Unit]\n"
            "Description=admind touch-only FIDO2 admin broker\n"
            "After=local-fs.target\n"
            "\n"
            "[Service]\n"
            "Type=simple\n"
            "ExecStart=/usr/libexec/admind-broker --config /etc/admind/config.json\n"
            "Restart=on-failure\n"
            "RestartSec=1\n"
            "RuntimeDirectory=admind\n"
            "RuntimeDirectoryMode=0755\n"
            "\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        txn.write_file(self._p("/etc/systemd/system/admind.service"), unit, 0o644)
        self.relabel_paths([
            self._p("/usr/lib/admind"),
            self._p("/usr/libexec/admind-broker"),
            self._p("/usr/libexec/admind-keys"),
            self._p("/usr/libexec/admind-luks"),
            self._p("/usr/libexec/admind-recover"),
            self._p("/usr/libexec/admind-doctor"),
            self._p("/usr/libexec/admind-provision"),
            self._p("/usr/local/bin/admin"),
            self._p("/etc/admind"),
            self._p("/etc/systemd/system/admind.service"),
        ])
        return {"config": str(self._p("/etc/admind/config.json"))}

    def enroll_broker_key(self, label, exclude_ids):
        from ..fido2_backend import Fido2Authenticator

        return Fido2Authenticator().enroll(label, exclude_ids=exclude_ids)

    def start_broker(self, txn):
        txn.add_op({"kind": "stop_broker"})
        self.run(["systemctl", "daemon-reload"])
        self.run(["systemctl", "enable", "--now", "admind.service"])
        if not self.service_active():
            raise ProvisionError("admind.service did not become active")

    def service_active(self):
        proc = self.run(["systemctl", "is-active", "--quiet", "admind.service"], check=False)
        return proc.returncode == 0

    def self_test_broker(self, user_info):
        proc = self.run(
            ["/usr/local/bin/admin", "/usr/bin/id", "-u"],
            as_user=user_info["name"], live=True, timeout=180, check=False,
        )
        if proc.returncode != 0:
            raise ProvisionError(
                f"broker self-test failed with exit code {proc.returncode}: {(proc.stderr or '').strip()}"
            )
        # The broker executes approved commands as root, so `/usr/bin/id -u`
        # must report the root UID rather than the requester's UID.
        if (proc.stdout or "").strip() != "0":
            raise ProvisionError("broker self-test returned an unexpected uid")

    # -- lock-down ---------------------------------------------------------

    def lock_root(self, txn):
        original = self.root_password_status()
        if original in ("L", "LK"):
            return
        txn.add_op({"kind": "unlock_root", "original": original})
        self.run(["passwd", "-l", "root"])
        if not self.root_locked():
            raise ProvisionError("root account is still not locked after passwd -l")

    def remove_from_admin_group(self, user, group, txn):
        txn.add_op({"kind": "group_add", "user": user, "group": group})
        self.run(["gpasswd", "-d", user, group])
        if group in self.admin_groups_of(user):
            raise ProvisionError(f"{user} is still a member of {group}")

    def setuid_files(self):
        found = []
        for path in SETUID_TARGETS:
            real = self._p(path)
            try:
                st = os.lstat(real)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_ISUID:
                found.append(path)
        return found

    def remove_setuid(self, path, txn):
        real = self._p(path)
        mode = os.stat(real).st_mode & 0o7777
        if not mode & stat.S_ISUID:
            return
        txn.add_op({"kind": "chmod", "path": str(real), "mode": mode})
        os.chmod(real, mode & ~stat.S_ISUID)

    def debug_shell_masked(self):
        proc = self.run(["systemctl", "is-enabled", "debug-shell.service"], check=False)
        return proc.stdout.strip() == "masked"

    def mask_debug_shell(self, txn):
        txn.add_op({"kind": "unmask_debug_shell"})
        self.run(["systemctl", "mask", "debug-shell.service"])
        if not self.debug_shell_masked():
            raise ProvisionError("debug-shell.service is not masked")

    def sshd_installed(self):
        return self._p("/usr/sbin/sshd").exists()

    def sshd_dropin_path(self):
        return self._p(SSHD_DROPIN)

    def sshd_dropin_ok(self):
        raw = self.read_raw(self.sshd_dropin_path())
        return raw is not None and b"PermitRootLogin no" in raw

    def reload_sshd(self):
        self.run(["systemctl", "try-reload-or-restart", "sshd"], check=False)

    def install_sshd_dropin(self, txn):
        txn.ensure_dir(self._p("/etc/ssh/sshd_config.d"))
        txn.add_op({"kind": "sshd_reload"})
        txn.write_file(
            self.sshd_dropin_path(),
            "# Managed by admind provisioning\nPermitRootLogin no\n",
            0o644,
        )
        proc = self.run(["sshd", "-t"], check=False)
        if proc.returncode != 0:
            raise ProvisionError(f"sshd rejected the configuration: {(proc.stderr or '').strip()}")
        self.reload_sshd()

    def set_grub_password(self, password, txn):
        if not self._p("/boot/grub2/grub.cfg").exists():
            raise ProvisionError("GRUB configuration /boot/grub2/grub.cfg was not found; lock the boot menu manually")
        txn.protect_file(self._p("/boot/grub2/grub.cfg"))
        txn.protect_file(self._p("/boot/grub2/user.cfg"))
        self.run(["grub2-setpassword"], input_text=f"{password}\n{password}\n")
        self.run(["grub2-mkconfig", "-o", "/boot/grub2/grub.cfg"])
        if not self._p("/boot/grub2/user.cfg").exists():
            raise ProvisionError("grub2-setpassword did not create /boot/grub2/user.cfg")

    def manual_checklist(self):
        return [
            "Set a firmware administrator password and disable booting from removable or network devices.",
            "Verify the firmware boot order cannot be changed without that password.",
            "Boot the machine without the FIDO2 key and confirm the LUKS recovery key unlocks the disk; then boot with each key.",
            "Confirm the GRUB menu cannot be edited without the GRUB password and single-user/rescue entries are unreachable.",
            "Keep every FIDO2 key physically safe and apart from the machine; never set a PIN on them.",
            "Store the LUKS recovery key offline, apart from the machine; treat any use of it as a key compromise and rotate.",
        ]

    # -- undo --------------------------------------------------------------

    def undo(self, op):
        kind = op.get("kind")
        if kind == "unlock_root":
            original = op.get("original")
            if original == "NP":
                if self.root_password_status() != "NP":
                    self.run(["passwd", "-d", "root"], check=False)
                if self.root_password_status() != "NP":
                    raise ProvisionError("could not restore the passwordless root state during rollback")
            elif original == "P" or original is None:
                if self.root_locked():
                    self.run(["passwd", "-u", "root"], check=False)
                if self.root_locked():
                    raise ProvisionError("could not unlock root during rollback")
            # Original L/LK needs no action; lock_root would not have recorded this op.
        elif kind == "chmod":
            os.chmod(op["path"], op["mode"])
        elif kind == "group_add":
            self.run(["gpasswd", "-a", op["user"], op["group"]], check=False)
        elif kind == "unmask_debug_shell":
            self.run(["systemctl", "unmask", "debug-shell.service"], check=False)
        elif kind == "sshd_reload":
            self.reload_sshd()
        elif kind == "stop_broker":
            self.run(["systemctl", "disable", "--now", "admind.service"], check=False)
            self.run(["systemctl", "daemon-reload"], check=False)
        elif kind == "rmdir":
            try:
                os.rmdir(op["path"])
            except OSError:
                pass
        else:
            raise ProvisionError(f"unknown undo operation: {kind!r}")
