"""admind-doctor: read-only drift verification of a provisioned machine."""

import argparse
import json
import os
import stat
import sys

from .provision.base import ProvisionError
from .provision.fedora import FedoraAdapter


def token_keyslots(token):
    slots = set()
    if isinstance(token.get("keyslots"), list):
        slots.update(str(s) for s in token["keyslots"])
    if "keyslot" in token:
        slots.add(str(token["keyslot"]))
    return slots


class Doctor:
    def __init__(self, adapter, *, offline=False):
        self.adapter = adapter
        self.offline = offline

    def _file_ok(self, path, expected_mode=None):
        if not self.adapter.path_exists(path):
            return f"missing file: {path}"
        st = os.stat(path)
        mode = stat.S_IMODE(st.st_mode)
        if expected_mode is not None and mode != expected_mode:
            return f"{path} has mode {mode:o}, expected {expected_mode:o}"
        if os.geteuid() == 0 and st.st_uid != 0:
            return f"{path} is not owned by root"
        return None

    def check(self):
        a = self.adapter
        issues = []
        warnings = []
        a.check_platform()

        config_path = a.system_path("/etc/admind/config.json")
        config = None
        try:
            raw = a.read_raw(config_path)
            config = json.loads(raw.decode("utf-8")) if raw is not None else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            config = None
        if not isinstance(config, dict):
            issues.append("missing or unreadable /etc/admind/config.json")
            config = {}
        else:
            problem = self._file_ok(config_path, 0o600)
            if problem:
                issues.append(problem)
        request_uid = config.get("request_uid")
        if not isinstance(request_uid, int) or isinstance(request_uid, bool) or request_uid <= 0:
            issues.append("config request_uid is missing or invalid")
            request_uid = None

        user_info = None
        if request_uid is not None:
            try:
                user_info = a.lookup_user(request_uid)
            except ProvisionError as exc:
                issues.append(f"configured requester account not found: {exc}")
        user_name = user_info["name"] if user_info else None

        # Root and human admin paths.
        try:
            if not a.root_locked():
                issues.append("root password is not locked")
        except ProvisionError as exc:
            issues.append(f"cannot verify root lock status: {exc}")
        if user_name:
            for item in a.other_admin_users(user_name):
                issues.append(f"other administrator: {item}")
            for group in a.admin_groups_of(user_name):
                issues.append(f"{user_name} is still in admin-equivalent group {group}")
            for item in a.polkit_admin_rules(user_name):
                issues.append(f"local polkit rule grants admin: {item}")
        for item in a.nopasswd_rules():
            issues.append(f"NOPASSWD sudo rule: {item}")
        for item in a.root_autologin():
            issues.append(f"root autologin configured: {item}")
        for path in a.setuid_files():
            issues.append(f"setuid remains on {path}")
        if not a.debug_shell_masked():
            warnings.append("debug-shell.service is not masked")
        if a.sshd_installed() and not a.sshd_dropin_ok():
            issues.append("sshd PermitRootLogin no drop-in is missing")
        try:
            a.check_secure_boot()
        except ProvisionError as exc:
            issues.append(str(exc))
        try:
            a.check_swap_hibernation()
        except ProvisionError as exc:
            issues.append(str(exc))
        if not a.path_exists(a.system_path("/boot/grub2/user.cfg")):
            issues.append("GRUB password file /boot/grub2/user.cfg is missing")

        # Broker installation and registry.
        for path, mode in (
            ("/usr/local/bin/admin", 0o755),
            ("/usr/libexec/admind-broker", 0o755),
            ("/usr/libexec/admind-keys", 0o755),
            ("/usr/libexec/admind-luks", 0o755),
            ("/usr/libexec/admind-recover", 0o755),
            ("/usr/libexec/admind-doctor", 0o755),
            ("/etc/systemd/system/admind.service", 0o644),
        ):
            problem = self._file_ok(a.system_path(path), mode)
            if problem:
                issues.append(problem)
        registry = a.registry()
        problem = self._file_ok(registry.path, 0o600)
        if problem:
            issues.append(problem)
        else:
            try:
                active = registry.active()
                if not active:
                    issues.append("no active credentials in the registry")
                for entry in active:
                    if entry["role"] != "admin":
                        warnings.append(f"credential {entry['label']!r} has non-admin role {entry['role']}")
            except Exception as exc:
                issues.append(f"registry unreadable: {exc}")
        audit_file = a.audit_path()
        if a.path_exists(audit_file):
            problem = self._file_ok(audit_file, 0o600)
            if problem:
                issues.append(problem)
        else:
            warnings.append("audit log does not exist yet (no approved command has run)")

        # LUKS: FIDO2 + recovery only, no TPM or passphrase bypass.
        try:
            device = a.luks_device()
            slots = {str(s) for s in a.luks_slots(device)}
            tokens = a.luks_tokens(device)
            token_types = [t.get("type") for t in tokens]
            if "systemd-fido2" not in token_types:
                issues.append("no systemd-fido2 LUKS token is enrolled")
            if "systemd-recovery" not in token_types:
                issues.append("no systemd-recovery LUKS token is enrolled")
            if "systemd-tpm2" in token_types:
                issues.append("systemd-tpm2 LUKS token present: the disk can unlock without a key touch")
            referenced = set()
            for token in tokens:
                referenced.update(token_keyslots(token))
            for slot in sorted(slots - referenced):
                issues.append(f"LUKS keyslot {slot} is not bound to a FIDO2 or recovery token")
            if not slots:
                issues.append("LUKS has no keyslots")
        except ProvisionError as exc:
            issues.append(str(exc))

        # Live service checks.
        if not self.offline:
            if not a.service_active():
                issues.append("admind.service is not active")
            socket_path = a.system_path("/run/admind/sock")
            if not a.path_exists(socket_path):
                issues.append("broker socket /run/admind/sock is missing")
            else:
                st = os.stat(socket_path)
                mode = stat.S_IMODE(st.st_mode)
                if mode & 0o077:
                    issues.append(f"broker socket mode {mode:o} is too broad")
                if os.geteuid() == 0 and request_uid is not None and st.st_uid != request_uid:
                    issues.append("broker socket is not owned by the configured requester")
        return {"ok": not issues, "issues": issues, "warnings": warnings,
                "device": config.get("host_id"), "user": user_name}


def build_parser():
    parser = argparse.ArgumentParser(prog="admind-doctor", description="Verify admind lock-down (read-only)")
    parser.add_argument("--root", default="/", help="mounted installed root (default /)")
    parser.add_argument("--offline", action="store_true",
                        help="skip live service/socket checks (use from a recovery medium)")
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if os.geteuid() != 0 and not os.environ.get("ADMIND_DOCTOR_ALLOW_NON_ROOT"):
        parser.error("admind-doctor must run as root")
    adapter = FedoraAdapter(root=args.root)
    result = Doctor(adapter, offline=args.offline).check()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        if result["ok"]:
            print("admind-doctor: no drift detected")
        for issue in result["issues"]:
            print(f"ISSUE: {issue}")
        for warning in result["warnings"]:
            print(f"WARN: {warning}")
        if result["ok"] and not result["warnings"]:
            print(f"Verified requester: {result['user']}")
        elif not result["ok"]:
            print("admind-doctor: drift detected")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
