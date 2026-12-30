"""admind-doctor: read-only drift verification of a provisioned machine."""

import argparse
import json
import os
import stat
import sys

from . import lifecycle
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
    def __init__(self, adapter, *, offline=False, device=None, secure_boot=None):
        self.adapter = adapter
        self.offline = offline
        self.device = device
        self.secure_boot = secure_boot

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
        if self.offline:
            state = self.secure_boot
            if state is None:
                host_state = getattr(a, "host_secure_boot_state", lambda: None)()
                if host_state is None:
                    warnings.append(
                        "Secure Boot state could not be determined offline; "
                        "pass --secure-boot enabled or --secure-boot disabled"
                    )
                else:
                    state = host_state
            if state is False:
                issues.append("Secure Boot is not enabled")
            try:
                a.check_offline_swap_hibernation()
            except ProvisionError as exc:
                issues.append(str(exc))
        else:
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
        managed_paths = (
            "/usr/local/bin/admin",
            "/usr/libexec/admind-broker",
            "/usr/libexec/admind-keys",
            "/usr/libexec/admind-luks",
            "/usr/libexec/admind-recover",
            "/usr/libexec/admind-doctor",
            "/usr/libexec/admind-provision",
        )
        for path, mode in (
            ("/usr/local/bin/admin", 0o755),
            ("/usr/libexec/admind-broker", 0o755),
            ("/usr/libexec/admind-keys", 0o755),
            ("/usr/libexec/admind-luks", 0o755),
            ("/usr/libexec/admind-recover", 0o755),
            ("/usr/libexec/admind-doctor", 0o755),
            ("/usr/libexec/admind-provision", 0o755),
            ("/etc/systemd/system/admind.service", 0o644),
        ):
            problem = self._file_ok(a.system_path(path), mode)
            if problem:
                issues.append(problem)
        try:
            mismatches = a.selinux_mislabeled(
                [a.system_path(path) for path in (*managed_paths, "/usr/lib/admind", "/etc/admind")]
            )
            for line in mismatches:
                issues.append(f"SELinux label drift: {line}")
        except Exception as exc:
            issues.append(f"SELinux check failed: {exc}")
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
        observed_device = None
        observed_slots = None
        observed_tokens = None
        luks_error = None
        try:
            if self.offline:
                if not self.device:
                    issues.append("offline doctor requires --device to verify LUKS")
                    device = None
                else:
                    device = self.device
            else:
                device = a.luks_device()
            if device is None:
                raise ProvisionError("no LUKS device to inspect")
            observed_device = device
            slots = {str(s) for s in a.luks_slots(device)}
            tokens = a.luks_tokens(device)
            observed_slots = sorted(slots)
            observed_tokens = list(tokens)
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
            luks_error = str(exc)
            if str(exc) != "no LUKS device to inspect":
                issues.append(str(exc))

        # Lifecycle inventory reconciliation is read-only and redacts identifiers.
        manifest_path = a.system_path("/var/lib/admind/provision/manifest.json")
        manifest = None
        raw_manifest = a.read_raw(manifest_path)
        if raw_manifest is None:
            issues.append(
                "provisioning manifest is missing; lifecycle pairing evidence is unavailable"
            )
        else:
            try:
                manifest = json.loads(raw_manifest.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                issues.append(
                    "provisioning manifest is unreadable; lifecycle pairing evidence is unavailable"
                )
        inventory_report = None
        try:
            inventory_report = lifecycle.reconcile_inventory(
                registry,
                device=observed_device,
                slots=observed_slots,
                tokens=observed_tokens,
                manifest=manifest,
                luks_error=luks_error,
            )
        except Exception as exc:
            issues.append(f"inventory drift: lifecycle reconciliation failed ({type(exc).__name__})")
        else:
            for finding in inventory_report["findings"]:
                text = self._inventory_message(finding)
                if finding.get("severity") == "issue":
                    issues.append("inventory drift: " + text)
                else:
                    warnings.append("inventory warning: " + text)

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
        result = {
            "ok": not issues,
            "issues": issues,
            "warnings": warnings,
            "device": config.get("host_id"),
            "user": user_name,
        }
        if inventory_report is not None:
            result["inventory"] = lifecycle.redact_inventory({
                "version": inventory_report["version"],
                "records": inventory_report["records"],
            })
            result["inventory_findings"] = [
                {
                    "code": finding.get("code"),
                    "severity": finding.get("severity"),
                    "record_id": finding.get("record_id"),
                }
                for finding in inventory_report["findings"]
            ]
        return result

    @staticmethod
    def _inventory_message(finding):
        """Format an actionable finding without raw broker/device identifiers."""
        code = finding.get("code") or "unknown"
        record_id = finding.get("record_id")
        subject = f"record {record_id}" if record_id else "inventory"
        messages = {
            "inventory_unreadable": "lifecycle inventory is unreadable; repair the inventory state before reconciling",
            "registry_unavailable": "lifecycle registry is unavailable; broker records could not be verified",
            "luks_unavailable": "LUKS metadata is unavailable; disk records could not be verified",
            "missing_inventory_record": "missing inventory record: broker credential has no lifecycle record",
            "stale_broker_record": "stale broker record: recorded credential is missing from the registry",
            "stale_disk_record": "stale disk record: recorded LUKS slot is missing",
            "stale_disk_slot": "stale manifest mapping: recorded LUKS slot is missing",
            "incomplete_record": "incomplete enrollment: disk evidence is missing",
            "disk_only_slot": "disk-only record: LUKS slot has no paired broker credential",
            "disk_access_still_present": "revoked broker record still has LUKS disk access; wipe the slot separately",
            "missing_registry_record": "missing registry record: manifest maps a credential absent from the registry",
        }
        detail = messages.get(code, "lifecycle inventory drift detected")
        return f"{code} ({subject}): {detail}"


def build_parser():
    parser = argparse.ArgumentParser(prog="admind-doctor", description="Verify admind lock-down (read-only)")
    parser.add_argument("--root", default="/", help="mounted installed root (default /)")
    parser.add_argument("--offline", action="store_true",
                        help="skip live service/socket checks (use from a recovery medium)")
    parser.add_argument("--device", default=None,
                        help="LUKS backing device of the installed root (required with --offline)")
    parser.add_argument("--secure-boot", choices=("auto", "enabled", "disabled"), default="auto",
                        help="Secure Boot state to assume offline (default: read the live host)")
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv=None, *, allow_non_root=False):
    parser = build_parser()
    args = parser.parse_args(argv)
    if os.geteuid() != 0 and not allow_non_root:
        parser.error("admind-doctor must run as root")
    if args.offline and not args.device:
        parser.error("--offline requires --device")
    adapter = FedoraAdapter(root=args.root)
    secure_boot = {"auto": None, "enabled": True, "disabled": False}[args.secure_boot]
    result = Doctor(
        adapter, offline=args.offline, device=args.device, secure_boot=secure_boot,
    ).check()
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
