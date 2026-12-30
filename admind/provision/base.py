"""Provisioning orchestration and transactional rollback (distro-neutral)."""

import getpass
import json
from pathlib import Path

from .. import lifecycle
from ..registry import RegistryError


class ProvisionError(RuntimeError):
    pass


MANIFEST_VERSION = 1
PHASE_IN_PROGRESS = "in-progress"
PHASE_WIPING_OLD_SLOTS = "wiping-old-slots"
PHASE_COMMITTED = "committed"
PHASES = (PHASE_IN_PROGRESS, PHASE_WIPING_OLD_SLOTS, PHASE_COMMITTED)
PHASE_TRANSITIONS = {
    PHASE_IN_PROGRESS: frozenset({PHASE_WIPING_OLD_SLOTS, PHASE_COMMITTED}),
    PHASE_WIPING_OLD_SLOTS: frozenset({PHASE_COMMITTED}),
    PHASE_COMMITTED: frozenset(),
}
KNOWN_UNDO_KINDS = frozenset({
    "file", "unlock_root", "chmod", "group_add", "unmask_debug_shell",
    "sshd_reload", "stop_broker", "rmdir",
})


class Console:
    def print(self, text=""):
        print(text, flush=True)

    def prompt(self, text):
        return input(text)

    def secret(self, text):
        return getpass.getpass(text)


class Transaction:
    """Records every reversible mutation and persists a manifest for restore."""

    def __init__(self, adapter, state_dir, user, manifest=None):
        self.adapter = adapter
        self.state_dir = Path(state_dir)
        self.user = user
        if manifest is None:
            self.manifest = {
                "version": MANIFEST_VERSION,
                "phase": PHASE_IN_PROGRESS,
                "user": user,
                "ops": [],
                "luks_device": None,
                "luks_slots": [],
            }
            self._backup_index = 0
        else:
            validate_manifest(manifest)
            self.manifest = manifest
            self._backup_index = sum(1 for op in manifest["ops"] if op.get("kind") == "file")

    def save(self):
        validate_manifest(self.manifest)
        payload = json.dumps(self.manifest, sort_keys=True, indent=2).encode("utf-8") + b"\n"
        self.adapter.write_raw(self.state_dir / "manifest.json", payload, 0o600)

    def set_phase(self, phase):
        """Validate and persist a phase transition before the next risky step."""
        current = self.manifest.get("phase")
        if current not in PHASE_TRANSITIONS:
            raise ProvisionError(f"unknown provisioning phase: {current!r}")
        if phase not in PHASE_TRANSITIONS[current]:
            raise ProvisionError(
                f"invalid provisioning phase transition: {current!r} -> {phase!r}"
            )
        self.manifest["phase"] = phase
        self.save()

    def _backup(self, path):
        data = self.adapter.read_raw(Path(path))
        if data is None:
            return None, False
        name = f"backup-{self._backup_index:04d}"
        self._backup_index += 1
        self.adapter.write_raw(self.state_dir / "backups" / name, data, 0o600)
        return name, True

    @staticmethod
    def _original_mode(adapter, path, existed):
        if not existed:
            return None
        try:
            return adapter.stat_mode(Path(path))
        except OSError:
            return None

    def ensure_dir(self, path, mode=0o755):
        path = Path(path)
        if self.adapter.path_exists(path):
            if not self.adapter.is_dir(path):
                raise ProvisionError(f"{path} exists and is not a directory")
            return
        self.adapter.mkdir_raw(path, mode)
        self.manifest["ops"].append({"kind": "rmdir", "path": str(path)})
        self.save()

    def write_file(self, path, data, mode=0o644):
        path = Path(path)
        if isinstance(data, str):
            data = data.encode("utf-8")
        backup, existed = self._backup(path)
        orig_mode = self._original_mode(self.adapter, path, existed)
        self.manifest["ops"].append({
            "kind": "file",
            "path": str(path),
            "existed": existed,
            "backup": backup,
            "orig_mode": orig_mode,
            "mode": mode,
        })
        self.adapter.write_raw(path, data, mode)
        self.save()

    def protect_file(self, path):
        """Record a backup before an external command modifies the file."""
        path = Path(path)
        backup, existed = self._backup(path)
        orig_mode = self._original_mode(self.adapter, path, existed)
        self.manifest["ops"].append({
            "kind": "file",
            "path": str(path),
            "existed": existed,
            "backup": backup,
            "orig_mode": orig_mode,
            "mode": orig_mode,
        })
        self.save()

    def expect_created(self, path):
        path = Path(path)
        if self.adapter.path_exists(path):
            self.protect_file(path)
            return
        self.manifest["ops"].append({
            "kind": "file",
            "path": str(path),
            "existed": False,
            "backup": None,
            "orig_mode": None,
            "mode": None,
        })
        self.save()

    def delete_file(self, path):
        path = Path(path)
        backup, existed = self._backup(path)
        if not existed:
            return
        orig_mode = self._original_mode(self.adapter, path, True)
        self.manifest["ops"].append({
            "kind": "file",
            "path": str(path),
            "existed": True,
            "backup": backup,
            "orig_mode": orig_mode,
            "mode": None,
        })
        self.adapter.remove_raw(path)
        self.save()

    def add_op(self, op):
        self.manifest["ops"].append(op)
        self.save()

    def record_luks_slot(self, device, slots):
        self.manifest["luks_device"] = str(device)
        for slot in slots:
            slot = str(slot)
            if slot not in self.manifest["luks_slots"]:
                self.manifest["luks_slots"].append(slot)
        self.save()


def validate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ProvisionError("invalid provisioning manifest: expected a JSON object")
    if manifest.get("version") != MANIFEST_VERSION:
        raise ProvisionError(
            f"invalid provisioning manifest: unsupported version {manifest.get('version')!r}"
        )
    phase = manifest.get("phase")
    if phase not in PHASES:
        raise ProvisionError(f"invalid provisioning manifest: unknown phase {phase!r}")
    user = manifest.get("user")
    if not isinstance(user, str) or not user:
        raise ProvisionError("invalid provisioning manifest: missing user")
    ops = manifest.get("ops")
    if not isinstance(ops, list):
        raise ProvisionError("invalid provisioning manifest: ops must be a list")
    for op in ops:
        if not isinstance(op, dict) or not isinstance(op.get("kind"), str):
            raise ProvisionError("invalid provisioning manifest: malformed operation record")
    device = manifest.get("luks_device")
    if device is not None and not isinstance(device, str):
        raise ProvisionError("invalid provisioning manifest: luks_device must be a string or null")
    slots = manifest.get("luks_slots")
    if not isinstance(slots, list) or any(not isinstance(slot, str) or not slot for slot in slots):
        raise ProvisionError("invalid provisioning manifest: luks_slots must be a list of slot ids")
    if phase == PHASE_WIPING_OLD_SLOTS:
        pending = manifest.get("luks_old_slots_pending")
        if not isinstance(pending, list) or any(
            not isinstance(slot, str) or not slot for slot in pending
        ):
            raise ProvisionError(
                "invalid provisioning manifest: wiping-old-slots requires luks_old_slots_pending"
            )
        if not device or not slots:
            raise ProvisionError(
                "invalid provisioning manifest: wiping-old-slots requires recorded new LUKS slots"
            )
    return manifest


def _load_manifest(adapter, state_dir):
    raw = adapter.read_raw(Path(state_dir) / "manifest.json")
    if raw is None:
        raise ProvisionError(f"no provisioning manifest in {state_dir}")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProvisionError(f"cannot read provisioning manifest: {exc}") from exc
    return validate_manifest(manifest)


def _validate_rollback_inputs(adapter, state_dir, manifest, *, check_unlock_path=True):
    """Reject ambiguous state before any destructive rollback operation runs."""
    state_dir = Path(state_dir)
    for op in manifest.get("ops", []):
        kind = op.get("kind")
        if kind not in KNOWN_UNDO_KINDS:
            raise ProvisionError(
                f"cannot roll back unknown operation kind {kind!r}; state kept in {state_dir}"
            )
        if kind == "file":
            if not isinstance(op.get("path"), str) or not op["path"]:
                raise ProvisionError("invalid provisioning manifest: file operation missing path")
            if not isinstance(op.get("existed"), bool):
                raise ProvisionError("invalid provisioning manifest: file operation missing existed")
            if op["existed"]:
                backup = op.get("backup")
                if not isinstance(backup, str) or not backup:
                    raise ProvisionError("invalid provisioning manifest: file backup missing")
                if adapter.read_raw(state_dir / "backups" / backup) is None:
                    raise ProvisionError(
                        f"rollback backup is missing: {backup}; state kept in {state_dir}"
                    )
    device = manifest.get("luks_device")
    added = {str(slot) for slot in manifest.get("luks_slots", [])}
    if check_unlock_path and device and added:
        try:
            current = {str(slot) for slot in adapter.luks_slots(device)}
        except Exception as exc:
            raise ProvisionError(
                f"cannot verify LUKS unlock path during rollback: {exc}; state kept in {state_dir}"
            ) from exc
        preserved = current - added
        if not preserved:
            raise ProvisionError(
                "refusing rollback: no pre-existing LUKS keyslot remains to preserve "
                f"unlock access on {device}; inspect state in {state_dir}"
            )


def _undo_manifest(adapter, state_dir, manifest, *, wipe_luks):
    state_dir = Path(state_dir)
    errors = []
    for op in reversed(manifest.get("ops", [])):
        kind = op.get("kind")
        try:
            if kind == "file":
                path = Path(op["path"])
                if op.get("existed"):
                    data = adapter.read_raw(state_dir / "backups" / op["backup"])
                    if data is None:
                        raise ProvisionError("backup is missing")
                    mode = op.get("orig_mode")
                    adapter.write_raw(path, data, 0o600 if mode is None else mode)
                else:
                    adapter.remove_raw(path)
            else:
                adapter.undo(op)
        except Exception as exc:  # collect and continue; state is kept on error
            errors.append(f"{kind} {op.get('path', '')}: {exc}")
    if wipe_luks:
        device = manifest.get("luks_device")
        slots = manifest.get("luks_slots") or []
        if device and slots:
            try:
                current = {str(s) for s in adapter.luks_slots(device)}
            except Exception:
                current = {str(s) for s in slots}
            for slot in reversed(slots):
                if str(slot) in current:
                    try:
                        adapter.luks_wipe_slot(device, slot)
                    except Exception as exc:
                        errors.append(f"luks slot {slot}: {exc}")
    return errors


def rollback(adapter, state_dir):
    """Undo a reversible provisioning transaction from its on-disk manifest."""
    state_dir = Path(state_dir)
    manifest = _load_manifest(adapter, state_dir)
    phase = manifest.get("phase")
    if phase == PHASE_COMMITTED:
        raise ProvisionError(
            "refusing to roll back a committed provisioning; the new keyslots are the only way to unlock the disk"
        )
    if phase == PHASE_WIPING_OLD_SLOTS:
        raise ProvisionError(
            "refusing to roll back an irreversible provisioning phase ('wiping-old-slots'); "
            f"the manifest still records pre-existing slots pending removal; state kept in {state_dir}"
        )
    if phase != PHASE_IN_PROGRESS:
        raise ProvisionError(
            f"refusing to roll back unrecognized provisioning phase {phase!r}; state kept in {state_dir}"
        )
    _validate_rollback_inputs(adapter, state_dir, manifest)
    errors = _undo_manifest(adapter, state_dir, manifest, wipe_luks=True)
    if errors:
        raise ProvisionError(
            "rollback incomplete; state kept in "
            + str(state_dir) + ": " + "; ".join(errors)
        )
    try:
        adapter.remove_tree(state_dir)
    except Exception as exc:
        raise ProvisionError(
            f"rollback completed but state could not be removed from {state_dir}: {exc}"
        ) from exc


def uninstall(adapter):
    """Remove admind and restore the pre-provisioning admin configuration.

    LUKS FIDO2 and recovery keyslots are deliberately kept: the old keyslots were
    irreversibly wiped during provisioning, so removing the new slots would make the
    disk unrecoverable.
    """
    state_dir = adapter.state_dir()
    manifest = _load_manifest(adapter, state_dir)
    if manifest.get("phase") != PHASE_COMMITTED:
        raise ProvisionError(
            "uninstall requires a committed provisioning state; use restore for an incomplete transaction"
        )
    _validate_rollback_inputs(adapter, state_dir, manifest, check_unlock_path=False)
    errors = _undo_manifest(adapter, state_dir, manifest, wipe_luks=False)
    if errors:
        raise ProvisionError(
            "uninstall incomplete; state kept in "
            + str(state_dir) + ": " + "; ".join(errors)
        )
    adapter.remove_tree(state_dir)
    return manifest


class Provisioner:
    def __init__(self, adapter, *, console=None):
        self.adapter = adapter
        self.console = console or Console()

    # -- inspection --------------------------------------------------------

    def preflight(self, user, *, allow_existing_state=False):
        a = self.adapter
        a.check_platform()
        a.require_root()
        a.check_required_tools()
        user_info = a.lookup_user(user)
        if not allow_existing_state and a.state_exists():
            raise ProvisionError(
                f"provisioning state already exists at {a.state_dir()}; "
                "the machine is already provisioned or needs 'admind-provision restore'"
            )
        device = a.luks_device()
        a.luks_slots(device)
        tokens = a.luks_tokens(device)
        for token in tokens:
            kind = token.get("type")
            if kind in ("systemd-fido2", "systemd-recovery", "systemd-tpm2"):
                raise ProvisionError(
                    f"LUKS already has a {kind} token; remove or review it before provisioning"
                )
        a.check_storage_encryption()
        a.check_swap_hibernation()
        a.check_secure_boot()
        issues = []
        issues.extend(f"other administrator: {item}" for item in a.other_admin_users(user_info["name"]))
        issues.extend(f"NOPASSWD sudo rule: {item}" for item in a.nopasswd_rules())
        issues.extend(f"local polkit rule grants admin: {item}" for item in a.polkit_admin_rules(user_info["name"]))
        issues.extend(f"root autologin configured: {item}" for item in a.root_autologin())
        if issues:
            raise ProvisionError("preflight refused: " + "; ".join(issues))
        return {
            "user": user_info,
            "device": device,
            "initial_slots": {str(s) for s in a.luks_slots(device)},
            "initial_tokens": tokens,
        }

    def plan(self, user, *, key_count=1, prefix=""):
        a = self.adapter
        a.check_platform()
        a.require_root()
        if a.state_exists():
            return [
                f"Provisioning state already exists at {a.state_dir()}; this machine is "
                "already provisioned or an earlier transaction needs restore/uninstall."
            ]
        ctx = self.preflight(user, allow_existing_state=True)
        user_info = ctx["user"]
        lines = []
        lines.extend([
            f"1. Install admind broker, client, units and config under {prefix} (request uid {user_info['uid']}).",
            f"2. Enroll {key_count} FIDO2 key(s): broker credentials plus LUKS2 touch-only keyslots on {ctx['device']}.",
            "3. Ask for the existing LUKS passphrase (to modify keyslots), generate a LUKS recovery key, show it once, require typed confirmation and test it.",
            "4. Start the broker and self-test approval with each enrolled key (/usr/bin/id -u).",
            f"5. Lock root; remove {user_info['name']} from admin-equivalent groups; remove setuid from su/sudo/pkexec.",
            "6. Set a GRUB password and rebuild the GRUB config; install sshd PermitRootLogin no drop-in if sshd is present.",
            "7. Mask debug-shell; verify the lock-down; remove pre-existing LUKS keyslots only after typing WIPE.",
            "8. Commit state and print the manual hardware checklist (firmware password, boot order, recovery boot test).",
            f"Admin groups on {user_info['name']}: {', '.join(a.admin_groups_of(user_info['name'])) or 'none'}",
            f"Setuid files: {', '.join(a.setuid_files()) or 'none'}",
            f"Root already locked: {a.root_locked()}",
            f"debug-shell masked: {a.debug_shell_masked()}",
        ])
        if ctx["initial_slots"]:
            lines.append(f"Existing LUKS keyslots that would be wiped after confirmation: {', '.join(sorted(ctx['initial_slots']))}")
        return lines

    # -- apply / restore ---------------------------------------------------

    def apply(self, user, *, key_count=1, enroller=None):
        if not isinstance(key_count, int) or isinstance(key_count, bool) or not 1 <= key_count <= 8:
            raise ProvisionError("key_count must be between 1 and 8")
        ctx = self.preflight(user)
        a = self.adapter
        user_info = ctx["user"]
        device = ctx["device"]
        passphrase = self.console.secret(
            "Existing LUKS passphrase (required to add keyslots; hidden): "
        )
        if not passphrase:
            raise ProvisionError("the existing LUKS passphrase is required to enroll keyslots")
        unlock_key = passphrase.encode("utf-8")
        state_dir = a.init_state(user_info["name"])
        txn = Transaction(a, state_dir, user_info["name"])
        txn.save()
        irreversible = False
        try:
            a.install_broker(txn, user_info)
            registry = a.registry()
            audit_path = a.audit_path()
            txn.expect_created(registry.path)
            txn.expect_created(Path(str(registry.path) + ".lock"))
            txn.expect_created(audit_path)
            txn.expect_created(Path(str(audit_path) + ".lock"))
            enrolled_entries = []
            enrollments = []
            for index in range(1, key_count + 1):
                label = f"admin key {index}"
                self.console.print(
                    f"Enroll key {index} of {key_count}: connect only this key, then touch it."
                )
                exclude = [entry["id"] for entry in registry.active()]
                try:
                    credential = (enroller or a.enroll_broker_key)(label, exclude)
                except Exception as exc:
                    raise ProvisionError(f"broker key enrollment failed: {exc}") from exc
                try:
                    entry = lifecycle.enroll_key(
                        registry,
                        credential_id=credential["credential_id"],
                        public_key=credential["public_key"],
                        label=label,
                        audit_path=str(audit_path),
                    )
                except (RegistryError, KeyError, TypeError) as exc:
                    raise ProvisionError(f"could not store credential: {exc}") from exc
                enrolled_entries.append(entry)
                before = {str(s) for s in a.luks_slots(device)}
                a.luks_enroll_fido2(device, label=label, unlock_key=unlock_key)
                after = {str(s) for s in a.luks_slots(device)}
                new_slots = sorted(after - before)
                if not new_slots:
                    raise ProvisionError("LUKS enrollment did not create a new keyslot")
                txn.record_luks_slot(device, new_slots)
                enrollments.append({
                    "credential_id": entry["id"], "label": label, "luks_slots": new_slots,
                })

            before = {str(s) for s in a.luks_slots(device)}
            recovery_key = a.luks_enroll_recovery(device, unlock_key=unlock_key)
            after = {str(s) for s in a.luks_slots(device)}
            recovery_slots = sorted(after - before)
            if not recovery_slots:
                raise ProvisionError("LUKS recovery enrollment did not create a new keyslot")
            txn.record_luks_slot(device, recovery_slots)
            if not isinstance(recovery_key, str) or not recovery_key:
                raise ProvisionError("no LUKS recovery key was returned")
            self.console.print("LUKS recovery key (record it and store it offline, apart from this machine):")
            self.console.print(f"  {recovery_key}")
            typed = self.console.prompt("Type the recovery key back to confirm it was recorded: ").strip()
            if typed != recovery_key:
                raise ProvisionError("recovery key was not confirmed")
            a.verify_recovery_key(device, recovery_key)

            a.start_broker(txn)
            for index in range(1, key_count + 1):
                self.console.print(
                    f"Self-test key {index}: connect only key {index}, then touch it to run /usr/bin/id -u."
                )
                a.self_test_broker(user_info)

            a.lock_root(txn)
            for group in a.admin_groups_of(user_info["name"]):
                a.remove_from_admin_group(user_info["name"], group, txn)
            for path in a.setuid_files():
                a.remove_setuid(path, txn)
            if a.sshd_installed():
                a.install_sshd_dropin(txn)
            if not a.debug_shell_masked():
                a.mask_debug_shell(txn)

            password = self.console.secret("Set a GRUB password (locks boot menu editing; required): ")
            if not password:
                raise ProvisionError("a non-empty GRUB password is required")
            if self.console.secret("Repeat GRUB password: ") != password:
                raise ProvisionError("GRUB passwords did not match")
            a.set_grub_password(password, txn)

            self._final_verify(ctx, txn)

            added = {str(s) for s in txn.manifest["luks_slots"]}
            old_slots = sorted(ctx["initial_slots"] - added)
            if old_slots:
                answer = self.console.prompt(
                    "Pre-existing LUKS keyslots " + ", ".join(old_slots)
                    + " would unlock the disk without a key. Type WIPE to remove them now: "
                )
                if answer.strip() != "WIPE":
                    raise ProvisionError("provisioning aborted: pre-existing LUKS keyslots were not removed")
                txn.manifest["luks_old_slots_pending"] = list(old_slots)
                txn.set_phase(PHASE_WIPING_OLD_SLOTS)
                irreversible = True
                for slot in old_slots:
                    a.luks_wipe_slot(device, slot, unlock_key=unlock_key)
                remaining = {str(s) for s in a.luks_slots(device)} & set(old_slots)
                if remaining:
                    raise ProvisionError(
                        "old LUKS keyslots could not all be removed: " + ", ".join(sorted(remaining))
                    )

            txn.manifest["luks_old_slots_wiped"] = old_slots
            txn.manifest["keys"] = [entry["id"] for entry in enrolled_entries]
            txn.manifest["enrollments"] = enrollments
            txn.manifest["recovery_slots"] = recovery_slots
            txn.set_phase(PHASE_COMMITTED)
            return {
                "user": user_info,
                "device": device,
                "added_slots": list(txn.manifest["luks_slots"]),
                "wiped_slots": old_slots,
                "checklist": a.manual_checklist(),
                "state_dir": str(state_dir),
            }
        except BaseException as exc:
            phase = txn.manifest.get("phase")
            if irreversible or phase != PHASE_IN_PROGRESS:
                raise ProvisionError(
                    f"provisioning failed while removing old LUKS keyslots ({phase}): {exc}; "
                    f"no rollback was attempted; state kept in {state_dir}"
                ) from exc
            try:
                rollback(a, state_dir)
            except Exception as rollback_exc:
                raise ProvisionError(
                    f"provisioning failed ({exc}) and rollback failed ({rollback_exc}); inspect {state_dir}"
                ) from exc
            raise

    def _final_verify(self, ctx, txn):
        a = self.adapter
        user_name = ctx["user"]["name"]
        problems = []
        if not a.root_locked():
            problems.append("root is not locked")
        groups = a.admin_groups_of(user_name)
        if groups:
            problems.append("still in admin groups: " + ", ".join(groups))
        setuid = a.setuid_files()
        if setuid:
            problems.append("setuid still present: " + ", ".join(setuid))
        if not a.debug_shell_masked():
            problems.append("debug-shell is not masked")
        if a.sshd_installed() and not a.sshd_dropin_ok():
            problems.append("sshd PermitRootLogin drop-in missing")
        if not a.service_active():
            problems.append("admind.service is not active")
        try:
            active = a.registry().active()
        except Exception as exc:
            problems.append(f"registry unreadable: {exc}")
            active = []
        if not active:
            problems.append("no active credentials in registry")
        slots = {str(s) for s in a.luks_slots(ctx["device"])}
        for slot in txn.manifest.get("luks_slots", []):
            if str(slot) not in slots:
                problems.append(f"LUKS keyslot {slot} is missing")
        if problems:
            raise ProvisionError("final verification failed: " + "; ".join(problems))

    def restore(self):
        a = self.adapter
        a.check_platform()
        a.require_root()
        if not a.state_exists():
            raise ProvisionError("no provisioning state to restore")
        rollback(a, a.state_dir())

    def upgrade(self):
        """Reinstall broker files/units/config in place, keeping registry and keyslots."""
        a = self.adapter
        a.check_platform()
        a.require_root()
        a.check_required_tools()
        if not a.state_exists():
            raise ProvisionError("no committed provisioning state; run apply first")
        manifest = _load_manifest(a, a.state_dir())
        if manifest.get("phase") != "committed":
            raise ProvisionError("provisioning state is incomplete; run restore first")
        raw_config = a.read_raw(a.system_path("/etc/admind/config.json"))
        if raw_config is None:
            raise ProvisionError("missing /etc/admind/config.json; cannot upgrade")
        try:
            config = json.loads(raw_config.decode("utf-8"))
            request_uid = config["request_uid"]
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ProvisionError(f"cannot read /etc/admind/config.json: {exc}") from exc
        user_info = a.lookup_user(request_uid)
        state_dir = a.init_upgrade_state(user_info["name"])
        txn = Transaction(a, state_dir, user_info["name"])
        txn.save()
        try:
            a.install_broker(txn, user_info)
            a.run(["systemctl", "daemon-reload"])
            a.restart_broker()
        except BaseException as exc:
            try:
                rollback(a, state_dir)
            except Exception as rollback_exc:
                raise ProvisionError(
                    f"upgrade failed ({exc}) and rollback failed ({rollback_exc}); inspect {state_dir}"
                ) from exc
            try:
                a.run(["systemctl", "daemon-reload"], check=False)
                a.restart_broker(check=False)
            except Exception:
                pass
            raise ProvisionError(f"upgrade failed and was rolled back: {exc}") from exc
        a.remove_tree(state_dir)
        return {"user": user_info, "restarted": True, "config": config}

    def uninstall(self):
        a = self.adapter
        a.check_platform()
        a.require_root()
        if not a.state_exists():
            raise ProvisionError("no provisioning state to uninstall")
        a.run(["systemctl", "daemon-reload"], check=False)
        manifest = uninstall(a)
        return {"user": manifest.get("user"), "luks_slots_kept": manifest.get("luks_slots", [])}
