"""admind-recover: offline key management for the LUKS recovery-key path.

Boot a trusted medium, unlock and mount the installed root using the LUKS
recovery key, then run this module with --root pointing at that mount. It only
manages keys: list, enroll, revoke, wipe a LUKS keyslot. It never opens a shell.
"""

import argparse
import json
import os
import sys

from . import audit, lifecycle
from .provision.fedora import FedoraAdapter
from .registry import RegistryError


class RecoveryError(RuntimeError):
    pass


class RecoveryTool:
    def __init__(self, adapter, *, device=None, backend_factory=None, audit_path=None, unlock_key=None):
        self.adapter = adapter
        self.device = device
        self.backend_factory = backend_factory
        self.unlock_key = unlock_key
        self.audit_path = audit_path if audit_path is not None else adapter.audit_path()

    def _audit(self, event, **fields):
        audit.append(self.audit_path, event, **fields)

    def _backend(self):
        if self.backend_factory is not None:
            return self.backend_factory()
        from .fido2_backend import Fido2Authenticator

        return Fido2Authenticator()

    def list(self):
        result = {"credentials": lifecycle.list_keys(self.adapter.registry())}
        if self.device:
            result["device"] = self.device
            result["luks_slots"] = sorted(self.adapter.luks_slots(self.device))
        return result

    def enroll(self, label, *, with_luks=True):
        registry = self.adapter.registry()
        exclude = [entry["id"] for entry in registry.active()]
        backend = self._backend()
        credential = backend.enroll(label, exclude_ids=exclude)
        entry = lifecycle.enroll_key(
            registry,
            credential_id=credential["credential_id"],
            public_key=credential["public_key"],
            label=label,
            audit_path=str(self.audit_path),
        )
        luks_slots = []
        before = set()
        if with_luks and self.device:
            try:
                before = set(self.adapter.luks_slots(self.device))
                self.adapter.luks_enroll_fido2(
                    self.device, label=label, unlock_key=self.unlock_key,
                )
                after = set(self.adapter.luks_slots(self.device))
                luks_slots = sorted(after - before)
                if not luks_slots:
                    raise RecoveryError("LUKS enrollment did not create a new keyslot")
            except BaseException as exc:
                self._rollback_enrollment(entry["id"], before, reason=str(exc))
                raise
        self._audit("recovery.enroll", credential_id=entry["id"], label=label,
                    device=self.device, luks_slots=luks_slots)
        return {"credential": entry, "luks_slots": luks_slots}

    def _rollback_enrollment(self, credential_id, before_slots, *, reason):
        """Undo a partial enrollment: wipe new LUKS slots and remove the registry entry."""
        try:
            if self.device:
                after = {str(s) for s in self.adapter.luks_slots(self.device)}
                for slot in sorted(after - {str(s) for s in before_slots}):
                    self.adapter.luks_wipe_slot(self.device, slot, unlock_key=self.unlock_key)
        except Exception:
            pass
        try:
            self.adapter.registry().remove(credential_id)
        except Exception:
            pass
        try:
            self._audit("recovery.rollback", credential_id=credential_id, reason=reason)
        except Exception:
            pass

    def revoke(self, credential_id):
        entry = lifecycle.revoke_key(
            self.adapter.registry(), credential_id, audit_path=str(self.audit_path),
        )
        self._audit("recovery.revoke", credential_id=entry["id"], label=entry["label"])
        return entry

    def wipe_slot(self, slot, *, force=False):
        if not self.device:
            raise RecoveryError("--device is required to wipe a LUKS keyslot")
        slots = {str(s) for s in self.adapter.luks_slots(self.device)}
        slot = str(slot)
        if slot not in slots:
            raise RecoveryError(f"LUKS keyslot {slot} does not exist")
        if len(slots) <= 1 and not force:
            raise RecoveryError("refusing to wipe the last LUKS keyslot (use --force to override)")
        self.adapter.luks_wipe_slot(self.device, slot, unlock_key=self.unlock_key)
        remaining = sorted({str(s) for s in self.adapter.luks_slots(self.device)})
        self._audit("recovery.wipe_slot", device=self.device, slot=slot, remaining=remaining)
        return remaining


def build_parser():
    parser = argparse.ArgumentParser(
        prog="admind-recover",
        description="Offline admind key management after unlocking LUKS with the recovery key.",
    )
    parser.add_argument("--root", default="/", help="mounted installed root (default /)")
    parser.add_argument("--device", default=None, help="LUKS backing device for slot operations")
    parser.add_argument("--unlock-key-file", default=None,
                        help="file containing the recovery key or existing LUKS passphrase (prompted if omitted in a TTY)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list enrolled broker credentials (and LUKS slots with --device)")
    p_enroll = sub.add_parser("enroll", help="enroll a new FIDO2 key (touch twice)")
    p_enroll.add_argument("--label", required=True)
    p_enroll.add_argument("--registry-only", action="store_true",
                          help="do not add a LUKS keyslot (use when --device is omitted)")
    p_revoke = sub.add_parser("revoke", help="revoke a broker credential by id")
    p_revoke.add_argument("credential_id")
    p_wipe = sub.add_parser("wipe-slot", help="wipe a LUKS keyslot on --device")
    p_wipe.add_argument("slot")
    p_wipe.add_argument("--force", action="store_true")
    return parser


def shield_positional(argv, command):
    """Allow a base64url credential id that begins with '-' after 'revoke'."""
    argv = list(argv)
    if command in argv:
        index = argv.index(command)
        if index + 1 < len(argv) and argv[index + 1] != "--" and argv[index + 1].startswith("-"):
            argv.insert(index + 1, "--")
    return argv


def main(argv=None, *, allow_non_root=False):
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(shield_positional(raw, "revoke"))
    if os.geteuid() != 0 and not allow_non_root:
        parser.error("admind-recover must run as root from a trusted medium")
    adapter = FedoraAdapter(root=args.root)
    unlock_key = None
    if args.unlock_key_file:
        import getpass
        with open(args.unlock_key_file, "rb") as handle:
            unlock_key = handle.read() or None
    elif args.command in ("enroll", "wipe-slot") and sys.stdin.isatty():
        import getpass
        secret = getpass.getpass("LUKS recovery key or existing passphrase (to change keyslots): ")
        unlock_key = secret.encode("utf-8") if secret else None
    tool = RecoveryTool(adapter, device=args.device, unlock_key=unlock_key)
    try:
        if args.command == "list":
            print(json.dumps(tool.list(), indent=2, sort_keys=True))
        elif args.command == "enroll":
            if args.registry_only and args.device:
                with_luks = False
            else:
                with_luks = True
            print("Connect the new key and touch it to create its credential.")
            result = tool.enroll(args.label, with_luks=with_luks)
            slots = ", ".join(result["luks_slots"]) or "none"
            print(f"Enrolled key {result['credential']['label']!r}: {result['credential']['id']} (LUKS slots: {slots})")
            if not args.device:
                print("No --device was given: broker credential only, no LUKS keyslot was added.")
        elif args.command == "revoke":
            entry = tool.revoke(args.credential_id)
            print(f"Revoked broker credential {entry['label']!r}: {entry['id']}")
            print("If a matching LUKS keyslot exists, wipe it with: admind-recover --device DEV wipe-slot N")
        elif args.command == "wipe-slot":
            remaining = tool.wipe_slot(args.slot, force=args.force)
            print("Remaining LUKS keyslots: " + ", ".join(remaining))
    except Exception as exc:
        print(f"admind-recover: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
