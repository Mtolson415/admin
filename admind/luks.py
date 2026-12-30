"""admind-luks: LUKS keyslot helper for the approved-command model.

Run through the broker as an approved command or from a root recovery context:

    admin /usr/libexec/admind-luks list
    admin /usr/libexec/admind-luks enroll
    admin /usr/libexec/admind-luks wipe-slot 3
    admin /usr/libexec/admind-luks recovery
"""

import argparse
import json
import os
import sys

from . import audit
from .broker import DEFAULT_AUDIT
from .provision.fedora import FedoraAdapter


class LuksError(RuntimeError):
    pass


class LuksTool:
    def __init__(self, adapter, *, audit_path=None):
        self.adapter = adapter
        self.audit_path = audit_path

    def _audit(self, event, **fields):
        if self.audit_path is not None:
            audit.append(self.audit_path, event, **fields)

    def _device(self, device):
        return device or self.adapter.luks_device()

    def list(self, device=None):
        device = self._device(device)
        return {
            "device": device,
            "slots": sorted(self.adapter.luks_slots(device)),
            "tokens": self.adapter.luks_tokens(device),
        }

    def enroll(self, device=None, label="", unlock_key=None):
        device = self._device(device)
        before = set(self.adapter.luks_slots(device))
        self.adapter.luks_enroll_fido2(device, label=label, unlock_key=unlock_key)
        after = set(self.adapter.luks_slots(device))
        new = sorted(after - before)
        if not new:
            raise LuksError("LUKS enrollment did not create a new keyslot")
        self._audit("key.luks_enroll", device=device, slots=new, label=label)
        return new

    def wipe_slot(self, slot, device=None, *, force=False, unlock_key=None):
        device = self._device(device)
        slots = set(self.adapter.luks_slots(device))
        slot = str(slot)
        if slot not in slots:
            raise LuksError(f"LUKS keyslot {slot} does not exist")
        if len(slots) <= 1 and not force:
            raise LuksError("refusing to wipe the last LUKS keyslot (use --force to override)")
        self.adapter.luks_wipe_slot(device, slot, unlock_key=unlock_key)
        remaining = sorted(set(self.adapter.luks_slots(device)))
        self._audit("key.luks_wipe", device=device, slot=slot, remaining=remaining)
        return remaining

    def recovery(self, device=None, unlock_key=None):
        device = self._device(device)
        before = set(self.adapter.luks_slots(device))
        key = self.adapter.luks_enroll_recovery(device, unlock_key=unlock_key)
        after = set(self.adapter.luks_slots(device))
        new = sorted(after - before)
        if not new:
            raise LuksError("recovery enrollment did not create a new keyslot")
        self._audit("key.recovery_added", device=device, slots=new)
        return key


def build_parser():
    parser = argparse.ArgumentParser(prog="admind-luks", description="LUKS key management for admind")
    parser.add_argument("--device", default=None, help="LUKS backing device (defaults to the root LUKS device)")
    parser.add_argument("--audit", default=DEFAULT_AUDIT)
    parser.add_argument("--unlock-key-file", default=None,
                        help="file containing the existing LUKS passphrase (prompted if omitted in a TTY)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list LUKS keyslots and tokens")
    p_enroll = sub.add_parser("enroll", help="enroll the connected FIDO2 key for boot unlock (touch)")
    p_enroll.add_argument("--label", default="")
    p_enroll.add_argument("--no-prompt", action="store_true",
                          help="do not wait for a key swap prompt (scripted use)")
    p_wipe = sub.add_parser("wipe-slot", help="remove a LUKS keyslot")
    p_wipe.add_argument("slot")
    p_wipe.add_argument("--force", action="store_true")
    sub.add_parser("recovery", help="add a new recovery key and print it once")
    return parser


def _read_unlock_key(args):
    import getpass
    if getattr(args, "unlock_key_file", None):
        with open(args.unlock_key_file, "rb") as handle:
            return handle.read() or None
    if args.command in ("enroll", "wipe-slot", "recovery") and sys.stdin.isatty():
        secret = getpass.getpass("Existing LUKS passphrase (to change keyslots): ")
        return secret.encode("utf-8") if secret else None
    return None


def main(argv=None, *, allow_non_root=False):
    parser = build_parser()
    args = parser.parse_args(argv)
    if os.geteuid() != 0 and not allow_non_root:
        parser.error("admind-luks must run as root (run it through the broker)")
    adapter = FedoraAdapter()
    tool = LuksTool(adapter, audit_path=args.audit)
    unlock_key = _read_unlock_key(args)
    try:
        if args.command == "list":
            print(json.dumps(tool.list(args.device), indent=2, sort_keys=True))
        elif args.command == "enroll":
            if not args.no_prompt:
                print(
                    "Approved. Disconnect the approving key, connect ONLY the new key, "
                    "then press Enter to enroll it for boot unlock.",
                    flush=True,
                )
                input()
            print("Touch the FIDO2 key that should unlock the disk.", flush=True)
            new = tool.enroll(args.device, label=args.label, unlock_key=unlock_key)
            print("Enrolled LUKS keyslot(s): " + ", ".join(new))
        elif args.command == "wipe-slot":
            remaining = tool.wipe_slot(args.slot, args.device, force=args.force, unlock_key=unlock_key)
            print("Remaining LUKS keyslots: " + ", ".join(remaining))
        elif args.command == "recovery":
            key = tool.recovery(args.device, unlock_key=unlock_key)
            print("New LUKS recovery key (record it offline now):")
            print(f"  {key}")
    except Exception as exc:  # ProvisionError, LuksError, etc.
        print(f"admind-luks: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
