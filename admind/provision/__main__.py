"""admind-provision: plan, apply, restore, upgrade, and uninstall the Fedora provisioning."""

import argparse
import sys

from .base import ProvisionError, Provisioner
from .fedora import FedoraAdapter


def build_parser():
    parser = argparse.ArgumentParser(
        prog="admind-provision",
        description="Provision a single Fedora machine for touch-only FIDO2 administration.",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("plan", "apply"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--user", required=True, help="regular account that will call the broker")
        cmd.add_argument("--keys", type=int, default=1, help="number of FIDO2 keys to enroll")
    sub.add_parser("restore", help="roll back an aborted provisioning transaction")
    sub.add_parser("upgrade", help="reinstall admind broker files/units in place, preserving keys")
    sub.add_parser(
        "uninstall",
        help="remove admind and restore the original admin configuration (keeps LUKS keyslots)",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    adapter = FedoraAdapter()
    provisioner = Provisioner(adapter)
    try:
        if args.action == "plan":
            for line in provisioner.plan(args.user, key_count=args.keys):
                print(line)
            return 0
        if args.action == "restore":
            provisioner.restore()
            print("Original configuration restored from provisioning state.")
            return 0
        if args.action == "apply":
            print(
                "This will install admind, lock root, remove human administrative access,\n"
                "and enroll FIDO2 keys. Use a disposable VM until the hardware checklist passes."
            )
            if input("Type APPLY to continue: ") != "APPLY":
                print("Aborted.")
                return 1
            result = provisioner.apply(args.user, key_count=args.keys)
            print("Provisioning committed.")
        elif args.action == "upgrade":
            print("This will replace admind files and restart admind.service; credentials stay.")
            if input("Type UPGRADE to continue: ") != "UPGRADE":
                print("Aborted.")
                return 1
            provisioner.upgrade()
            print("Upgrade committed.")
            return 0
        elif args.action == "uninstall":
            print(
                "This removes admind, restores root password/groups/setuid admin access and\n"
                "the sshd/GRUB changes, and KEEPS the FIDO2/recovery LUKS keyslots. Old LUKS\n"
                "keyslots wiped at provisioning time are not restored."
            )
            if input("Type UNINSTALL to continue: ") != "UNINSTALL":
                print("Aborted.")
                return 1
            result = provisioner.uninstall()
            print("Uninstalled admind. LUKS keyslots kept: " + ", ".join(result["luks_slots_kept"]))
            return 0
        else:  # pragma: no cover - argparse enforces choices
            return 1
        for line in result["checklist"]:
            print(f"  [ ] {line}")
        return 0
    except ProvisionError as exc:
        print(f"admind-provision: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nadmind-provision: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
