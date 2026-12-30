"""admind-provision: plan, apply, and restore the Fedora provisioning."""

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
        print(
            "This will install admind, lock root, remove human administrative access,\n"
            "and enroll FIDO2 keys. Use a disposable VM until the hardware checklist passes."
        )
        if input("Type APPLY to continue: ") != "APPLY":
            print("Aborted.")
            return 1
        result = provisioner.apply(args.user, key_count=args.keys)
        print("Provisioning committed.")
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
