"""admind-keys: root-side credential lifecycle tool.

Run through the broker as an approved command, or from a recovery medium:

    admin /usr/libexec/admind-keys list
    admin /usr/libexec/admind-keys enroll --label "spare key"
    admin /usr/libexec/admind-keys revoke <credential-id>
"""

import argparse
import os
import sys

from . import lifecycle
from .broker import DEFAULT_AUDIT, DEFAULT_REGISTRY
from .registry import Registry, RegistryError


def _registry(args):
    return Registry(args.registry)


def cmd_list(args):
    import json
    rows = lifecycle.list_keys(_registry(args))
    print(json.dumps(rows, indent=2, sort_keys=True))
    return 0


def cmd_enroll(args):
    from .fido2_backend import Fido2Authenticator, Fido2Error

    registry = _registry(args)
    exclude = [entry["id"] for entry in registry.active()]
    if not args.no_prompt:
        print(
            "Approved. Disconnect the approving key, connect ONLY the new key, "
            "then press Enter to enroll it.",
            flush=True,
        )
        input()
    try:
        credential = Fido2Authenticator().enroll(args.label, exclude_ids=exclude)
    except Fido2Error as exc:
        print(f"admind-keys: {exc}", file=sys.stderr)
        return 1
    try:
        entry = lifecycle.enroll_key(
            registry,
            credential_id=credential["credential_id"],
            public_key=credential["public_key"],
            label=args.label,
            audit_path=args.audit,
        )
    except (RegistryError, ValueError) as exc:
        print(f"admind-keys: {exc}", file=sys.stderr)
        return 1
    print(f"Enrolled key {entry['label']!r}: {entry['id']}")
    return 0


def cmd_revoke(args):
    try:
        entry = lifecycle.revoke_key(
            _registry(args), args.credential_id, audit_path=args.audit,
        )
    except RegistryError as exc:
        print(f"admind-keys: {exc}", file=sys.stderr)
        return 1
    print(f"Revoked key {entry['label']!r}: {entry['id']}")
    print("Remember to remove its LUKS FIDO2 keyslot as well (see docs/runbook.md).")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="admind-keys", description="admind key lifecycle")
    parser.add_argument("--registry", default=DEFAULT_REGISTRY)
    parser.add_argument("--audit", default=DEFAULT_AUDIT)
    sub = parser.add_subparsers(dest="command", required=True)
    p_list = sub.add_parser("list", help="list enrolled credentials")
    p_list.set_defaults(func=cmd_list)
    p_enroll = sub.add_parser("enroll", help="enroll a new FIDO2 key (touch it when prompted)")
    p_enroll.add_argument("--label", required=True)
    p_enroll.add_argument("--no-prompt", action="store_true",
                          help="do not wait for a key swap prompt (scripted use)")
    p_enroll.set_defaults(func=cmd_enroll)
    p_revoke = sub.add_parser("revoke", help="revoke a credential id")
    p_revoke.add_argument("credential_id")
    p_revoke.set_defaults(func=cmd_revoke)
    return parser


def shield_positional(argv, command):
    """Allow a base64url credential id that begins with '-' after 'revoke'."""
    argv = list(argv)
    if command in argv:
        index = argv.index(command)
        if index + 1 < len(argv) and argv[index + 1] != "--" and argv[index + 1].startswith("-"):
            argv.insert(index + 1, "--")
    return argv


def main(argv=None):
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(shield_positional(raw, "revoke"))
    if os.geteuid() != 0 and not os.environ.get("ADMIND_KEYS_ALLOW_NON_ROOT"):
        parser.error("admind-keys must run as root (run it through the broker)")
    try:
        return args.func(args)
    except RegistryError as exc:
        print(f"admind-keys: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
