#!/usr/bin/env python3
"""Interactive helper for the admind hardware release gates.

Run on a provisioned machine. It automates the broker/doctor touch checks and
walks the operator through the manual boot/lock-down confirmations from
SECURITY.md. It is a validation aid, not a replacement for reading the checklist.
"""

import argparse
import os
import subprocess
import sys

MANUAL_STEPS = (
    "Firmware administrator password is set; removable/network boot is disabled and boot order is fixed.",
    "GRUB menu cannot be edited without the GRUB password; rescue/single-user entries are unreachable.",
    "Rebooting without any FIDO2 key does not unlock the disk; the recovery key does.",
    "Each enrolled key boots the machine and unlocks LUKS with a touch only.",
    "su, sudo, pkexec, root SSH, root console login, rescue/single-user, and debug-shell are unavailable.",
    "Keys are stored apart from the machine; the recovery key is stored offline; no key has a PIN set.",
    "After a package update, admind-doctor still reports no drift.",
)


def ask(question, *, assume_yes=False):
    if assume_yes:
        print(f"[assumed yes] {question}")
        return True
    try:
        answer = input(f"{question} [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--admin", default="/usr/local/bin/admin", help="admin client path")
    parser.add_argument("--doctor", default="/usr/libexec/admind-doctor", help="doctor path")
    parser.add_argument("--skip-doctor", action="store_true")
    parser.add_argument("--yes", action="store_true", help="assume manual steps passed (non-interactive)")
    args = parser.parse_args(argv)
    failures = 0

    print("== admind hardware smoke check ==")
    if not args.skip_doctor:
        if os.geteuid() == 0 and os.path.exists(args.doctor):
            result = subprocess.run([args.doctor])
            if result.returncode != 0:
                failures += 1
                print("FAIL: admind-doctor reported drift")
        else:
            print("NOTE: run as root to execute admind-doctor; skipping automated drift check")

    if not os.path.exists(args.admin):
        print(f"FAIL: admin client not found at {args.admin}")
        return 1

    print("\n-- touch-approved command --")
    result = subprocess.run([args.admin, "/usr/bin/id", "-u"])
    if result.returncode == 0:
        print("PASS: touch-approved /usr/bin/id -u succeeded")
    else:
        failures += 1
        print(f"FAIL: touch-approved command returned {result.returncode}")

    print("\n-- interactive PTY --")
    result = subprocess.run([
        args.admin, "/bin/sh", "-c", "test -t 0 && test -t 1 && echo TTY_OK",
    ])
    if result.returncode == 0:
        print("PASS: interactive PTY command succeeded")
    else:
        failures += 1
        print(f"FAIL: PTY command returned {result.returncode}")

    print("\n-- manual release gates --")
    for step in MANUAL_STEPS:
        if not ask(step, assume_yes=args.yes):
            failures += 1
            print("FAIL: operator did not confirm step")

    if failures:
        print(f"\nRESULT: FAIL ({failures} failed checks)")
        return 1
    print("\nRESULT: PASS (record the Fedora build, key models, firmware and date in your test notes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
