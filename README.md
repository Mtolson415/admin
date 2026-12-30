[![admind — touch-only FIDO2 administration for Fedora by Michael Tolson. View design](docs/mt-dark.svg)](docs/design.md)

[Design](docs/design.md) · [Protocol](docs/protocol.md) · [Runbook](docs/runbook.md) · [Security model](SECURITY.md)

# admind

**The security key is the administrator.** Run one command at a time as root after
showing and signing its exact command line, then touching a FIDO2 key. There is no
admin Unix account, no password, no `sudo` timestamp, and no root shell left behind.

## Project status

`main` now carries the **0.2.0-dev** `admind` rewrite that replaced the 0.1.0
launcher/`setup.py` preview (both are removed; the old flow is in git history). The
`SecImp` branch is merged and aligned with `main`.

> [!WARNING]
> The hardware release gates in [SECURITY.md](SECURITY.md) have not been run yet.
> Provision only a disposable Fedora VM with USB passthrough and two physical keys
> until the checklist passes on your hardware.

## What it does

- **Touch at boot.** LUKS2 full-disk encryption unlocks only from enrolled FIDO2
  keyslots (touch, no PIN) or the generated offline recovery key. TPM auto-unlock and
  passphrase keyslots are removed during provisioning.
- **Touch every command.** `admin COMMAND [ARG ...]` resolves the executable to an
  absolute path, displays the exact command, working directory, and environment
  overrides, and asks the key for a signature over that request. One touch authorizes
  one invocation and its process tree.
- **No administrator account.** Root is locked; `su`, `sudo`, and `pkexec` lose their
  setuid bit; admin-equivalent groups are stripped from the regular user; `debug-shell`
  is masked; GRUB is password-protected; `PermitRootLogin no` is installed if sshd is
  present.
- **The key is the admin identity.** A small root broker (`admind.service`) keeps a
  registry of active FIDO2 credentials. Every request carries a single-use nonce and a
  short expiry; assertions are verified locally with no network dependency.
- **Key lifecycle from an approved command.** Add a spare key, revoke a lost one, or
  wipe a LUKS keyslot through the broker itself. Offline recovery with the LUKS
  recovery key is key management only, never a shell.
- **Drift verification.** `admind-doctor` checks every lock-down property read-only,
  live or from a recovery medium (`--offline --device DEV --secure-boot enabled|disabled`).
- **Broker guardrails.** Connection cap and challenge rate limit, rotated root-only audit
  records (10 MiB x 5 backups), and a helper-process PTY launcher with no `preexec_fn`.

The regular user's own login and desktop session are out of scope.

## How a command runs

| Step | What happens |
| --- | --- |
| `admin /usr/bin/id -u` | The regular user's client resolves the executable, captures `cwd` and safe environment variables, and asks the broker for a challenge. |
| Challenge | The broker binds the exact `argv`, `cwd`, `env`, UID, host ID, a 128-bit nonce, and a 60-second expiry. |
| Touch | The client prints the command and asks the key to sign the challenge (`getAssertion`, presence only). |
| Execute | The broker verifies the assertion against the registry, consumes the nonce, executes the command without a shell as one process tree, proxies output (PTY for interactive tools), cleans up the session, and logs the request and exit. |

See [docs/protocol.md](docs/protocol.md) for the signed structure and messages.

## Repository layout

| Path | Purpose |
| --- | --- |
| `admind/broker.py`, `transport.py` | Root broker: challenge/verify/execute, PTY and pipe relay, session cleanup. |
| `admind/client.py` | `admin` client: exact-command prompt, touch approval, I/O streaming. |
| `admind/protocol.py`, `ecdsa.py` | Canonical signed request, assertion verification (stdlib P-256), registry, audit. |
| `admind/fido2_backend.py`, `fake_backend.py` | Touch-only CTAP2 backend (`python3-fido2`) and software test authenticator. |
| `admind/keys.py`, `luks.py`, `lifecycle.py` | Approved-command key lifecycle: registry credentials and LUKS keyslots. |
| `admind/recover.py` | Offline recovery-medium key management. |
| `admind/provision/` | Fedora provisioner (`plan`/`apply`/`restore`) and rollback transaction. |
| `admind/doctor.py` | Read-only drift verification. |
| `tests/` | Dependency-free unit/integration suite (CI also installs `fido2` and runs the virtual-key integration tests). |
| `tools/virtual_fido.py` | Test-only virtual CTAP2/FIDO2 key (uhid backend plus in-process framing) for real `python-fido2`/`systemd-cryptenroll` checks in a VM. |

## Provisioning (disposable Fedora VM first)

> [!WARNING]
> Do not provision a daily workstation until the hardware checklist in
> [SECURITY.md](SECURITY.md) passes on your machine. Use a disposable Fedora VM with
> USB passthrough and snapshots.

Requirements: Fedora, Python 3.10 or newer, UEFI Secure Boot enabled, LUKS2 root with
encrypted swap, one or more FIDO2 keys with **no PIN set**, a regular unprivileged user,
`python3-fido2` installed, and GRUB2 at `/boot/grub2`. Install the `admind` package
built from `packaging/admind.spec`; no source checkout is needed on the target machine.
Use the installed entry point from a trusted root console:

```sh
/usr/libexec/admind-provision plan  --user alice --keys 2
/usr/libexec/admind-provision apply --user alice --keys 2
```

`plan` only reads the machine and prints the steps; it changes nothing. Do not use
`python3 -I -m admind.provision` as the quick-start command: isolated mode (`-I`)
ignores the working directory, `PYTHONPATH`, and per-user site directories, so it
cannot assume an uninstalled checkout is importable. The installed wrapper adds
`/usr/lib/admind` to `sys.path` itself and is the tested entry point.

`apply` is transactional: it installs the broker, enrolls each key into the broker
registry and a LUKS keyslot, generates and tests a recovery key, self-tests every key
through the broker, then locks root, removes setuid and admin-group access, sets the
GRUB password, and verifies the result. Any failure before the final irreversible step
rolls back files, units, group memberships, setuid bits, and the new LUKS keyslots:

```sh
/usr/libexec/admind-provision restore      # roll back an incomplete transaction
/usr/libexec/admind-provision upgrade      # reinstall files/units, keep keys and registry
/usr/libexec/admind-provision uninstall    # remove admind, restore original admin paths
```

`uninstall` deliberately keeps the FIDO2/recovery LUKS keyslots; old keyslots wiped at
provisioning time are not restored. `packaging/admind.spec` builds an RPM of the code
and wrappers. See [CHANGELOG.md](CHANGELOG.md).

Continue with the manual hardware checklist and the full [runbook](docs/runbook.md):
firmware password, locked boot order, recovery-key boot test, and key custody. The
interactive helper `python3 scripts/hardware-smoke.py` walks the operator through the
broker, PTY, doctor, and manual release-gate checks.

## Daily use

```sh
admin /usr/bin/id -u                     # approve with a touch; prints your uid
admin /usr/bin/systemctl restart sshd    # exact command shown before the touch
admin /bin/sh -c 'journalctl -b -p err'  # interactive tools get a PTY
```

The process tree is covered by that one authorization. `admin /bin/bash` is an
authorized root bash for that invocation: arbitrary single commands include shells
(see the limitations in [SECURITY.md](SECURITY.md)).

## Key lifecycle and recovery

```sh
admin /usr/libexec/admind-keys list
admin /usr/libexec/admind-luks list
```

- **Add a key:** `admin /usr/libexec/admind-luks enroll` (touch existing key to approve,
  swap to the new key at the prompt, touch new key), then
  `admin /usr/libexec/admind-keys enroll --label "spare"` the same way.
- **Revoke a lost key:** `admin /usr/libexec/admind-keys revoke <id>` and wipe its LUKS
  keyslot with `admin /usr/libexec/admind-luks wipe-slot N` (slot mapping is recorded
  in `/var/lib/admind/provision/manifest.json`).
- **Lose every key:** boot a trusted Fedora medium, unlock and mount the root with the
  recovery key, and use `admind-recover --root /mnt/sysroot --device DEV enroll` to add
  a new key. Treat any recovery-key use as a compromise and rotate.

Detailed steps, including the recovery-medium workflow, are in [docs/runbook.md](docs/runbook.md).

## Development

```sh
python3 -B -m unittest discover -s tests -v
```

The suite is dependency-free and runs against a software authenticator, a temporary
root, and a simulated Fedora command layer; it needs no root and no hardware. It covers
canonical signing, broker denial paths, connection/rate limits, protocol fuzzing,
concurrency, PTY sessions, provisioning/upgrade/uninstall/rollback, offline doctor,
SELinux drift, recovery cleanup, and CLI entry points. GitHub Actions runs the same
command on every push and pull request and installs `fido2` so the virtual-key tests
drive the real `python-fido2` backend.

For a stronger integration tier, `tools/virtual_fido.py` is a virtual CTAP2/FIDO2 key
(CTAPHID framing, CBOR, discoverable credentials, hmac-secret/PIN-protocol-1 key
agreement, `uhid` backend) that real `python-fido2`, `libfido2`, and
`systemd-cryptenroll` see as a touch-only security key inside a Fedora VM. It has been
exercised in a Fedora 45 Cloud VM against real systemd 262/libfido2 1.17 for FIDO2 and
recovery enrollment, `systemd-cryptsetup` LUKS unlock, and the full broker/client path.
See [docs/virtual-key-testing.md](docs/virtual-key-testing.md).
Physical-key hardware validation remains a separate gate, assisted by
`scripts/hardware-smoke.py`.

---

**MT.**  ·  [Michael Tolson](https://miketolson.com/)  ·  [GitHub](https://github.com/Mtolson415)  ·  MIT licensed.
