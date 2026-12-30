# admind design

`admind` is a single-machine, touch-only FIDO2 administrative access service for
Fedora. The security key is the administrator: there is no admin Unix account, no
password, no sudo timestamp, and no persistent root shell provided by the service.

## Scope

- One Fedora machine with one regular, unprivileged user. That user's own login and
  session are out of scope.
- Full-disk encryption (LUKS2) unlocked by a FIDO2 touch at every boot. One or more
  FIDO2 keyslots and one generated recovery key stored offline.
- Every privileged action is one exact command line, shown and signed before a touch,
  executed as one process tree by a small root broker, then logged.
- The credential registry and audit records reserve per-key roles and UID levels so a
  fleet control plane can be added later. Nothing in this build talks to a network.

## Non-goals

- TPM auto-unlock, unattended privileged work, multi-host operation.
- Provisioning distributions other than Fedora (the code keeps a distro boundary).
- Hardening the regular user's login or desktop session.
- Defending a host that is already compromised at kernel or desktop level: a host that
  can prompt on the attacker's behalf can obtain a touch.

## Trust anchor

The physical security key is the single factor. Custody of the key is the trust
anchor: anyone holding an enrolled key can approve any command. Keys must be kept
safe, should not be stored with the machine, and a lost key is treated as a
compromise (revoke it and rotate). Keys with a PIN configured are refused at
enrollment so that every operation stays a plain presence check.

The recovery key is a generated high-entropy LUKS passphrase keyslot. It decrypts the
whole disk, so anyone with the recovery key and the machine can modify the installed
system offline (including the broker's credential registry). It is the most sensitive
secret in the system and is kept offline, apart from the machine. Using it triggers a
rotation: assume the enrolled keys may be compromised and re-enroll.

## Components

| Component | Runs as | Purpose |
| --- | --- | --- |
| `admind.broker` | root (systemd service) | Verifies signed requests, consumes nonces, executes one command, relays I/O, writes audit records. |
| `admind.client` (`admin`) | regular user | Resolves and displays the exact command, requests a challenge, asks the key to sign it, streams I/O. |
| `admind.fido2_backend` | regular user process | CTAP2 `makeCredential` / `getAssertion` over HID using `python3-fido2`. Discoverable credentials, no UV/PIN. |
| `admind.registry` | broker, provisioner | `/etc/admind/credentials.json`, root-owned `0600`, schema v1 with `role` and reserved `uid_level`. |
| `admind.audit` | broker, provisioner | Append-only JSON lines under `/var/log/admind/`. |
| `admind.provision.fedora` | root console | LUKS keyslots, boot-chain checks, broker install, root/admin removal, transactional rollback. |
| `admind.lifecycle`, `admind.keys` | broker-approved command | Enroll, revoke, list broker credentials. |
| `admind.luks` | broker-approved command | List LUKS slots, enroll a new key for boot unlock, wipe a slot, add a recovery key. |
| `admind.recover` | root on trusted medium | Offline key management after unlocking LUKS with the recovery key. |
| `admind.doctor` | root / trusted medium | Read-only drift verification. |

Installed layout: package under `/usr/lib/admind/admind`, wrappers
`/usr/local/bin/admin`, `/usr/libexec/admind-broker`, `/usr/libexec/admind-keys`,
`/usr/libexec/admind-luks`, `/usr/libexec/admind-recover`, `/usr/libexec/admind-doctor`,
`/usr/libexec/admind-provision`, config `/etc/admind/config.json`, registry
`/etc/admind/credentials.json`, audit `/var/log/admind/audit.jsonl` (rotated with
backups), state `/var/lib/admind/provision`, unit `/etc/systemd/system/admind.service`
(creates `/run/admind/sock`). Installed paths are relabeled with `restorecon -RF`.

Config fields of note: `nonce_ttl`, `cleanup_grace`, `max_connections`,
`challenges_per_minute`, `audit_max_bytes`, `audit_backups` (all have defaults in
`admind.broker`). The broker launches TTY commands through `admind/spawn.py`, a tiny
helper that creates the session, acquires the controlling PTY, and execs the target, so
the threaded broker never runs Python between fork and exec.

LUKS discovery walks the `lsblk --json --paths` block stack. Every mounted data volume
except `/boot` and `/boot/efi` and every active non-zram swap device must have a crypt
layer in its stack. Offline doctor parses fstab/crypttab and GRUB cmdline files instead
of the live `/proc` and `/sys`.

## Request flow

1. The regular user runs `admin COMMAND [ARG ...]`. The client resolves `COMMAND`
   against the fixed system path (or requires an absolute path), captures the current
   working directory, and keeps only allowlisted environment variables (`TERM`,
   `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`).
2. The client sends the exact requested `argv`, `cwd`, `env`, and whether it wants a
   TTY. The broker adds the requesting UID (from `SO_PEERCRED`), host ID, a random
   single-use nonce, issue time, and a short expiry.
3. The broker returns the canonical challenge. The client checks it matches what it
   asked for, recomputes the challenge hash, prints the command, working directory,
   environment overrides, and expiry, and asks the key for a `getAssertion` signature.
   The touch is the approval.
4. The broker verifies the assertion against an active credential before consuming the
   nonce, then executes `argv[0]` directly (`execve`, no shell) with a sanitized
   environment in a new session. In a TTY session the child gets a PTY and the broker
   proxies bytes and window-size changes; otherwise pipes are framed over the socket.
5. When the main process exits the broker terminates remaining processes in that
   session, sends the exit status, and records the request, credential, command, and
   result. Privilege ends with the process tree.

## Signed request

See [protocol.md](protocol.md). The signed structure is the canonical JSON of:

```
{"action":"exec","argv":[...],"cwd":"...","env":{...},"expiry":<unix>,"host_id":"...",
 "issued":<unix>,"nonce":"<b64url>","tty":<bool>,"uid":<int>,"v":1}
```

- `request_hash = SHA-256("admind-request-v1\n" || canonical_json)`
- `client_data = canonical_json({"challenge": b64url(request_hash), "origin":
  "https://admind.local", "type": "admind.exec", "v": 1})`
- Authenticator signs `authenticatorData || SHA-256(client_data)` with ES256.
- Authenticator data must carry `rpIdHash = SHA-256("admind.local")` and the user
  presence flag. Sign counters are not enforced; credentials are non-exportable.

## Touch-only mode

- `pam_u2f` and PAM are not used by this design; admin elevation does not go through a
  Linux account. The broker talks CTAP2 directly.
- `getAssertion` requests no user verification. The key must be touched. Enrollment
  refuses devices that report a configured PIN (`clientPin` true).
- LUKS keyslots use `--fido2-with-user-presence=yes` and
  `--fido2-with-user-verification=no`.
- SSH to an admin account does not exist. Root and administrator logins are removed.

## Known limitations

- **A single command can be a shell.** `admin /bin/bash` runs a root shell for that
  invocation after one touch. The broker never offers a shell on its own and has no
  `sudo -i` mode, but arbitrary single commands include shells and tools that spawn
  shells. Preventing that requires command policy (an allowlist), which conflicts with
  arbitrary commands. The process tree remains covered by the one authorization, and
  the shell ends with the invocation.
- **Approved content is not signed, only the path.** Approving a script under a
  user-writable path authorizes whatever that path executes at launch time. The key
  holder can always run arbitrary commands anyway; the displayed path is not a review of
  file contents.
- **Compromised host.** Malware in the regular user's session can rewrite the prompt,
  keylog input, and relay a request the human then touches. There is no trusted display
  in this build. The signed binding stops an attacker from substituting a different
  command after a touch, but not from asking for a touch on a command of their choice.
- **Arbitrary detached processes.** A command that starts a service through systemd, or
  double-forks and calls `setsid`, leaves processes outside the invocation's session.
  Those are the service manager's processes, not the broker's, and are not tracked by
  it.
- **Local audit is root-writable.** The broker writes append-only JSON lines as root.
  Anything that compromises root can alter local logs. Off-host shipping is a fleet
  feature.
- **No sign-counter clone detection.** Non-exportable FIDO2 credentials make cloning
  impractical; the counter check is intentionally omitted so a counter-less device
  works.
- **Data loss.** Losing every enrolled key and the recovery key loses the data. This is
  the intended fail-closed outcome.
- **Boot/firmware and hardware validation are separate gates.** The provisioner sets a
  GRUB password, but firmware passwords, boot order, and the real CTAP2/boot/recovery
  paths must be validated on hardware per the checklist in `SECURITY.md`; CI uses a
  software authenticator and a simulated command layer.
