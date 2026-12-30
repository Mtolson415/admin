# Security model

`admind` makes a FIDO2 security key the administrator of one Fedora machine. There is
no admin Unix account, no password elevation, and no persistent root shell provided by
the service. This file states what that does and does not protect against.

## Trust anchor: touch-only presence

- The physical key is the single factor. Custody is the security boundary: anyone
  holding an enrolled key can approve any command. Keep keys physically safe and apart
  from the machine.
- PIN and built-in user verification are not requested. Keys with a configured PIN are
  refused at enrollment (`clientPin` true).
- A stolen key is administrative access until it is revoked. Use a spare key to revoke
  the lost credential and wipe its LUKS keyslot; if no working key remains, use the
  recovery-key path and then rotate every key.
- A FIDO2 assertion still proves possession of a non-exportable credential over a
  single-use challenge bound to the exact command. Nothing reusable for administration
  is written to disk or left in memory.

## Recovery key

- The generated LUKS recovery key is a passphrase keyslot that decrypts the whole disk.
  Anyone with the recovery key and the machine can modify the installed system offline,
  including the broker registry. Treat it as the most sensitive secret in the system:
  record it once, store it offline and apart from the machine.
- Using the recovery key is treated as a compromise. Enroll fresh keys, revoke all
  previous credentials, and wipe their LUKS keyslots (and the old recovery slot after a
  new recovery key is recorded).
- Losing every enrolled key and the recovery key loses the data.

## What the broker enforces

- The signed structure covers protocol version, action, exact argv, cwd, allowed
  environment overrides, TTY request, requesting UID, host ID, nonce, issue time, and
  expiry. Requests are canonical JSON hashed into the FIDO2 challenge.
- The broker checks `SO_PEERCRED` equals the single configured requester UID, checks
  the active credential in the root-owned registry, requires the user-presence flag and
  the `admind.local` relying-party hash, consumes the nonce, and rejects expired
  challenges before execution.
- Executables are resolved to absolute paths by the client and executed directly with no
  shell. The environment is fixed (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `HOME=/root`,
  `USER=root`, `LOGNAME=root`, `SHELL=/bin/sh`) plus at most five allowlisted display
  variables.
- Non-interactive requests use pipes with framed I/O. TTY requests get a PTY; window
  size and signals travel through the terminal. When the main process exits, remaining
  processes in that kernel session are terminated. A client disconnect terminates the
  session.
- Every allowed command, exit, denial, key change, and recovery action is appended as
  JSON lines under `/var/log/admind/audit.jsonl` (root-owned, `0600`), rotated at
  10 MiB with five retained backups and serialized by a lock file.
- The broker limits concurrent connections (16) and challenge requests (60 per minute
  by default) and rejects excess requests with `busy` or `rate_limited`.
- PTY commands are started through a tiny helper process that acquires the controlling
  terminal and execs the target, so the threaded broker runs no `preexec_fn` code.

## Lock-down and provisioning

- Provisioning requires UEFI Secure Boot enabled, LUKS2 root, encrypted swap with no
  hibernation resume device, no pre-existing FIDO2/recovery/TPM LUKS tokens, no other
  administrator accounts or admin-group members, no `NOPASSWD` sudo rules, no local
  polkit rule granting the requester admin, and no root autologin.
- It locks root, removes the regular user from admin-equivalent groups, removes the
  setuid bit from `su`, `sudo`, `sudoedit`, `pkexec`, and `doas`, masks
  `debug-shell.service`, sets a GRUB password and rebuilds the GRUB config, and installs
  `PermitRootLogin no` for sshd when present.
- LUKS discovery walks the `lsblk` block stack, so root on Btrfs-over-LUKS or
  LVM-on-LUKS is found, and every mounted data volume (except `/boot` and `/boot/efi`)
  and active swap device must have a LUKS device in its stack. Offline doctor checks
  fstab/crypttab for unencrypted swap and GRUB cmdline files for hibernation `resume=`.
- Installed files, units, and config are relabeled with `restorecon -RF`; the doctor
  reports SELinux context drift with `restorecon -n -v` when SELinux is enabled.
- The transaction manifest and backups live in root-only `/var/lib/admind/provision`.
  Failures before old LUKS keyslots are wiped roll back files, units, groups, setuid
  bits, root lock (restoring whether root was usable, passwordless, or already
  locked), lock files, and added LUKS keyslots. Removing pre-existing LUKS keyslots is
  irreversible and happens only after final verification and an explicit `WIPE`.
- A committed transaction is never rolled back automatically: its new keyslots are the
  only way to unlock the disk. `admind-provision upgrade` replaces code/units/config
  transactionally while keeping registry and keys. `admind-provision uninstall` removes
  admind and restores the original admin configuration but keeps FIDO2/recovery
  keyslots (old wiped slots cannot be restored).

## Known limitations

- **A single command can be a shell.** `admin /bin/bash` runs a root shell for that
  invocation after one touch. The broker never opens a shell implicitly and has no
  `sudo -i` mode. Tools that spawn shells remain covered by the same invocation. A hard
  no-shell guarantee requires a command allowlist, which conflicts with arbitrary
  commands.
- **Approved content is not signed, only the path.** Approving a script under a
  user-writable path authorizes whatever that path executes at launch time. The key
  holder can always run arbitrary commands anyway; do not treat the displayed path as a
  review of file contents.
- **A compromised host wins.** Malware in the regular user's session can rewrite the
  prompt, keylog input, and ask for a touch on a command of its choosing. The binding
  stops substituting a different command after a touch, not social engineering. There
  is no trusted display.
- **Detached processes.** Programs started through systemd, or that double-fork and call
  `setsid`, leave the invocation's session and are managed by their service manager,
  not by the broker.
- **Local audit is root-writable.** Append-only JSON lines can be altered by anything
  that compromises root. Off-host log shipping is a fleet feature.
- **Sign counters are not enforced.** Non-exportable credentials make cloning
  impractical; omitting the counter check keeps counter-less devices working.
- **Boot-menu and firmware checks are partly manual.** The provisioner sets a GRUB
  password and rebuilds the GRUB config, but firmware passwords, boot order, and the
  actual recovery-key boot path must be verified by a human.
- **LUKS key/slot mapping.** The broker credential and the LUKS keyslot created from the
  same key during provisioning are recorded together in the transaction manifest. A
  manually enrolled replacement key must be tracked by the operator until its slot is
  verified and old slots are wiped.
- **Hardware validation is pending.** The CTAP2 wire path is exercised through the
  virtual key in `tools/virtual_fido.py` and real `python-fido2` in CI, but the
  `/dev/uhid` backend, `systemd-cryptenroll` loopback runs, boot unlock, SELinux-enforcing
  labels, and recovery flows still require a Fedora VM lab and physical-key gates.
  The virtual key's `--touch approve` mode auto-approves, so deny/timeout/unplug runs
  and the physical sensor checks remain mandatory. Provisioning preflight checks
  required tools and the `python3-fido2` import before changing anything.
- **Boot integrity beyond vendor Secure Boot + GRUB password** is not built: own Secure
  Boot keys/signed UKI, dm-verity/IMA, and off-host audit shipping remain future
  hardening, not current blockers.
- **Per-invocation cgroup scopes** are not used; process-tree cleanup scans `/proc` by
  kernel session id (detached `setsid` processes leave the session and are managed by
  their service manager).

## Release gates

Before using this on a machine you care about, run the hardware checklist on enforcing
Fedora UEFI Secure Boot with physical keys in a disposable VM:

1. Fresh encrypted install; `plan` changes nothing; `apply` succeeds with two keys.
2. Every boot requires a key touch; booting without a key offers only the recovery-key
   prompt (no TPM/passphrase bypass) and requires the recovery key.
3. `admin /usr/bin/id -u` succeeds only with an enrolled key touch; wrong key, unplugged
   key, timeout, tampered request, and replay all fail and are audited.
4. Interactive tools work in the PTY (editor, pager, top-style tool) with correct
   window size, Ctrl-C, and exit codes; disconnect kills the session.
5. After provisioning: `su`, `sudo`, `pkexec`, root SSH, root console login,
   rescue/single-user, `debug-shell`, and editing the GRUB menu are all unavailable.
6. Failure injection at recovery-key confirmation, self-test, GRUB setup, and old-slot
   wipe behaves as designed (rollback before the irreversible step; no lockout after).
7. Add a spare key via `admind-luks enroll` + `admind-keys enroll`, revoke a lost key,
   wipe its LUKS slot, and boot with the remaining key.
8. Lose every key, recover from a trusted medium with the recovery key, enroll a new
   key, and rotate old credentials and slots.
9. `admind-doctor` (live and `--offline --device DEV --secure-boot …`) is clean;
   package updates that restore setuid bits or add admin groups are detected.
10. `admind-provision upgrade` keeps keys/registry; `uninstall` restores admin paths and
    leaves LUKS slots intact. `scripts/hardware-smoke.py` completes with PASS and its
    output, Fedora build, key models, and date are recorded.

## Reporting

Report vulnerabilities privately to the maintainer. Never include key material, key
mappings, recovery keys, or audit secrets in public issues.
