# admind runbook

This runbook covers a single Fedora machine with one regular user and one or more
touch-only FIDO2 keys. Read [SECURITY.md](../SECURITY.md) before provisioning. Until
the hardware checklist in that file passes on your machine, use a disposable VM with
USB passthrough, snapshots, and a separate recovery console.

## 1. Prepare

- Fedora with UEFI Secure Boot enabled, LUKS2 full-disk encryption, encrypted swap, no
  hibernation resume device, and GRUB2 at `/boot/grub2`.
- A regular unprivileged account (for example `alice`) that will call `admin`.
- One or more compatible FIDO2 keys (recommend two: one carried, one sealed spare).
  They must be touch-only: **do not set a PIN on them.**
- `python3-fido2` installed system-wide (`dnf install python3-fido2`), because the
  client and enrollment commands use it to talk CTAP2.
- The checkout available on the machine. Run the provisioner from a trusted root
  console, not over SSH.

## 2. Plan and apply

```sh
python3 -I -m admind.provision plan  --user alice --keys 2
```

`plan` performs every preflight check without changing files: Fedora, root, required
tools (including the `python3-fido2` import), LUKS2 root discovered through the
`lsblk` block stack (Btrfs-on-LUKS or LVM-on-LUKS), every mounted data volume except
`/boot` and `/boot/efi` encrypted, encrypted swap with no hibernation resume device,
no existing FIDO2/recovery/TPM token, Secure Boot, no other admin accounts, no
`NOPASSWD`, no local polkit admin rule, no root autologin. It prints the steps, admin
groups, setuid files, and old LUKS keyslots that would be wiped.

```sh
python3 -I -m admind.provision apply --user alice --keys 2
```

`apply` asks you to type `APPLY`, then for the **existing LUKS passphrase** (required
so systemd-cryptenroll can modify keyslots, passed via a root-only temporary
`--unlock-key-file` and removed immediately), then:

1. Installs `admind` under `/usr/lib/admind`, wrappers in `/usr/local/bin/admin` and
   `/usr/libexec/admind-*`, the `admind.service` unit, and `/etc/admind/config.json`
   (mode `0600`).
2. For each key: asks you to connect **only** that key, enrolls its broker credential
   (touch), then enrolls a touch-only LUKS2 keyslot for the same key (touch). Connect
   only the key being enrolled; the tool cannot prove two enrollments used different
   physical devices.
3. Generates a LUKS recovery key, prints it **once**, and requires you to type it back.
   Record it and store it offline, apart from the machine.
4. Verifies the recovery key against LUKS (`cryptsetup --test-passphrase`).
5. Starts the broker and asks you to self-test each key by touching it to run
   `/usr/bin/id -u` through the broker.
6. Locks the root password, removes `alice` from admin-equivalent groups, removes the
   setuid bit from `su`, `sudo`, `sudoedit`, `pkexec`, and `doas`, installs
   `PermitRootLogin no` under `/etc/ssh/sshd_config.d/` when sshd is present, and masks
   `debug-shell.service`.
7. Asks for a GRUB password, runs `grub2-setpassword`, and rebuilds `/boot/grub2/grub.cfg`.
   The boot menu then requires that password to edit entries.
8. Runs final verification (root locked, no admin groups, no setuid, debug-shell masked,
   sshd drop-in present, service active, active registry credentials, new LUKS slots).
9. If pre-existing LUKS keyslots remain (passphrase or TPM), asks you to type `WIPE`.
   This is the only irreversible step and happens after final verification. Typing
   anything else aborts and rolls back.
10. Commits `/var/lib/admind/provision/manifest.json`. The manifest records each broker
    credential with the LUKS keyslots created from the same key, plus recovery slots.

If `apply` fails before step 9, it restores backups, reverses group/setuid/root-lock
changes, removes installed files, stops the broker, and wipes the added LUKS keyslots.
If it fails during step 9 it does **not** roll back, to avoid removing the only working
keyslots, and keeps the state for inspection.

Manual restore of an interrupted transaction:

```sh
python3 -I -m admind.provision restore
```

A committed transaction is not rolled back by `restore`.

### Provisioning and recovery states

`apply` keeps its durable state in the root-only directory
`/var/lib/admind/provision/`: `manifest.json` (mode `0600`) and numbered file
backups in `backups/`. The manifest is saved before the first change with
`version: 1`, `phase: "in-progress"`, the target `user`, the reversible `ops`,
`luks_device`, and `luks_slots`. Every entry in `luks_slots` is a **new** FIDO2
or recovery slot added by `apply`, never a pre-existing passphrase or TPM slot.
Before the first old passphrase/TPM slot is removed, `apply` records the slots
in `luks_old_slots_pending` and persists `phase: "wiping-old-slots"`. Only a
successful completion sets `phase: "committed"` and adds
`luks_old_slots_wiped`, `keys`, `enrollments`, and `recovery_slots`.

Before running any recovery command, identify and verify a disk unlock path from a
trusted console or the offline recovery medium. Test a passphrase or the recovery
key without opening the volume:

```sh
cryptsetup open --test-passphrase --key-file - /dev/<luks-partition>
```

For an enrolled FIDO2 key, test it at boot or through
`admin /usr/bin/id -u`, and compare `cryptsetup luksDump` /
`systemd-cryptenroll --list` with the manifest's `luks_slots`, `enrollments`, and
`recovery_slots`. Verify a FIDO2 boot unlock as well; a broker credential alone
does not prove the disk can be unlocked. Never paste the recovery key, key
material, or credential-to-slot mappings into public issues; follow
[SECURITY.md](../SECURITY.md). If no unlock path can be verified, stop and use the
offline recovery medium in [section 6](#6-lose-every-key-offline-recovery-medium).

| Persisted evidence | State | Recovery decision | Required action |
| --- | --- | --- | --- |
| No `/var/lib/admind/provision/manifest.json` | No provisioning transaction (never started, or a completed `restore`/`uninstall`) | Inspect before applying | If `admind` files, registry/audit data, or unexplained LUKS tokens/slots remain, treat as **ambiguous** below. Otherwise only `plan`/`apply` may start a new transaction; `restore` has nothing to undo. |
| `phase: "in-progress"`, readable manifest and backups, recorded `luks_device`/`luks_slots` match the disk, every recorded new slot is present, and a pre-existing unlock slot is verified still usable | Reversible partial provisioning (failure or crash before old-slot removal) | **Safe rollback** | Run `restore` from a trusted root console. Both automatic rollback and `restore` validate the manifest and refuse to wipe recorded new slots unless a pre-existing unlocking slot still exists. `restore` replays recorded `ops` in reverse, restores file backups, wipes only the new slots in `luks_slots`, and removes the state directory only if every undo succeeds. If it reports an incomplete rollback, fix the reported error and rerun it; do not delete the state or slots by hand. If the old unlock path cannot be verified, use supervised recovery instead. |
| `phase: "wiping-old-slots"`, or `phase: "in-progress"` with evidence old-slot removal may have begun (an original passphrase slot is missing, the original unlock no longer works, or `apply` failed while removing old LUKS keyslots) | Interrupted irreversible step | **Supervised recovery only; never roll back** | Do **not** run `restore`, `uninstall`, `upgrade`, `apply`, or `wipe-slot`. `restore` refuses this persisted phase and must never wipe the new keyslots recorded in `luks_slots`, while the old slots it assumes exist cannot be restored, which can lock the machine. Preserve the offline recovery key and verify the new recovery and FIDO2 slots first. Inspect the manifest and `luks_old_slots_pending`, backups, root/group/setuid state, GRUB/sshd changes, `admind.service`, registry, and `admind-doctor` from a trusted console or recovery medium. Complete the remaining lock-down and verification by hand, only then record completion in the manifest, and never wipe the last verified unlocking slot. If only the recovery key still unlocks the disk, complete key rotation before removing it. |
| `phase: "committed"` with a readable manifest and matching slots | Completion | **Complete; no rollback** | `restore` refuses a committed state. `upgrade` may replace files, units, and config while keeping registry and keys. `uninstall` may restore the original admin paths, but it deliberately keeps the new FIDO2/recovery keyslots and cannot restore old wiped slots. If recorded keys/slots disagree with the disk, treat as **ambiguous** below before any lifecycle change. |
| Manifest unreadable, invalid JSON, missing/unknown `phase`, unsupported `version`, missing backup or LUKS fields, mismatched device/slots, or partially written state | **Ambiguous or incomplete state** | **Stop all destructive changes** | Do not run `apply`, `restore`, `uninstall`, `upgrade`, `wipe-slot`, `luksErase`, or delete `/var/lib/admind/provision`. Preserve at least one verified unlock path and do not remove any keyslot until it is proven redundant. If the installed system will not boot, use a trusted Fedora live medium and [section 6](#6-lose-every-key-offline-recovery-medium). Copy the state directory and redacted `luksDump` output to root-only or offline evidence, then inspect from a trusted console and choose safe rollback only if an old unlock slot is proven intact; otherwise use supervised recovery. |

An interrupted `upgrade` leaves `/var/lib/admind/upgrade/manifest.json` with
`phase: "in-progress"`; successful upgrades remove that directory. Its manifest
records only broker file/unit/config replacements and never registry or LUKS
changes. If it remains, do not start another `upgrade`, `uninstall`, or
`restore` against the provisioning state, and do not delete the directory
blindly. Verify `admind.service`, the registry, and one approved command still
work, then either restore the recorded old files from the upgrade backups and
restart the broker from a trusted console, or reinstall verified package files.
If the upgrade manifest or its backups are unreadable, stop destructive changes
and repair the installed package from the verified checkout only after confirming
the keys and registry are intact.

### Upgrade and uninstall

```sh
/usr/libexec/admind-provision upgrade     # or: python3 -I -m admind.provision upgrade
/usr/libexec/admind-provision uninstall   # or: python3 -I -m admind.provision uninstall
```

- `upgrade` reinstalls package files, wrappers, unit, and config from the current
  package with a transaction over the old files, relabels them, reloads systemd, and
  restarts the broker. Credentials, audit, LUKS keyslots, and the committed provisioning
  state are untouched. A failure restores the old files and restarts the old broker.
- `uninstall` stops and disables the broker, restores root password state, admin-group
  memberships, setuid bits, the sshd drop-in, debug-shell masking, and GRUB files from
  the provisioning manifest, removes the installed files/config/registry/audit/state,
  and **keeps the FIDO2 and recovery LUKS keyslots**. LUKS keyslots wiped during
  provisioning are not restored, so the disk still needs an enrolled key or the
  recovery key at boot. Type `UNINSTALL` to confirm.

## 3. Manual checklist after apply

- Set a firmware administrator password; disable removable/network boot and fix the
  boot order.
- Confirm the GRUB menu cannot be edited without the GRUB password and that rescue or
  single-user entries are unreachable.
- Reboot without any FIDO2 key: the disk must not unlock (no TPM or passphrase keyslot
  remains). Unlock with the recovery key to confirm it works, then reboot with a key.
- With each enrolled key: boot, run `admin /usr/bin/id -u`, enter an interactive tool,
  and confirm wrong/unplugged keys fail.
- Confirm `su`, `sudo`, `pkexec`, root SSH, root console login, rescue/single-user, and
  `debug-shell` are unavailable.
- Store each key safely and apart from the machine; store the recovery key offline.
- Run `admind-doctor` (below) and `python3 scripts/hardware-smoke.py` (the interactive
  release-gate helper installed with the checkout).

## 4. Daily use

```sh
admin /usr/bin/id -u
admin /usr/bin/systemctl status sshd
admin /usr/bin/dnf upgrade
```

The client prints the exact command, working directory, environment overrides, and
expiry, then waits for a touch. One touch authorizes that invocation and its process
tree. Interactive tools get a PTY. A fresh touch is required for every invocation; there
is no timestamp cache. `admin /bin/bash` is an authorized root shell for that invocation
because arbitrary commands include shells.

## 5. Add, revoke, and rotate keys

The `admind-keys` and `admind-luks` helpers must be run through the broker so an
existing key authorizes each change. Both wait for a key-swap prompt after approval.

### Add a spare key (an existing key still works)

1. Connect the working key and run:

   ```sh
   admin /usr/libexec/admind-luks enroll
   ```

2. At the password prompt, enter the existing LUKS passphrase (or pass
   `--unlock-key-file PATH` to `admind-luks`). Touch the working key to approve the
   command. At the prompt, disconnect the working key, connect **only** the new key,
   press Enter, and touch the new key. Its LUKS keyslot is added; note the slot number
   printed.

3. Connect the working key again and run:

   ```sh
   admin /usr/libexec/admind-keys enroll --label "spare"
   ```

4. Touch the working key to approve. At the prompt, disconnect it, connect only the new
   key, press Enter, and touch the new key to create its broker credential.

5. Reboot with the new key to verify it unlocks the disk and is accepted by the broker.
   Record the credential id and the LUKS slot (also shown by
   `admin /usr/libexec/admind-luks list`). The provisioning manifest only tracks keys
   enrolled during `apply`.

### Revoke a lost key (another key still works)

1. List credentials and find the lost key's credential id from your records or
   `admin /usr/libexec/admind-keys list`.
2. Revoke it:

   ```sh
   admin /usr/libexec/admind-keys revoke <credential-id>
   ```

3. Find its LUKS keyslot. For keys enrolled during `apply`, the manifest at
   `/var/lib/admind/provision/manifest.json` maps each `credential_id` to its
   `luks_slots` (and the recovery key's slot). Read it as root from a console or the
   recovery medium. For manually added keys, use the slot number printed when you added
   the key.
4. Wipe the slot (this refuses to remove the last remaining keyslot unless `--force`):

   ```sh
   admin /usr/libexec/admind-luks wipe-slot <slot>
   ```

5. Reboot with an enrolled key and confirm the disk still unlocks.

Substitute (not delete) keys in place: add the replacement first, verify it, then revoke
the lost key and wipe its slot.

### Recovery-key use means rotation

Any use of the LUKS recovery key is treated as a compromise of the enrolled keys.
After recovering, add fresh keys, verify them, revoke every old broker credential, wipe
every old FIDO2 slot, and add a new recovery key (`admin /usr/libexec/admind-luks recovery`)
before destroying the old printed recovery key and wiping its slot.

## 6. Lose every key: offline recovery medium

Use a trusted Fedora live medium. The installed package is on the encrypted root and is
not needed from the medium.

1. Boot the medium (firmware password required). Connect the new FIDO2 key later.
2. Unlock and mount the installed root with the recovery key:

   ```sh
   cryptsetup open /dev/<luks-partition> cryptroot        # enter the recovery key
   mkdir -p /mnt/sysroot
   mount /dev/mapper/cryptroot /mnt/sysroot
   ```

   The LUKS device is the partition backing the root LUKS mapping (for example
   `/dev/nvme0n1p3`; check `lsblk`).

3. List what is there:

   ```sh
   PYTHONPATH=/mnt/sysroot/usr/lib/admind python3 -I -m admind.recover \
     --root /mnt/sysroot --device /dev/<luks-partition> list
   ```

4. Enroll a new key (connect only the new key; touch it twice as prompted):

   ```sh
   PYTHONPATH=/mnt/sysroot/usr/lib/admind python3 -I -m admind.recover \
     --root /mnt/sysroot --device /dev/<luks-partition> enroll --label "recovery key"
   ```

   This creates a broker credential in the installed registry and a touch-only LUKS
   keyslot. `--registry-only` skips the LUKS keyslot. If the disk already has a
   passphrase or the recovery key needs to unlock the volume for the keyslot edit,
   add `--unlock-key-file PATH` (or enter the recovery key/passphrase at the TTY
   prompt).

5. Revoke old credentials and wipe old keyslots (FIDO2 keys and, after recording a new
   recovery key, the old recovery slot). Never wipe the last remaining slot.

   ```sh
   PYTHONPATH=/mnt/sysroot/usr/lib/admind python3 -I -m admind.recover \
     --root /mnt/sysroot --device /dev/<luks-partition> revoke <credential-id>
   PYTHONPATH=/mnt/sysroot/usr/lib/admind python3 -I -m admind.recover \
     --root /mnt/sysroot --device /dev/<luks-partition> wipe-slot <slot>
   ```

6. Sync, unmount, close, and reboot:

   ```sh
   sync; umount /mnt/sysroot; cryptsetup close cryptroot; reboot
   ```

7. Boot with the new key and run `admin /usr/libexec/admind-keys list` and
   `admin /usr/libexec/admind-luks list` to confirm only the intended keys and slots
   remain.

## 7. Drift verification

Run live as root:

```sh
/usr/libexec/admind-doctor
```

From a trusted medium after unlocking and mounting the installed root with the recovery
key, pass the mounted root, the LUKS backing device, and (optionally) the Secure Boot
state to assume. Offline mode does not read the live medium's `/proc` or `/sys` for the
installed system:

```sh
PYTHONPATH=/mnt/sysroot/usr/lib/admind python3 -I -m admind.doctor \
  --root /mnt/sysroot --offline --device /dev/<luks-partition> \
  --secure-boot enabled        # or disabled / auto (reads the live host's Secure Boot state)
```

Offline mode requires `--device`; it checks the target's `/etc/fstab` and
`/etc/crypttab` for unencrypted swap and `/etc/default/grub`, `/etc/kernel/cmdline`, and
GRUB configs for hibernation `resume=`. The doctor also checks root lock, admin accounts
and groups, setuid bits, NOPASSWD sudoers rules, polkit rules, root autologin, sshd
drop-in, debug-shell, GRUB password file, installed files and modes, registry and audit
permissions, active credentials, LUKS tokens (FIDO2 and recovery present; no TPM; no
keyslot without a token), SELinux labels when SELinux is enabled (`restorecon -n -v`),
and in live mode Secure Boot, swap/hibernation, the broker service, and socket
ownership/mode.

Audit records rotate at 10 MiB with five backups (`audit.jsonl.1` ... `.5`) under
`/var/log/admind/`; check that rotation leaves the expected history.

Package updates can restore setuid bits on `su`/`sudo`/`pkexec` or add group
memberships. Re-run `admind-doctor` after updates and fix reported drift through an
approved command or the recovery medium.
