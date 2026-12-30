# Changelog

## 0.2.0-dev (unreleased)

The `SecImp` rewrite replaces the 0.1.0 launcher/`setup.py` account model.

### Added

- `admind` root broker and `admin` client: exact command line shown and signed
  (canonical JSON over argv, cwd, allowlisted env, UID, host ID, single-use nonce,
  TTL), touch-only FIDO2 assertions, no-shell execution, PTY proxy for interactive
  tools, process-tree session cleanup, structured audit log.
- Touch-only FIDO2 backend (`python3-fido2`, discoverable credentials, refuses
  PIN-protected keys) with a software test authenticator.
- Fedora provisioner (`plan`/`apply`/`restore`/`upgrade`/`uninstall`) with LUKS2
  FIDO2 keyslots, generated recovery key, per-key broker self-test, root lock,
  admin-group/setuid removal, `sshd` drop-in, `debug-shell` mask, GRUB password,
  SELinux relabeling, old-keyslot wiping after explicit `WIPE`, transactional
  rollback, and block-stack LUKS discovery (LVM-on-LUKS, Btrfs, multiple volumes).
- Approved-command lifecycle tools: `admind-keys`, `admind-luks`, offline
  `admind-recover`, and read-only `admind-doctor` with a real `--offline` mode
  (`--device`, live or explicit Secure Boot state, fstab/crypttab/GRUB checks).
- Audit rotation/retention, broker connection cap and challenge rate limit.
- Broker PTY launch through a helper process instead of `preexec_fn`.
- Packaging spec (`packaging/admind.spec`), changelog, and interactive hardware
  release-gate helper (`scripts/hardware-smoke.py`).
- Virtual CTAP2/FIDO2 key (`tools/virtual_fido.py`) with CTAPHID framing, minimal
  CBOR, discoverable ES256 credentials, touch approve/deny/timeout, credential
  persistence, `hmac-secret` and CTAP PIN protocol 1 key agreement (enough for real
  `systemd-cryptenroll`/`systemd-cryptsetup` LUKS flows), and a `/dev/uhid` backend;
  optional integration tests drive the real `python-fido2` backend against it (CI
  installs `fido2`), plus a VM/uhid runbook (`docs/virtual-key-testing.md`).
- LUKS operations (`admind-provision apply`, `admind-luks`, `admind-recover`) supply the
  existing LUKS passphrase via a root-only temporary `--unlock-key-file` (prompted or
  passed as `--unlock-key-file`), fixing a real systemd-cryptenroll prompt hang on
  non-interactive runs.
- Validated the uhid virtual key in a Fedora 45 Cloud VM with real python-fido2 2.2.1,
  libfido2 1.17, systemd 262: FIDO2/recovery enrollment, `systemd-cryptsetup` unlock,
  `admind-keys`, `admind-luks`, and the full broker/client path.

### Changed

- Removed the 0.1.0 `admin` launcher, `setup.py` admin-account provisioner, and
  their tests.
- Removed `ADMIND_FAKE_KEY` and `ADMIND_*_ALLOW_NON_ROOT` environment bypasses from
  installed helpers; tests inject seams directly.
- Provisioning checks required tools and `python3-fido2`, all mounted data/swap
  volumes for encryption, and SELinux labels after install.
- Rollback removes registry/audit lock files and empty managed directories; it
  restores the original root-password state (`P`, `NP`, or already locked).

### Fixed

- Credential ids starting with `-` are accepted by `revoke` commands.
- Failed recovery enrollment cleans up the registry entry and any new LUKS slot.

### Not yet done

- Hardware release gates (`SECURITY.md`) must pass on physical keys and enforcing
  Fedora Secure Boot before tagging 0.2.0; virtual-key uhid/VM/LUKS runs and
  USB-level boot-unlock emulation still need a real Fedora VM lab.
- Own Secure Boot keys/signed UKI, dm-verity/IMA measurement, per-invocation cgroup
  scopes, and off-host audit shipping are future hardening.
