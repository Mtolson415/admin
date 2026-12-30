# Independent security and recovery review

## Review record

| Field | Value |
| --- | --- |
| Reviewer | Independent automated review subagent (separate fresh-context session; not a human certification) |
| Review date | 2026-12-30 |
| Exact reviewed revision | `ecb5f7ce1981b05e373948b2372d6daa5994a171` (`ecb5f7c`) |
| Later gate-doc note | Subsequent commits on this branch add evidence/gate documentation only; candidate code is unchanged |
| Scope | `SECURITY.md`, `docs/runbook.md`, `docs/key-inventory.md`, `docs/authentication-policy.md`, `admind/*.py`, `admind/provision/*.py`, and tests `test_audit.py`, `test_lifecycle.py`, `test_doctor.py`, `test_recover.py`, `test_luks.py` |
| Method | Static, read-only review; no files modified, no commits created, no privileged commands run |
| Hardware evidence | Out of scope; physical gates remain NOT RUN/BLOCKED in [hardware-validation.md](hardware-validation.md) and [hardware-recovery.md](hardware-recovery.md) |

## Disposition

- **Unresolved critical findings: none identified.**
- **Unresolved high findings: 3** (listed below); these are not remediated or retested in this review packet.
- **Unresolved medium findings: 6**.
- **Low/info observations: 4**.
- **Retest status: NOT RETESTED.** Findings were not fixed in ADM-07A (this packet only records the review), so disposition is documented as open and release gating must remain conservative. A human/external independent security review is still recommended before a stable release.

## Findings (redacted)

### High

1. **Offline doctor can certify host state instead of target state**
   - References: `admind/doctor.py`, `admind/provision/fedora.py`.
   - Summary: `--offline --root` still consults host `passwd`/`systemctl` state and expects `<root>/sys/fs/selinux/enforce`, so an offline check can reflect the recovery medium rather than the mounted target. Contradicts documented offline verification behavior.
   - Disposition: open; retest pending.

2. **Provisioning does not reject existing broker installation or stale active registry**
   - References: `admind/provision/base.py`, `admind/provision/fedora.py`.
   - Summary: preflight checks provisioning state/LUKS tokens but not an existing `/etc/admind/credentials.json`, config, service, or installed files when no manifest exists. Existing active credentials can be backed up/reused or later restored by `uninstall`, bypassing the ambiguous-state stop rule.
   - Disposition: open; retest pending.

3. **Rollback LUKS safety is incomplete**
   - References: `admind/provision/base.py`, `admind/provision/fedora.py`.
   - Summary: rollback verifies only that some non-added keyslot exists, not a verified usable unlock path; slot wipes omit the already-available unlock key and rely on prompting, and slot-enumeration failure falls back to assuming recorded slots are current before attempting wipes.
   - Disposition: open; retest pending.

### Medium

1. **Durable transaction recording has crash windows and untracked LUKS slots** — `admind/provision/base.py`: file/directory mutations can precede manifest persistence, and newly created keyslots are recorded only after enrollment/parsing, leaving possible crash windows for rollback discovery.
2. **Recovery enrollment does not preserve incomplete evidence reliably** — `admind/recover.py`, `admind/lifecycle.py`: cleanup/audit errors are suppressed after partial broker/LUKS enrollment, which can conflict with the inventory contract's durable incomplete records.
3. **Offline/live storage encryption checks accept non-LUKS encryption** — `admind/provision/fedora.py`: mount/swap checks require a crypt layer rather than verifying LUKS, and offline crypttab parsing checks mapper naming rather than LUKS source type.
4. **Touch-only/PIN policy is not enforced consistently on LUKS enrollment** — `admind/fido2_backend.py`, `admind/provision/fedora.py`: missing `clientPin` option is treated as compliant, LUKS enrollment does not perform the PIN check, and `systemd-cryptenroll` does not explicitly disable client PIN.
5. **Doctor does not validate manifest phase/version before using it** — `admind/doctor.py`, `admind/provision/base.py`: any JSON manifest can be consumed without rejecting incomplete/irreversible/unsupported manifests as ambiguous state.
6. **Shareable-report redaction has gaps** — `admind/doctor.py`, `admind/lifecycle.py`: raw credential labels and host identifier are exposed in existing doctor fields/warnings, and nested recovery/device identifiers are not fully redacted by the helper.

### Low / info

- Audit append is fail-open and audit records contain command/credential fields by design; root-only storage protects local files but exports need redaction.
- State-directory removal is best-effort and may leave stale manifests.
- Installed code is copied from the checkout without requiring a root-owned/verified source tree.
- Existing documented limitations (detached `setsid` processes, manual LUKS mapping, pending hardware gates) remain relevant.

## Validation and privacy notes

- Static inspection only; no tests were executed by the reviewer.
- Existing fake-adapter tests do not cover the offline host/target boundary, existing-registry provisioning path, rollback unlock-key omission, transaction crash windows, or manifest-phase ambiguity.
- No credential ids, device serials, recovery keys, or key mappings are included in this report. Follow [SECURITY.md](../SECURITY.md) for private vulnerability reporting.
