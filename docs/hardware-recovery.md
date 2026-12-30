# Physical recovery, rotation, and upgrade rehearsal

Status: **NOT RUN — BLOCKED**. No physical recovery-gate result is claimed.

## Candidate and prerequisites

| Field | Value |
| --- | --- |
| Intended candidate commit | `ecb5f7c` |
| Attempt date | 2026-12-30 |
| Prerequisite | ADM-03A physical validation gates 1–5 are blocked in [hardware-validation.md](hardware-validation.md) |
| Environment | One physical Thetis Security Key visible; no second physical key; no prepared disposable Secure Boot/LUKS2 Fedora VM snapshots |
| Workstation changes | None; recovery rehearsal must use disposable snapshots, not the daily workstation |

## SECURITY.md gates 6–10

| Gate | Required physical rehearsal | Result | Reason / evidence |
| --- | --- | --- | --- |
| 6 | Failure injection at recovery-key confirmation, self-test, GRUB setup, and old-slot wipe; rollback before irreversible step and no lockout after | **NOT RUN / BLOCKED** | Requires provisioned disposable encrypted Fedora VM snapshots with two physical keys; prerequisite ADM-03A not executed. |
| 7 | Add spare key via `admind-luks enroll` + `admind-keys enroll`, revoke lost key, wipe its LUKS slot, boot with remaining key | **NOT RUN / BLOCKED** | Two physical keys and cold-boot VM snapshots unavailable; no physical enrollment/revocation result claimed. |
| 8 | Lose every key, recover from trusted medium with recovery key, enroll new key, rotate old credentials/slots | **NOT RUN / BLOCKED** | Requires physical recovery medium and bootable disposable VM; only one key visible and recovery path not rehearsed on hardware. |
| 9 | `admind-doctor` (live and `--offline --device DEV --secure-boot …`) clean; package updates that restore setuid bits or add admin groups detected | **NOT RUN / BLOCKED** | Offline/live doctor software checks exist and are unit-tested, but package-update and installed-system drift evidence on the disposable VM was not collected. |
| 10 | `admind-provision upgrade` keeps keys/registry; `uninstall` restores admin paths and leaves LUKS slots intact; `scripts/hardware-smoke.py` PASS recorded | **NOT RUN / BLOCKED** | Requires provisioned physical-key VM; hardware smoke test and physical reboot/remaining-key verification not executed. |

## Redaction and disposition

No recovery keys, credential ids, LUKS slot mappings, or private raw logs are recorded.
Virtual-key and unit-test results remain separate software evidence and cannot
satisfy gates 6–10. Recovery/rotation rehearsal remains **blocked** and must be run
on disposable snapshots with two physical Thetis keys after ADM-03A passes, recording
redacted smoke output, successful reboot, remaining-key access, and exact candidate
revision.
