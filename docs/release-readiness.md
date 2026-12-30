# Release readiness gate record

## Gate decision

| Field | Value |
| --- | --- |
| Record ID | ADM-08A-2026-12-30-01 |
| Candidate | admind 0.2.0-dev (unreleased) |
| Candidate code revision | `ecb5f7ce1981b05e373948b2372d6daa5994a171` (`ecb5f7c`) |
| Gate documentation revisions after candidate | `fee5dd2` (hardware validation), `af7ee71` (hardware recovery), `0e0fcba` (security review) — documentation only; no candidate code changes |
| Gate date | 2026-12-30 |
| **Decision** | **NO-GO** |

**Reason:** Mandatory physical hardware evidence is missing (gates 1–10 NOT RUN /
BLOCKED), and the independent review has unresolved high/medium findings with no
retest. No passing result offsets these mandatory failures. This record does not
publish, tag, or authorize a release.

## Evidence matrix for the same candidate (`ecb5f7c`)

| Area | Status | Evidence | Notes |
| --- | --- | --- | --- |
| Packaging / RPM | **PASS (software artifact only)** | Fedora 45 disposable container: built `admind-0.2.0-0.1.dev.fc45.noarch.rpm` from exact `ecb5f7c` archive; installed deps; installed RPM; ran provision/admin `--help` and read-only `plan --user alice` outside source tree (exit 0); upgrade/replace preserved `/etc/admind/credentials.json` and provisioning manifest; `rpm -e` removed payload and preserved enrollment data. | Does not replace physical Fedora VM/hardware validation; candidate docs list includes `key-inventory.md`. Packet: #5 / ADM-02A. |
| Software CI | **PASS** | <https://github.com/Mtolson415/admin/actions/runs/52705319527> — commit `ecb5f7c`, 194 executed, 0 skipped, 0 failed (`Ran 194 tests in 17.083s`, `OK`); CI installs `fido2` so virtual-key integration tests execute. | Separate from physical hardware; packet #7 / ADM-02C. |
| Simulated provisioning recovery | **PASS (simulation only)** | `tests/test_provision_recovery.py` (merged in `1d8c07b`) covers irreversible phase refusal, persistence failures, unreadable manifests, missing backups, unlock-path guard, repeated restore unchanged state; all included in the 194-test CI pass above. | Does not satisfy physical recovery rehearsal; packets #4 / ADM-01C and #3 / ADM-01B. |
| Physical validation gates 1–5 | **BLOCKED / NOT RUN** | [hardware-validation.md](hardware-validation.md): only one physical Thetis key visible (two required), no prepared disposable encrypted Secure Boot VM, no privileged console; no PASS claimed. | Mandatory failure; virtual keys cannot satisfy this gate. Packet #10 / ADM-03A. |
| Physical recovery/rehearsal gates 6–10 | **BLOCKED / NOT RUN** | [hardware-recovery.md](hardware-recovery.md): prerequisite ADM-03A blocked; disposable snapshots and recovery rehearsal not executed. | Mandatory failure. Packet #8 / ADM-03B. |
| Independent security/recovery review | **OPEN FINDINGS / NOT RETESTED** | [security-review.md](security-review.md): independent automated static review at exact revision `ecb5f7c`; 0 critical, 3 high, 6 medium, 4 low/info unresolved; reviewer did not run tests; human/external review still recommended. | Unresolved high findings and retest gap block release conservatively. Packet #17 / ADM-07A. |
| Design and operator documentation | **PASS (documents complete)** | `docs/runbook.md` (#2), `docs/key-inventory.md` (#9), `docs/authentication-policy.md` (#12), `docs/project-identity.md` (#14), `docs/gnome-approval.md` (#15), `docs/agent-integration.md` (#16). | Auth/GNOME/agent proposals require owner decisions and are not release blockers; policies unchanged. |

## Mandatory failures and required revalidation

1. **Physical hardware gates 1–10 missing** → NO-GO. Must run gates 1–5 with two
   physical Thetis keys on a disposable encrypted Fedora VM with UEFI Secure Boot and
   enforcing SELinux, then gates 6–10 on disposable snapshots, recording redacted
   evidence for the same candidate revision.
2. **Independent review findings unresolved** → NO-GO. Address or explicitly accept
   high findings, retest affected security/recovery checks, and record disposition/
   retest status; a human/external independent review should sign off.
3. **Candidate changes** → any code, packaging, test, or security-policy change after
   `ecb5f7c` invalidates affected rows above; rerun CI, packaging validation, affected
   security/recovery checks, and review disposition for the new candidate revision.
4. **Documentation-only changes** → recheck links/evidence consistency and record the
   new documentation revision; no publishing or tagging is authorized by this gate.

No release artifact was published or tagged.
