# Physical key and cold-boot validation

Status: **NOT RUN — BLOCKED**. No hardware release-gate result is claimed.

## Candidate and environment record

| Field | Value |
| --- | --- |
| Intended candidate commit | `ecb5f7c` (Fedora 45 main after ADM-04B/04C) |
| Attempt date | 2026-12-30 |
| Host environment | Fedora Linux 45 Workstation, Linux 7.3.11-300.fc45.x86_64 |
| Physical keys visible | One Thetis Security Key (USB `1ea8:f829`, bus 009 device 004) |
| Second physical key | Not visible; acceptance requires two physical Thetis keys |
| Server/VM prerequisites | No prepared disposable Fedora VM with LUKS2 root, UEFI Secure Boot, enforcing SELinux, and USB passthrough; current session is uid 1001 with no privileged console |
| Virtual authenticator runs | Separated in [virtual-key-testing.md](virtual-key-testing.md); virtual keys cannot satisfy this gate |
| Workstation changes | None; provisioning on this workstation is not authorized |

## SECURITY.md gates 1–5

| Gate | Required physical check | Result | Reason / evidence |
| --- | --- | --- | --- |
| 1 | Fresh encrypted Fedora VM install; `plan` changes nothing; `apply` succeeds with two physical keys | **NOT RUN / BLOCKED** | No disposable LUKS2/Secure Boot VM ready; only one physical Thetis key visible (two required). |
| 2 | Every boot requires a key touch; booting without a key offers only the recovery-key prompt (no TPM/passphrase bypass) and recovery key unlocks | **NOT RUN / BLOCKED** | Same disposable encrypted VM and cold-boot/OVMF environment not available; no recovery-boot result claimed. |
| 3 | `admin /usr/bin/id -u` succeeds only with an enrolled key touch; wrong key, unplugged key, timeout, tampered request, and replay fail and are audited | **NOT RUN / BLOCKED** | Requires provisioned disposable VM with two physical keys; cannot record physical touch/rejection evidence from an unprovisioned host. Unit and virtual-key rejection tests are separate software results. |
| 4 | Interactive tools work in the PTY with correct window size, Ctrl-C, and exit codes; disconnect kills processes | **NOT RUN / BLOCKED** | Requires physical-key provisioned disposable VM and interactive hardware session; no PASS claimed. |
| 5 | After provisioning: `su`, `sudo`, `pkexec`, root SSH, root console login, rescue/single-user, `debug-shell`, and GRUB menu editing are unavailable | **NOT RUN / BLOCKED** | Requires completed `apply` on the disposable VM; host workstation was not modified. |

## Redaction and disposition

No raw USB serials, credential ids, recovery keys, or LUKS mappings are recorded here.
Because gates 1–5 have no physical evidence, the hardware validation packet remains
**blocked** and must not be used as a passing release gate. To complete it, provision
a disposable LUKS2 Fedora VM with UEFI Secure Boot and enforcing SELinux, attach two
physical Thetis keys via USB passthrough, run the SECURITY.md gates 1–5, and record
redacted outputs, Fedora build, key models/firmware, and date against the exact
candidate revision.
