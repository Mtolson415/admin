# Optional PIN and user-verification policy

Status: **decision proposal only**. Current behavior remains touch-only presence
(`user_presence=yes`, `user_verification=no`) for broker assertions and LUKS FIDO2
enrollment. No code, enrollment, or policy change is authorized by this document;
the repository owner must approve a policy change explicitly before implementation.

## Decision summary

Retain touch-only presence as the default and only release-gate policy for 0.2.0.
Evaluate PIN and built-in user verification (UV) as an opt-in, explicitly configured
policy for a later release, with no silent downgrade and no automatic migration.

Touch-only behavior is preserved:

- Broker requests require a physical touch (`getAssertion` with user presence) and
  no PIN or built-in UV.
- Provisioning enrolls LUKS FIDO2 keys with `--fido2-with-user-presence=yes` and
  `--fido2-with-user-verification=no`.
- PIN-protected keys are refused for touch-only enrollment; a key that reports a
  configured PIN or unsupported UV is not silently treated as compliant.

## Comparison

| Criterion | Touch-only presence (current, recommended default) | PIN (`clientPin`) | Hardware user verification (built-in UV, e.g. fingerprint) |
| --- | --- | --- | --- |
| What is checked | Physical touch / presence | Touch plus knowledge of a PIN (CTAP2 PIN protocol) | Touch plus biometric/device-local UV |
| Broker compatibility | Existing `Fido2Authenticator` requests presence only; simplest portable path | Requires PIN prompt, retry, lockout, and secure PIN entry handling in client, broker enrollment, and offline recovery | Requires UV-capable device and UV prompt/cancellation handling; availability varies by key/firmware |
| Enrollment compatibility | Works with all keys supported today; refuses keys with PIN configured | Existing keys without PIN need explicit PIN setup; not all keys support CTAP2 PIN or meet policy requirements | Existing keys may not have UV hardware or may not have enrolled fingerprints; enrollment must fail closed |
| Boot / LUKS implications | `systemd-cryptenroll --fido2-with-user-presence=yes --fido2-with-user-verification=no` matches current initramfs/stdboot flow | LUKS FIDO2 enrollment and boot unlock need PIN-capable `systemd-cryptenroll`/libfido2 behavior; initramfs prompt/input support must be validated | LUKS/boot UV behavior is firmware/device dependent and must be validated on the boot path, not just in userspace |
| Recovery implications | Recovery key remains independent; recovery medium uses current touch-only `admind-recover` | Offline recovery enrollment/assertion needs PIN handling; losing the PIN or repeated failures can block that key | Offline recovery needs UV-capable key and non-interactive prompt behavior; recovery key still must remain usable |
| Cancellation / lockout | Touch timeout/deny returns failure; no reusable credential state | User cancellation, wrong PIN, retry counter, and device lockout must fail closed without fallback | UV cancel, mismatch, or unavailable sensor must fail closed without downgrade |
| Migration cost | None | Requires owner-approved PIN policy, client/broker changes, enrollment/slot rotation, recovery updates, and new hardware gates | Requires owner-approved UV policy, device capability checks, client/broker changes, enrollment/slot rotation, recovery updates, and hardware UI validation |
| Security tradeoff | Theft of an unlocked-touch key is administrative access; custody is the boundary | Adds a second factor but introduces PIN sharing/storage and lockout risks | Local biometric convenience, but adds device/firmware trust and availability dependence |
| Recommendation | Keep as default for 0.2.0 | Do not implement without owner decision; future opt-in policy | Do not implement without owner decision; future opt-in policy for supported devices |

## Policy rules and edge cases

1. **Unsupported devices fail closed.** If an approved policy requires PIN or UV,
   a key that cannot provide the required factor is rejected for enrollment with an
   actionable error. It is not enrolled as touch-only under that policy.
2. **No silent downgrade.** A failed PIN/UV setup, cancel, timeout, missing sensor,
   unsupported firmware, or boot prompt limitation must never fall back to
   touch-only approval or touch-only LUKS enrollment. The operation fails and is
   audited without secret material.
3. **No automatic migration.** Existing touch-only broker credentials and LUKS
   keyslots are not rewritten in place. A future migration must be explicit and
   staged: approve the policy change, add new policy-compliant credentials and LUKS
   slots, verify boot and broker approval, then revoke old credentials and wipe old
   slots. Recovery-key handling and a rollback plan are required before removing
   any old path.
4. **Cancellation is a denial.** Touch cancel, PIN cancel, UV cancel, timeout, and
   unplug all return denial to the requester and never consume an approval or
   create a reusable timestamp. Repeated failed PIN/UV attempts follow the device's
   retry limits and must not be bypassed by admind.
5. **Recovery must stay independent.** The LUKS recovery key and offline recovery
   medium remain available for key management; any future PIN/UV policy must define
   how `admind-recover` authenticates a new key and how lost PIN/UV hardware is
   rotated without weakening the disk unlock path.
6. **No policy inference from metadata.** Labels, token types, or key models do not
   prove PIN/UV capability or enrollment state; capability is checked against the
   device and policy at enrollment and recorded as evidence.
7. **Owner approval gate.** Any change to requested CTAP2 options, LUKS enrollment
   flags, PIN/UV prompts, migration rules, or recovery behavior requires explicit
   owner approval, updated requirement IDs/checks, and rerunning affected hardware,
   recovery, and security gates.

## Open questions for owner approval

- Whether a future release should offer PIN, built-in UV, either, or remain
  touch-only only.
- Which devices and Fedora/initramfs versions are in scope for boot-time PIN/UV.
- Whether recovery-medium enrollment must match the broker policy or use a
  separately approved recovery policy.
- Whether keys with an existing PIN must be refused or explicitly reset with
  owner-approved guidance.
