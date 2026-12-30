# Unified broker and LUKS key inventory

This document defines the inventory contract for relating broker credentials
(approval authority) to LUKS keyslots and tokens (disk-unlock authority). It is a
read-only reconciliation model: the registry, the LUKS header, and the provisioning
manifest remain the authorities, and the inventory never grants, revokes, or wipes
anything.

## Separate authorities

- **Broker authority** is `/etc/admind/credentials.json`. An active credential can
  approve commands through the broker. Revoking a credential removes only that
  approval authority.
- **Disk authority** is the LUKS2 header on the root device (keyslots and
  `systemd-fido2` / `systemd-recovery` tokens). A slot can unlock the disk at boot
  even when no broker credential references it. Wiping a keyslot removes only disk
  unlock authority.
- **Relationship evidence** is recorded explicitly when an operation knows both
  sides: the provisioning manifest's `enrollments`/`recovery_slots` mappings, or a
  lifecycle operation that observes both the broker credential and the LUKS slot.
  A matching label, slot number, enrollment time, or key description is not
  evidence that two records belong to the same physical key.
- **Recovery readiness** is a separate assessment of the recovery path. It requires
  an observed `systemd-recovery` token/slot and verification evidence, not merely
  an active broker credential.

The inventory reports the four authorities independently. A partial operation is
kept as incomplete evidence instead of being collapsed into a successful pair.

## Record fields

Each inventory record is a JSON object with stable internal identity and optional
broker/disk halves:

| Field | Meaning |
| --- | --- |
| `record_id` | Stable opaque inventory id; safe to redact in shareable output. |
| `label` | Operator-facing label copied from the recorded authority; never used to match keys. |
| `status` | `paired`, `broker_only`, `disk_only`, `incomplete`, `revoked`, or `unknown`. |
| `broker` | `null`, or `{credential_id, role, uid_level, created_at, revoked_at, state}`. |
| `disk` | `null`, or `{device, slot, token_type, state, observed_at}`. |
| `relationship` | `explicit` with its `source` (`provision_manifest`, `lifecycle_operation`) or `none`; never `label_match`. |
| `enrolled_at` | Earliest recorded enrollment timestamp for the broker or disk side. |
| `last_verified_at` | Optional timestamp of an actual successful unlock/approval verification, with `last_verified_by` (`boot`, `broker_command`, `cryptsetup_test`, `doctor`, or `operator`). |
| `recovery` | `null` or `{device, slot, token_type, present, verified_at, ready}` for the recovery-key record. |
| `evidence` | List of source/issue markers such as `registry_missing`, `luks_unavailable`, `slot_missing`, or `manifest_mapping_missing`. |
| `recovery_ready` | `true` only when a present `systemd-recovery` slot has verification evidence and at least one other verified unlock path exists. |

Timestamps are UTC RFC 3339 strings. `state` for broker is `active` or `revoked`;
for disk it is `present`, `missing`, or `unavailable`. Unknown values are represented
with `unknown` and an evidence marker, not guessed.

## Relationships and status rules

1. A broker credential and a LUKS slot become **paired** only with explicit
   relationship evidence recorded at enrollment or by an operation that saw both
   changes. Both halves must still exist and be active/present.
2. A broker credential without disk relationship evidence is **broker_only**, even
   if a slot with the same label or slot number exists.
3. A LUKS FIDO2/recovery slot without broker relationship evidence is **disk_only**.
   It still unlocks the disk and must be tracked for revocation/recovery.
4. A partial operation (for example broker enrollment succeeded but LUKS enrollment
   failed) is **incomplete**. It stays incomplete after restart until reconciled by
   an explicit idempotent retry or cleanup; it must not be reported as paired.
5. A revoked broker credential is **revoked**. If its recorded paired LUKS slot is
   still present, report `broker.state: revoked`, `disk.state: present`, and
   `recovery_ready` unchanged; never report disk access removed. Conversely,
   wiping a slot while the broker credential stays active must still show the active
   broker credential (**broker_only**).
6. If the registry or LUKS metadata cannot be read, affected records are **unknown**
   with `registry_missing`/`luks_unavailable` evidence. Unreadable state is not a
   match and does not justify destructive changes.
7. `last_verified_at` is set only by a successful verification. Presence in a
   registry or token list is not verification of a physical touch or successful
   unlock.

## Example records

```json
[
  {
    "record_id": "rec-7f3a",
    "label": "carried key",
    "status": "paired",
    "broker": {"state": "active", "role": "admin", "uid_level": null,
               "created_at": "2026-12-30T07:20:00Z", "revoked_at": null},
    "disk": {"state": "present", "device": "/dev/nvme0n1p3", "slot": "2",
             "token_type": "systemd-fido2"},
    "relationship": {"kind": "explicit", "source": "provision_manifest"},
    "enrolled_at": "2026-12-30T07:20:00Z",
    "last_verified_at": "2026-12-30T08:00:00Z",
    "last_verified_by": "boot",
    "recovery": {"device": "/dev/nvme0n1p3", "slot": "4",
                 "token_type": "systemd-recovery", "present": true,
                 "verified_at": "2026-12-30T07:25:00Z", "ready": true},
    "evidence": [],
    "recovery_ready": true
  },
  {
    "record_id": "rec-91c2",
    "label": "spare label",
    "status": "broker_only",
    "broker": {"state": "active", "role": "admin", "uid_level": null,
               "created_at": "2026-12-30T09:00:00Z", "revoked_at": null},
    "disk": null,
    "relationship": {"kind": "none"},
    "evidence": ["manifest_mapping_missing"],
    "recovery_ready": true
  },
  {
    "record_id": "rec-33ad",
    "label": "spare label",
    "status": "disk_only",
    "broker": null,
    "disk": {"state": "present", "device": "/dev/nvme0n1p3", "slot": "2",
             "token_type": "systemd-fido2"},
    "relationship": {"kind": "none"},
    "evidence": ["registry_entry_missing"]
  },
  {
    "record_id": "rec-55e0",
    "label": "lost key",
    "status": "revoked",
    "broker": {"state": "revoked", "role": "admin", "uid_level": null,
               "created_at": "2026-12-30T07:20:00Z",
               "revoked_at": "2026-12-30T10:00:00Z"},
    "disk": {"state": "present", "device": "/dev/nvme0n1p3", "slot": "2",
             "token_type": "systemd-fido2"},
    "relationship": {"kind": "explicit", "source": "provision_manifest"},
    "evidence": ["disk_access_still_present"]
  },
  {
    "record_id": "rec-unknown-credential",
    "label": "unknown",
    "status": "unknown",
    "broker": null,
    "disk": null,
    "relationship": {"kind": "none"},
    "evidence": ["registry_missing", "luks_unavailable"]
  }
]
```

The two `spare label` examples intentionally share a label and must remain separate:
one is broker-only and one is disk-only. A slot number is local to a device and can
be reused after wiping; only the explicitly recorded pairing identifies the pair that
existed at enrollment time.

## Reconciliation and presentation

- Reconciliation compares recorded lifecycle state with the current registry, the
  provisioning manifest mappings, and read-only LUKS slot/token metadata.
- Missing records (present in one authority but never recorded), stale records
  (recorded but no longer present), and unavailable records (authority unreadable)
  produce distinct results with actionable evidence markers.
- Reconciliation and doctor output must be read-only and must redact credential ids,
  device serials, and any key material in shareable reports (use `record_id` or a
  short non-reversible label/id prefix as appropriate).
- Retrying reconciliation is idempotent: unchanged authorities produce unchanged
  inventory records, and an incomplete record remains incomplete until both sides
  are observed or explicitly cleaned up.
