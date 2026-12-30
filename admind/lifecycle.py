"""Credential lifecycle: enroll, list, and revoke admin keys in the registry."""

from . import audit
from .registry import Registry, new_entry, utc_now_iso


def list_keys(registry):
    return [
        {
            "id": entry["id"],
            "label": entry["label"],
            "role": entry["role"],
            "uid_level": entry["uid_level"],
            "created_at": entry["created_at"],
            "revoked_at": entry["revoked_at"],
        }
        for entry in registry.load()["credentials"]
    ]


def enroll_key(registry, *, credential_id, public_key, label, audit_path=None, when=None):
    entry = new_entry(
        credential_id=credential_id,
        public_key=public_key,
        label=label,
        when=when or utc_now_iso(),
    )
    registry.add(entry)
    if audit_path is not None:
        audit.append(audit_path, "key.enroll", credential_id=entry["id"],
                     label=entry["label"], role=entry["role"], uid_level=entry["uid_level"])
    return entry


def revoke_key(registry, credential_id, *, audit_path=None, when=None):
    entry = registry.revoke(credential_id, when=when or utc_now_iso())
    if audit_path is not None:
        audit.append(audit_path, "key.revoke", credential_id=entry["id"],
                     label=entry["label"], revoked_at=entry["revoked_at"])
    return entry
