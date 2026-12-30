"""Credential lifecycle: enroll, list, revoke, and reconcile admin keys.

The registry remains the broker authority and LUKS headers remain the disk
authority. This module keeps durable lifecycle records so partial enrollments
and explicit broker/LUKS relationships survive restarts; reconciliation only
reports drift and never modifies either authority.
"""

import contextlib
import hashlib
import json
import os
import tempfile
from pathlib import Path

from . import audit
from .registry import Registry, RegistryError, new_entry, utc_now_iso

INVENTORY_VERSION = 1
STATUSES = frozenset({
    "paired", "broker_only", "disk_only", "incomplete", "revoked", "unknown",
})
MANAGED_EVIDENCE = frozenset({
    "registry_missing", "luks_unavailable", "registry_entry_missing",
    "slot_missing", "disk_access_still_present", "manifest_mapping_missing",
    "inventory_record_missing", "disk_only_slot",
})


class LifecycleError(RuntimeError):
    pass


class InventoryError(LifecycleError):
    pass


def _record_id(kind, value):
    digest = hashlib.sha256(f"{kind}:{value}".encode("utf-8")).hexdigest()[:12]
    return f"rec-{digest}"


def inventory_path_for(registry):
    """Return the root-only lifecycle inventory path for a registry."""
    path = Path(registry.path) if hasattr(registry, "path") else Path(registry)
    if path.name == "credentials.json":
        parent = path.parent
        if parent.name == "admind" and parent.parent.name == "etc":
            root = parent.parent.parent
        elif parent.name == "etc":
            root = parent.parent
        else:
            root = parent
    else:
        root = path.parent
    return root / "var" / "lib" / "admind" / "lifecycle.json"


def _empty_inventory():
    return {"version": INVENTORY_VERSION, "records": []}


def validate_inventory(inventory):
    if not isinstance(inventory, dict):
        raise InventoryError("invalid lifecycle inventory: expected a JSON object")
    if set(inventory) != {"version", "records"}:
        raise InventoryError("invalid lifecycle inventory: unexpected top-level fields")
    if inventory.get("version") != INVENTORY_VERSION:
        raise InventoryError("invalid lifecycle inventory: unsupported version")
    records = inventory.get("records")
    if not isinstance(records, list):
        raise InventoryError("invalid lifecycle inventory: records must be a list")
    seen = set()
    for record in records:
        if not isinstance(record, dict):
            raise InventoryError("invalid lifecycle inventory: record must be an object")
        rid = record.get("record_id")
        if not isinstance(rid, str) or not rid or rid in seen:
            raise InventoryError("invalid lifecycle inventory: missing or duplicate record_id")
        seen.add(rid)
        if record.get("status") not in STATUSES:
            raise InventoryError("invalid lifecycle inventory: unknown record status")
        if not isinstance(record.get("evidence"), list) or any(
            not isinstance(item, str) for item in record.get("evidence", [])
        ):
            raise InventoryError("invalid lifecycle inventory: evidence must be a list of strings")
        if record.get("broker") is not None and not isinstance(record.get("broker"), dict):
            raise InventoryError("invalid lifecycle inventory: broker must be an object or null")
        if record.get("disk") is not None and not isinstance(record.get("disk"), dict):
            raise InventoryError("invalid lifecycle inventory: disk must be an object or null")
        relationship = record.get("relationship")
        if relationship is not None and not isinstance(relationship, dict):
            raise InventoryError("invalid lifecycle inventory: relationship must be an object")
    return inventory


def load_inventory(path):
    path = Path(path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return _empty_inventory()
    except OSError as exc:
        raise InventoryError(f"cannot read lifecycle inventory: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InventoryError(f"cannot parse lifecycle inventory: {exc}") from exc
    return validate_inventory(data)


def save_inventory(path, inventory):
    path = Path(path)
    validate_inventory(inventory)
    payload = json.dumps(inventory, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(path.parent, 0o700)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
            os.chmod(path, 0o600)
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError as exc:
        raise InventoryError(f"cannot persist lifecycle inventory: {exc}") from exc
    return inventory


def _broker_from_entry(entry):
    revoked = entry.get("revoked_at") is not None
    return {
        "credential_id": entry["id"],
        "label": entry.get("label"),
        "state": "revoked" if revoked else "active",
        "role": entry.get("role"),
        "uid_level": entry.get("uid_level"),
        "created_at": entry.get("created_at"),
        "revoked_at": entry.get("revoked_at"),
    }


def _new_record(record_id, *, label, status, broker=None, disk=None,
                relationship=None, enrolled_at=None, evidence=None):
    return {
        "record_id": record_id,
        "label": label or "",
        "status": status,
        "broker": broker,
        "disk": disk,
        "relationship": relationship or {"kind": "none"},
        "enrolled_at": enrolled_at,
        "last_verified_at": None,
        "last_verified_by": None,
        "recovery": None,
        "evidence": list(evidence or []),
        "disk_access_removed": False,
    }


def _record_from_entry(entry, *, status="broker_only", evidence=None):
    broker = _broker_from_entry(entry)
    return _new_record(
        _record_id("credential", broker["credential_id"]),
        label=broker.get("label") or "",
        status=status,
        broker=broker,
        enrolled_at=broker.get("created_at"),
        evidence=evidence,
    )


def _find_by_credential(records, credential_id):
    for record in records:
        broker = record.get("broker") or {}
        if broker.get("credential_id") == credential_id:
            return record
    return None


def _find_by_id(records, record_id):
    for record in records:
        if record.get("record_id") == record_id:
            return record
    return None


def _add_evidence(record, code):
    evidence = record.setdefault("evidence", [])
    if code not in evidence:
        evidence.append(code)


def _remove_evidence(record, codes):
    codes = set(codes)
    record["evidence"] = [item for item in record.get("evidence", []) if item not in codes]


def _append_record(path, record):
    inventory = load_inventory(path)
    if _find_by_id(inventory["records"], record["record_id"]) is None:
        inventory["records"].append(record)
        save_inventory(path, inventory)
    return record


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


def enroll_key(registry, *, credential_id, public_key, label, audit_path=None,
               when=None, inventory_path=None):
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
    path = Path(inventory_path) if inventory_path is not None else inventory_path_for(registry)
    try:
        inventory = load_inventory(path)
        existing = _find_by_credential(inventory["records"], entry["id"])
        if existing is None:
            inventory["records"].append(_record_from_entry(entry, status="broker_only"))
            save_inventory(path, inventory)
        else:
            # Recover from a prior partial record without duplicating the key.
            existing["broker"] = _broker_from_entry(entry)
            existing["label"] = entry.get("label") or existing.get("label", "")
            save_inventory(path, inventory)
    except InventoryError:
        # Broker enrollment succeeded; reconciliation will report a missing
        # inventory record if the sidecar cannot be read or written.
        pass
    return entry


def start_enrollment(registry, *, credential_id, public_key, label, audit_path=None,
                     when=None, inventory_path=None, device=None):
    """Persist the broker half of an enrollment as incomplete before disk work.

    Retrying with the same credential is idempotent: an existing record is
    returned unchanged (including an already incomplete/paired/revoked record).
    """
    path = Path(inventory_path) if inventory_path is not None else inventory_path_for(registry)
    inventory = load_inventory(path)
    existing = _find_by_credential(inventory["records"], credential_id)
    if existing is not None:
        if existing.get("status") == "revoked":
            raise LifecycleError("credential record is revoked; enroll a new credential")
        return existing
    try:
        entry = registry.find(credential_id)
    except RegistryError:
        entry = None
    if entry is None:
        entry = new_entry(
            credential_id=credential_id,
            public_key=public_key,
            label=label,
            when=when or utc_now_iso(),
        )
        registry.add(entry)
        if audit_path is not None:
            audit.append(audit_path, "key.enroll", credential_id=entry["id"],
                         label=entry["label"], role=entry["role"],
                         uid_level=entry["uid_level"])
    record = _record_from_entry(
        entry, status="incomplete", evidence=["disk_enrollment_pending"],
    )
    if device is not None:
        record["pending_disk"] = {"device": str(device)}
    inventory["records"].append(record)
    save_inventory(path, inventory)
    return record


def record_disk_enrollment(registry, credential_id, *, device=None, slot=None,
                           token_type="systemd-fido2", succeeded=True, error=None,
                           verified=False, when=None, inventory_path=None):
    """Record the disk half of an enrollment or preserve a partial outcome.

    A successful retry with the same device/slot is idempotent. Failed or
    incomplete evidence keeps the record in ``incomplete`` and flags the missing
    evidence instead of dropping the persisted broker half.
    """
    path = Path(inventory_path) if inventory_path is not None else inventory_path_for(registry)
    inventory = load_inventory(path)
    record = _find_by_credential(inventory["records"], credential_id)
    if record is None:
        try:
            entry = registry.find(credential_id)
        except RegistryError:
            entry = None
        if entry is None:
            raise LifecycleError("no enrollment record or registry credential to reconcile")
        record = _record_from_entry(entry, status="incomplete")
        inventory["records"].append(record)
    timestamp = when or utc_now_iso()
    broker = record.get("broker") or {}
    if succeeded and device is not None and slot is not None and token_type:
        slot = str(slot)
        disk = record.get("disk") or {}
        if (
            record.get("status") in ("paired", "revoked")
            and disk.get("state") == "present"
            and disk.get("device") == str(device)
            and disk.get("slot") == slot
            and disk.get("token_type") == str(token_type)
        ):
            return record
        record["disk"] = {
            "device": str(device),
            "slot": slot,
            "token_type": str(token_type),
            "state": "present",
        }
        record["relationship"] = {"kind": "explicit", "source": "lifecycle_operation"}
        _remove_evidence(record, [
            "disk_enrollment_pending", "disk_evidence_missing",
            "disk_enrollment_failed", "slot_missing",
        ])
        if broker.get("state") == "revoked":
            record["status"] = "revoked"
            _add_evidence(record, "disk_access_still_present")
            record["disk_access_removed"] = False
        else:
            record["status"] = "paired"
            record["disk_access_removed"] = False
        if verified:
            record["last_verified_at"] = timestamp
            record["last_verified_by"] = "operator"
        record.pop("pending_disk", None)
        save_inventory(path, inventory)
        return record

    if record.get("status") in ("paired", "revoked") and record.get("disk"):
        _add_evidence(record, "disk_enrollment_failed")
        if error:
            record["last_error_code"] = "disk_enrollment_failed"
        save_inventory(path, inventory)
        return record
    record["status"] = "incomplete"
    if device is None or slot is None or not token_type:
        _add_evidence(record, "disk_evidence_missing")
    if not succeeded or error:
        _add_evidence(record, "disk_enrollment_failed")
        record["last_error_code"] = "disk_enrollment_failed"
    pending = record.setdefault("pending_disk", {})
    if device is not None:
        pending["device"] = str(device)
    if slot is not None:
        pending["slot"] = str(slot)
    if token_type:
        pending["token_type"] = str(token_type)
    _add_evidence(record, "disk_enrollment_pending")
    save_inventory(path, inventory)
    return record


def complete_enrollment(registry, credential_id, *, device=None, slot=None,
                        token_type="systemd-fido2", verified=False, when=None,
                        inventory_path=None):
    """Complete an enrollment with explicit disk evidence (idempotent)."""
    return record_disk_enrollment(
        registry,
        credential_id,
        device=device,
        slot=slot,
        token_type=token_type,
        succeeded=device is not None and slot is not None,
        verified=verified,
        when=when,
        inventory_path=inventory_path,
    )


def record_disk_wipe(registry, credential_id, *, device=None, slot=None,
                     verified=False, when=None, inventory_path=None):
    """Record explicit disk-wipe evidence for a paired slot.

    Revoking broker access alone never calls this and never reports disk access
    removed. A wipe must identify the recorded device and slot.
    """
    path = Path(inventory_path) if inventory_path is not None else inventory_path_for(registry)
    inventory = load_inventory(path)
    record = _find_by_credential(inventory["records"], credential_id)
    if record is None:
        raise LifecycleError("no enrollment record for credential")
    disk = record.get("disk")
    if not disk or disk.get("state") != "present":
        record["disk_access_removed"] = False
        _add_evidence(record, "disk_evidence_missing")
        save_inventory(path, inventory)
        return record
    if slot is None or (device is not None and str(device) != disk.get("device")):
        raise LifecycleError("disk wipe evidence does not match the recorded slot")
    if str(slot) != disk.get("slot"):
        raise LifecycleError("disk wipe evidence does not match the recorded slot")
    disk["state"] = "missing"
    record["relationship"] = {"kind": "none"}
    record["disk_access_removed"] = True
    _remove_evidence(record, ["disk_access_still_present", "disk_enrollment_pending"])
    _add_evidence(record, "disk_slot_wiped")
    broker = record.get("broker") or {}
    if broker.get("state") == "revoked":
        record["status"] = "revoked"
    elif broker.get("state") == "active":
        record["status"] = "broker_only"
    else:
        record["status"] = "unknown"
    if verified:
        record["last_verified_at"] = when or utc_now_iso()
        record["last_verified_by"] = "operator"
    save_inventory(path, inventory)
    return record


def revoke_credential(registry, credential_id, *, audit_path=None, when=None,
                      inventory_path=None):
    """Revoke broker access and update the inventory without claiming disk removal."""
    timestamp = when or utc_now_iso()
    entry = registry.revoke(credential_id, when=timestamp)
    if audit_path is not None:
        audit.append(audit_path, "key.revoke", credential_id=entry["id"],
                     label=entry["label"], revoked_at=entry["revoked_at"])
    path = Path(inventory_path) if inventory_path is not None else inventory_path_for(registry)
    record = None
    try:
        inventory = load_inventory(path)
        record = _find_by_credential(inventory["records"], entry["id"])
        if record is None:
            record = _record_from_entry(entry, status="revoked")
            inventory["records"].append(record)
        record["broker"] = _broker_from_entry(entry)
        record["label"] = entry.get("label") or record.get("label", "")
        record["status"] = "revoked"
        record["disk_access_removed"] = False
        disk = record.get("disk")
        if disk and disk.get("state") == "present":
            _add_evidence(record, "disk_access_still_present")
        else:
            _remove_evidence(record, ["disk_access_still_present"])
        save_inventory(path, inventory)
    except InventoryError:
        pass
    return {"credential": entry, "record": record, "disk_access_removed": False}


def revoke_key(registry, credential_id, *, audit_path=None, when=None,
               inventory_path=None):
    return revoke_credential(
        registry,
        credential_id,
        audit_path=audit_path,
        when=when,
        inventory_path=inventory_path,
    )["credential"]


def _token_types(tokens):
    mapping = {}
    for token in tokens or []:
        if not isinstance(token, dict):
            continue
        token_type = token.get("type") or "unknown"
        slots = set()
        if isinstance(token.get("keyslots"), list):
            slots.update(str(item) for item in token["keyslots"])
        if "keyslot" in token:
            slots.add(str(token["keyslot"]))
        for slot in slots:
            mapping[slot] = token_type
    return mapping


def _manifest_mappings(manifest):
    mappings = {}
    recovery = set()
    device = None
    if not isinstance(manifest, dict):
        return mappings, recovery, device
    if isinstance(manifest.get("luks_device"), str):
        device = manifest["luks_device"]
    for item in manifest.get("enrollments") or []:
        if not isinstance(item, dict):
            continue
        credential_id = item.get("credential_id")
        slots = item.get("luks_slots")
        if isinstance(credential_id, str) and isinstance(slots, list):
            mappings.setdefault(credential_id, []).extend(str(slot) for slot in slots)
    recovery_slots = manifest.get("recovery_slots")
    if isinstance(recovery_slots, list):
        recovery.update(str(slot) for slot in recovery_slots)
    return mappings, recovery, device


def _finding(findings, seen, code, record_id, message, severity="issue"):
    key = (code, record_id, message)
    if key in seen:
        return
    seen.add(key)
    findings.append({
        "code": code,
        "record_id": record_id,
        "severity": severity,
        "message": message,
    })


def reconcile_inventory(registry, *, inventory_path=None, device=None, slots=None,
                        tokens=None, manifest=None, registry_error=None,
                        luks_error=None, persist=False, when=None):
    """Compare recorded lifecycle state with registry and disk metadata read-only.

    Returns records and actionable findings. ``persist=True`` atomically saves the
    reconciled records only when the inventory itself was readable; authority
    storage is never modified.
    """
    path = Path(inventory_path) if inventory_path is not None else inventory_path_for(registry)
    findings = []
    seen_findings = set()
    inventory_readable = True
    try:
        inventory = load_inventory(path)
    except InventoryError as exc:
        inventory_readable = False
        inventory = _empty_inventory()
        _finding(
            findings, seen_findings, "inventory_unreadable", None,
            f"lifecycle inventory is unreadable: {exc}",
        )

    credentials = {}
    if registry_error is None:
        try:
            registry_data = registry.load()
            credentials = {
                entry["id"]: entry for entry in registry_data.get("credentials", [])
            }
        except Exception as exc:
            registry_error = str(exc)
    if registry_error is not None:
        _finding(
            findings, seen_findings, "registry_unavailable", None,
            f"lifecycle registry is unavailable: {registry_error}",
        )

    luks_observed = luks_error is None and (slots is not None or tokens is not None)
    present_slots = None
    token_types = {}
    if luks_observed:
        token_types = _token_types(tokens)
        if slots is not None:
            present_slots = {str(slot) for slot in slots}
        else:
            present_slots = set(token_types)
    else:
        detail = luks_error if luks_error is not None else "no disk metadata supplied"
        _finding(
            findings, seen_findings, "luks_unavailable", None,
            f"LUKS metadata unavailable: {detail}",
        )

    manifest_map, recovery_slots, manifest_device = _manifest_mappings(manifest)
    records = inventory["records"]

    # Clear computed evidence before recomputing findings.
    for record in records:
        _remove_evidence(record, MANAGED_EVIDENCE)

    if registry_error is not None:
        for record in records:
            _add_evidence(record, "registry_missing")
            if not luks_observed:
                _add_evidence(record, "luks_unavailable")
            record["status"] = "unknown"
        if persist and inventory_readable:
            save_inventory(path, inventory)
        return {
            "version": INVENTORY_VERSION,
            "records": records,
            "findings": findings,
            "ok": False,
            "inventory_path": str(path),
        }

    # First reconcile broker halves and add records for unrecorded credentials.
    seen_broker_ids = set()
    for record in records:
        record_id = record.get("record_id")
        broker = record.get("broker")
        if not broker:
            continue
        credential_id = broker.get("credential_id")
        if credential_id:
            seen_broker_ids.add(credential_id)
        entry = credentials.get(credential_id)
        if entry is None:
            _add_evidence(record, "registry_entry_missing")
            _finding(
                findings, seen_findings, "stale_broker_record", record_id,
                f"stale broker record {record_id}: credential is missing from the registry",
            )
            record["broker"] = None
            if record.get("disk"):
                record["status"] = "disk_only"
            else:
                record["status"] = "unknown"
        else:
            record["broker"] = _broker_from_entry(entry)
            record["label"] = entry.get("label") or record.get("label", "")

    for credential_id, entry in credentials.items():
        if credential_id in seen_broker_ids:
            continue
        record = _record_from_entry(
            entry,
            status="revoked" if entry.get("revoked_at") is not None else "broker_only",
            evidence=["inventory_record_missing"],
        )
        records.append(record)
        _finding(
            findings, seen_findings, "missing_inventory_record", record["record_id"],
            f"missing inventory record {record['record_id']}: broker credential has no lifecycle record",
        )

    if not luks_observed:
        for record in records:
            _add_evidence(record, "luks_unavailable")
            broker = record.get("broker") or {}
            if record.get("disk") or record.get("status") in ("paired", "disk_only"):
                record["status"] = "unknown"
            elif record.get("status") == "incomplete":
                _finding(
                    findings, seen_findings, "incomplete_record", record.get("record_id"),
                    f"incomplete enrollment record {record.get('record_id')}: disk evidence is missing",
                    severity="warning",
                )
            elif broker.get("state") == "active":
                record["status"] = "broker_only"
            elif broker.get("state") == "revoked":
                record["status"] = "revoked"
                record["disk_access_removed"] = False
            else:
                record["status"] = "unknown"
        if persist and inventory_readable:
            save_inventory(path, inventory)
        return {
            "version": INVENTORY_VERSION,
            "records": records,
            "findings": findings,
            "ok": not any(item.get("severity") == "issue" for item in findings),
            "inventory_path": str(path),
        }

    # Then reconcile disk halves and explicit relationships.
    referenced_slots = set()
    for record in records:
        record_id = record.get("record_id")
        broker = record.get("broker")
        credential_id = broker.get("credential_id") if broker else None
        broker_state = broker.get("state") if broker else None
        mapped_slots = list(manifest_map.get(credential_id, [])) if credential_id else []
        disk = record.get("disk")
        explicit_existing = (
            isinstance(record.get("relationship"), dict)
            and record["relationship"].get("kind") == "explicit"
            and disk
            and disk.get("state") == "present"
        )
        target_slot = None
        relationship_source = None
        if mapped_slots:
            if luks_observed:
                present_mapped = [slot for slot in mapped_slots if slot in present_slots]
                if present_mapped:
                    target_slot = present_mapped[0]
                    relationship_source = "provision_manifest"
                else:
                    _add_evidence(record, "slot_missing")
                    _finding(
                        findings, seen_findings, "stale_disk_slot", record_id,
                        f"stale manifest mapping for record {record_id}: LUKS slot is missing",
                    )
                    if disk and disk.get("state") == "present":
                        disk["state"] = "missing"
            elif luks_error is None and slots is None and tokens is None:
                _add_evidence(record, "luks_unavailable")
            else:
                _add_evidence(record, "luks_unavailable")
        elif explicit_existing:
            target_slot = str(disk.get("slot"))
            relationship_source = record["relationship"].get("source")
            if luks_observed and target_slot not in present_slots:
                _add_evidence(record, "slot_missing")
                _finding(
                    findings, seen_findings, "stale_disk_record", record_id,
                    f"stale disk record {record_id}: recorded LUKS slot is missing",
                )
                disk["state"] = "missing"
                target_slot = None
        elif disk and disk.get("state") == "present" and luks_observed:
            target_slot = str(disk.get("slot"))
            relationship_source = "lifecycle_operation"
            if target_slot not in present_slots:
                _add_evidence(record, "slot_missing")
                _finding(
                    findings, seen_findings, "stale_disk_record", record_id,
                    f"stale disk record {record_id}: recorded LUKS slot is missing",
                )
                disk["state"] = "missing"
                target_slot = None

        if target_slot is not None:
            token_type = token_types.get(target_slot)
            if token_type is None:
                if disk and disk.get("state") == "present" and disk.get("slot") == target_slot:
                    token_type = disk.get("token_type", "unknown")
                else:
                    token_type = "unknown"
            record_device = (
                str(device) if device is not None
                else (manifest_device or (disk or {}).get("device") or "unknown")
            )
            record["disk"] = {
                "device": record_device,
                "slot": target_slot,
                "token_type": token_type,
                "state": "present",
            }
            record["relationship"] = {
                "kind": "explicit",
                "source": relationship_source or "lifecycle_operation",
            }
            _remove_evidence(record, ["slot_missing", "registry_entry_missing"])
            referenced_slots.add(target_slot)
            if broker_state == "active":
                record["status"] = "paired"
                record["disk_access_removed"] = False
            elif broker_state == "revoked":
                record["status"] = "revoked"
                record["disk_access_removed"] = False
                _add_evidence(record, "disk_access_still_present")
                _finding(
                    findings, seen_findings, "disk_access_still_present", record_id,
                    f"revoked broker record {record_id} still has LUKS disk access; wipe the slot separately",
                )
            elif not broker:
                record["status"] = "disk_only"
                _add_evidence(record, "manifest_mapping_missing")
                _finding(
                    findings, seen_findings, "disk_only_slot", record_id,
                    f"disk-only record {record_id}: LUKS slot has no paired broker credential",
                )
            continue

        # No present explicit disk relationship.
        if disk and disk.get("state") == "present" and not luks_observed:
            _add_evidence(record, "luks_unavailable")
            if record.get("status") != "incomplete":
                record["status"] = "unknown"
        if not luks_observed:
            _add_evidence(record, "luks_unavailable")
        if record.get("status") == "incomplete":
            if broker_state == "revoked":
                record["status"] = "revoked"
                record["disk_access_removed"] = False
                _finding(
                    findings, seen_findings, "disk_access_still_present", record_id,
                    f"revoked broker record {record_id} has unknown disk access; verify and wipe the slot separately",
                )
            else:
                _finding(
                    findings, seen_findings, "incomplete_record", record_id,
                    f"incomplete enrollment record {record_id}: disk evidence is missing",
                    severity="warning",
                )
        elif broker_state == "active":
            record["status"] = "broker_only"
            if credential_id and credential_id in manifest_map and record.get("evidence") == []:
                _add_evidence(record, "manifest_mapping_missing")
        elif broker_state == "revoked":
            record["status"] = "revoked"
            record["disk_access_removed"] = False
            if disk and disk.get("state") == "present":
                _add_evidence(record, "disk_access_still_present")
                _finding(
                    findings, seen_findings, "disk_access_still_present", record_id,
                    f"revoked broker record {record_id} still has LUKS disk access; wipe the slot separately",
                )
        elif not broker and not (disk and disk.get("state") == "present"):
            record["status"] = "unknown"
            if record.get("status") == "unknown" and record.get("evidence"):
                pass

    # Records with only disk data remain disk-only.
    for record in records:
        if record.get("broker") is None and record.get("disk") and record["disk"].get("state") == "present":
            slot = str(record["disk"].get("slot"))
            referenced_slots.add(slot)
            record["status"] = "disk_only"
            _add_evidence(record, "manifest_mapping_missing")
            _finding(
                findings, seen_findings, "disk_only_slot", record.get("record_id"),
                f"disk-only record {record.get('record_id')}: LUKS slot has no paired broker credential",
            )

    # Disk-only slots not represented by any record (recovery slots are tracked
    # by the recovery checks, not as FIDO2 broker pairs).
    if luks_observed:
        for slot in sorted(present_slots):
            if slot in referenced_slots:
                continue
            if slot in recovery_slots or token_types.get(slot) == "systemd-recovery":
                continue
            record_id = _record_id("disk", f"{device or manifest_device or 'device'}:{slot}")
            record = _new_record(
                record_id,
                label="",
                status="disk_only",
                disk={
                    "device": str(device or manifest_device or "unknown"),
                    "slot": slot,
                    "token_type": token_types.get(slot, "unknown"),
                    "state": "present",
                },
                evidence=["manifest_mapping_missing"],
            )
            records.append(record)
            referenced_slots.add(slot)
            _finding(
                findings, seen_findings, "disk_only_slot", record_id,
                f"disk-only record {record_id}: LUKS slot has no explicit broker/manifest mapping",
            )

    # Manifest mappings for credentials absent from registry and inventory.
    for credential_id, slots in sorted(manifest_map.items()):
        if credential_id in credentials:
            continue
        if any(
            (record.get("broker") or {}).get("credential_id") == credential_id
            for record in records
        ):
            continue
        record_id = _record_id("credential", credential_id)
        present = [str(slot) for slot in slots if luks_observed and str(slot) in present_slots]
        record = _new_record(
            record_id,
            label="",
            status="disk_only" if present else "unknown",
            broker=None,
            disk=(
                {
                    "device": str(device or manifest_device or "unknown"),
                    "slot": present[0],
                    "token_type": token_types.get(present[0], "unknown"),
                    "state": "present",
                }
                if present else None
            ),
            relationship=(
                {"kind": "explicit", "source": "provision_manifest"}
                if present else {"kind": "none"}
            ),
            evidence=["registry_entry_missing", "manifest_mapping_missing"],
        )
        records.append(record)
        _finding(
            findings, seen_findings, "missing_registry_record", record_id,
            f"missing registry record {record_id}: manifest maps a credential absent from the registry",
        )

    for record in records:
        record["evidence"] = [
            item for index, item in enumerate(record.get("evidence", []))
            if item not in record.get("evidence", [])[:index]
        ]

    if persist and inventory_readable:
        save_inventory(path, inventory)

    return {
        "version": INVENTORY_VERSION,
        "records": records,
        "findings": findings,
        "ok": not any(item.get("severity") == "issue" for item in findings),
        "inventory_path": str(path),
    }


def redact_record(record):
    """Return a shareable copy with broker/device/label identifiers redacted."""
    copy = json.loads(json.dumps(record))
    copy["label"] = "<redacted>" if copy.get("label") else ""
    if isinstance(copy.get("broker"), dict):
        copy["broker"]["credential_id"] = "<redacted>"
        copy["broker"]["label"] = "<redacted>"
    if isinstance(copy.get("disk"), dict) and copy["disk"].get("device"):
        copy["disk"]["device"] = "<redacted>"
    if isinstance(copy.get("pending_disk"), dict) and copy["pending_disk"].get("device"):
        copy["pending_disk"]["device"] = "<redacted>"
    return copy


def redact_inventory(inventory):
    return {
        "version": inventory.get("version", INVENTORY_VERSION),
        "records": [redact_record(record) for record in inventory.get("records", [])],
    }
