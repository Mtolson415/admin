"""Append-only JSON-lines audit records for admind."""

import datetime
import json
import os
from pathlib import Path

MAX_FIELD_BYTES = 64 * 1024


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def append(path, event, **fields):
    """Append one audit event. Never pass key material or raw PINs here."""
    record = {"ts": _utc_now(), "event": str(event)}
    for key, value in fields.items():
        if not isinstance(key, str) or not key or key in ("ts", "event"):
            raise ValueError("invalid audit field name")
        record[key] = value
    line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    if len(line) > MAX_FIELD_BYTES:
        raise ValueError("audit record too large")
    target = Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    return record


def read(path):
    events = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    events.append(json.loads(line))
    except FileNotFoundError:
        return []
    return events
