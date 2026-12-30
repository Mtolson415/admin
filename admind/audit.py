"""Append-only JSON-lines audit records for admind, with size rotation."""

import datetime
import fcntl
import json
import os
from pathlib import Path

MAX_FIELD_BYTES = 64 * 1024
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_BACKUP_COUNT = 5


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _rotate(target, max_bytes, backup_count):
    try:
        size = target.stat().st_size
    except FileNotFoundError:
        return
    if not max_bytes or size == 0:
        return
    if backup_count <= 0:
        os.unlink(target)
        return
    for index in range(backup_count, 0, -1):
        source = target if index == 1 else target.with_name(f"{target.name}.{index - 1}")
        destination = target.with_name(f"{target.name}.{index}")
        if source.exists():
            os.replace(source, destination)


def append(path, event, *, max_bytes=DEFAULT_MAX_BYTES, backup_count=DEFAULT_BACKUP_COUNT, **fields):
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
    lock_path = target.with_name(target.name + ".lock")
    lock_fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        try:
            size = target.stat().st_size if target.exists() else 0
            if max_bytes and size + len(line) > max_bytes:
                _rotate(target, max_bytes, backup_count)
        except FileNotFoundError:
            pass
        fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)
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
