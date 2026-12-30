"""Credential registry: which FIDO2 credentials may act as administrator."""

import contextlib
import datetime
import fcntl
import json
import os
import tempfile
from pathlib import Path

from . import protocol

SCHEMA_VERSION = 1
ROLES = ("admin",)
MAX_CREDENTIAL_ID_BYTES = protocol.MAX_ASSERTION_BYTES
MAX_LABEL = 64
ENTRY_KEYS = frozenset({
    "id", "label", "public_key", "role", "uid_level", "created_at", "revoked_at",
})


class RegistryError(ValueError):
    pass


def utc_now_iso():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _iso_timestamp(value, field):
    if not isinstance(value, str) or not value or len(value) > 40:
        raise RegistryError(f"invalid {field}")
    try:
        datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RegistryError(f"invalid {field}") from exc
    return value


def validate_entry(entry):
    if not isinstance(entry, dict) or set(entry) != ENTRY_KEYS:
        raise RegistryError("credential entry has unexpected fields")
    cred_id = entry["id"]
    if not isinstance(cred_id, str) or not cred_id:
        raise RegistryError("missing credential id")
    try:
        raw = protocol.b64u_decode(cred_id, max_bytes=MAX_CREDENTIAL_ID_BYTES)
    except protocol.ProtocolError as exc:
        raise RegistryError("invalid credential id") from exc
    if not raw:
        raise RegistryError("empty credential id")
    label = entry["label"]
    if not isinstance(label, str) or not label or len(label) > MAX_LABEL:
        raise RegistryError("invalid label")
    if any(ord(ch) < 0x20 for ch in label):
        raise RegistryError("label contains control characters")
    try:
        protocol.public_key_point(entry["public_key"])
    except protocol.ProtocolError as exc:
        raise RegistryError("invalid public key") from exc
    if entry["role"] not in ROLES:
        raise RegistryError("unknown role")
    uid_level = entry["uid_level"]
    if uid_level is not None and (
        not isinstance(uid_level, int) or isinstance(uid_level, bool)
        or not 0 <= uid_level <= 2**31 - 1
    ):
        raise RegistryError("invalid uid_level")
    _iso_timestamp(entry["created_at"], "created_at")
    if entry["revoked_at"] is not None:
        _iso_timestamp(entry["revoked_at"], "revoked_at")
    return entry


def new_entry(*, credential_id, public_key, label, role="admin", uid_level=None, when=None):
    return validate_entry({
        "id": credential_id,
        "label": label,
        "public_key": public_key,
        "role": role,
        "uid_level": uid_level,
        "created_at": when or utc_now_iso(),
        "revoked_at": None,
    })


class Registry:
    def __init__(self, path):
        self.path = Path(path)

    def empty(self):
        return {"version": SCHEMA_VERSION, "credentials": []}

    def validate(self, data):
        if not isinstance(data, dict) or set(data) != {"version", "credentials"}:
            raise RegistryError("registry has unexpected top-level fields")
        if data["version"] != SCHEMA_VERSION:
            raise RegistryError("unsupported registry version")
        if not isinstance(data["credentials"], list):
            raise RegistryError("credentials must be a list")
        seen = set()
        for entry in data["credentials"]:
            validate_entry(entry)
            if entry["id"] in seen:
                raise RegistryError("duplicate credential id")
            seen.add(entry["id"])
        return data

    def load(self):
        if not self.path.exists():
            return self.empty()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RegistryError(f"cannot read registry: {exc}") from exc
        return self.validate(data)

    def check_permissions(self, expect_uid=None):
        """Raise if the registry is writable by group/other or owned unexpectedly."""
        if not self.path.exists():
            return
        st = self.path.stat()
        if st.st_mode & 0o077:
            raise RegistryError("registry permissions are too broad")
        if expect_uid is not None and st.st_uid != expect_uid:
            raise RegistryError("registry has an unexpected owner")

    def save(self, data):
        self.validate(data)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(data, sort_keys=True, indent=2).encode("utf-8") + b"\n"
        fd, tmp = tempfile.mkstemp(prefix=f".{self.path.name}.", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            dir_fd = os.open(str(self.path.parent), os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    @contextlib.contextmanager
    def locked(self, exclusive=True):
        lock_path = self.path.with_name(self.path.name + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def active(self):
        return [e for e in self.load()["credentials"] if e["revoked_at"] is None]

    def find(self, credential_id):
        for entry in self.load()["credentials"]:
            if entry["id"] == credential_id:
                return entry
        return None

    def add(self, entry, *, when=None):
        validate_entry(entry)
        with self.locked():
            data = self.load()
            if any(e["id"] == entry["id"] for e in data["credentials"]):
                raise RegistryError("credential already exists")
            data["credentials"].append(entry)
            self.save(data)
        return entry

    def remove(self, credential_id):
        """Delete an entry entirely (used to clean up a failed enrollment)."""
        with self.locked():
            data = self.load()
            for index, entry in enumerate(data["credentials"]):
                if entry["id"] == credential_id:
                    removed = data["credentials"].pop(index)
                    self.save(data)
                    return removed
        raise RegistryError("unknown credential")

    def revoke(self, credential_id, *, when=None):
        with self.locked():
            data = self.load()
            for entry in data["credentials"]:
                if entry["id"] == credential_id:
                    if entry["revoked_at"] is None:
                        entry["revoked_at"] = when or utc_now_iso()
                        self.save(data)
                    return entry
        raise RegistryError("unknown credential")
