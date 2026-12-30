"""Canonical signed requests, challenges, and assertion verification (v1)."""

import base64
import binascii
import hashlib
import json
import os
import re
import time

from . import ecdsa

VERSION = 1
RP_ID = "admind.local"
ORIGIN = "https://admind.local"
REQUEST_DOMAIN = b"admind-request-v1\n"
CLIENT_DATA_TYPE = "admind.exec"

MAX_ARGV = 4096
MAX_REQUEST_BYTES = 65536
MAX_ARG_BYTES = 32768
MAX_NONCE_BYTES = 128
MAX_ASSERTION_BYTES = 2048
MAX_AUTH_DATA_BYTES = 1024
MAX_LINE_BYTES = 1024 * 1024
MAX_OUTPUT_CHUNK = 48 * 1024

ALLOWED_ENV = ("TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ")

_REQUEST_KEYS = frozenset({
    "v", "action", "argv", "cwd", "env", "tty", "uid", "host_id", "nonce",
    "issued", "expiry",
})
_ENV_PATTERNS = {
    "TERM": re.compile(r"^[A-Za-z0-9._+:-]{1,64}$"),
    "TZ": re.compile(r"^[A-Za-z0-9._/+-]{1,64}$"),
}
_DEFAULT_ENV_PATTERN = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_B64U_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


class ProtocolError(Exception):
    def __init__(self, code, message=""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def b64u_encode(data):
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")


def b64u_decode(text, *, max_bytes=None):
    if not isinstance(text, str) or not text or len(text) > MAX_LINE_BYTES:
        raise ProtocolError("bad_request", "invalid base64url text")
    if not _B64U_PATTERN.match(text):
        raise ProtocolError("bad_request", "invalid base64url characters")
    padding = "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError("bad_request", "invalid base64url") from exc
    if b64u_encode(raw) != text:
        raise ProtocolError("bad_request", "non-canonical base64url")
    if max_bytes is not None and len(raw) > max_bytes:
        raise ProtocolError("too_large", "decoded value too large")
    return raw


def canonical_json(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def validate_env(env):
    if env is None:
        return {}
    if not isinstance(env, dict):
        raise ProtocolError("bad_request", "env must be an object")
    if len(env) > len(ALLOWED_ENV):
        raise ProtocolError("bad_request", "too many environment variables")
    clean = {}
    for key, value in env.items():
        if key not in ALLOWED_ENV:
            raise ProtocolError("bad_request", f"environment variable not allowed: {key!r}")
        if not isinstance(value, str):
            raise ProtocolError("bad_request", "environment values must be strings")
        pattern = _ENV_PATTERNS.get(key, _DEFAULT_ENV_PATTERN)
        if not pattern.match(value):
            raise ProtocolError("bad_request", f"invalid value for {key}")
        clean[key] = value
    return clean


def validate_argv(argv):
    if not isinstance(argv, list) or not argv or len(argv) > MAX_ARGV:
        raise ProtocolError("bad_request", "argv must be a non-empty list")
    total = 0
    for item in argv:
        if not isinstance(item, str) or not item:
            raise ProtocolError("bad_request", "argv entries must be non-empty strings")
        if "\x00" in item:
            raise ProtocolError("bad_request", "argv contains NUL")
        raw = item.encode("utf-8", "surrogatepass")
        if len(raw) > MAX_ARG_BYTES:
            raise ProtocolError("too_large", "argument too long")
        total += len(raw)
    if total > MAX_REQUEST_BYTES:
        raise ProtocolError("too_large", "command line too long")
    if not os.path.isabs(argv[0]):
        raise ProtocolError("bad_request", "argv[0] must be an absolute path")
    return list(argv)


def validate_cwd(cwd):
    if not isinstance(cwd, str) or not cwd or "\x00" in cwd:
        raise ProtocolError("bad_request", "cwd must be a string")
    if not os.path.isabs(cwd) or len(cwd.encode("utf-8", "surrogatepass")) > 4096:
        raise ProtocolError("bad_request", "cwd must be an absolute path")
    if any(ord(ch) < 0x20 for ch in cwd):
        raise ProtocolError("bad_request", "cwd contains control characters")
    return cwd


def normalize_begin(message):
    """Validate a begin message and return its normalized execution fields."""
    if not isinstance(message, dict) or message.get("type") != "begin":
        raise ProtocolError("bad_request", "expected begin message")
    if set(message) - {"type", "v", "action", "argv", "cwd", "env", "tty", "rows", "cols"}:
        raise ProtocolError("bad_request", "begin message has unexpected fields")
    if message.get("v") != VERSION:
        raise ProtocolError("bad_request", "unsupported protocol version")
    if message.get("action") != "exec":
        raise ProtocolError("unknown_action", "only exec is supported")
    argv = validate_argv(message.get("argv"))
    cwd = validate_cwd(message.get("cwd"))
    env = validate_env(message.get("env"))
    tty = message.get("tty", False)
    if not isinstance(tty, bool):
        raise ProtocolError("bad_request", "tty must be a boolean")
    rows, cols = 24, 80
    if tty:
        rows = message.get("rows", 24)
        cols = message.get("cols", 80)
        if (not isinstance(rows, int) or isinstance(rows, bool) or not 1 <= rows <= 1000
                or not isinstance(cols, int) or isinstance(cols, bool)
                or not 1 <= cols <= 1000):
            raise ProtocolError("bad_request", "invalid terminal size")
    begin = {
        "action": "exec", "argv": argv, "cwd": cwd, "env": env, "tty": tty,
    }
    extra = {"rows": rows, "cols": cols} if tty else {}
    return begin, extra


def make_nonce():
    return b64u_encode(os.urandom(16))


def build_request(*, begin, uid, host_id, nonce, now, ttl):
    """Build the canonical signed request object."""
    if not isinstance(uid, int) or isinstance(uid, bool) or not 0 <= uid <= 2**31 - 1:
        raise ProtocolError("bad_request", "invalid uid")
    if not isinstance(host_id, str) or not host_id or len(host_id) > 128:
        raise ProtocolError("bad_request", "invalid host id")
    if not isinstance(nonce, str) or not nonce or len(nonce) > MAX_NONCE_BYTES:
        raise ProtocolError("bad_request", "invalid nonce")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 0 < ttl <= 600:
        raise ProtocolError("bad_request", "invalid ttl")
    now = int(now)
    request = {
        "v": VERSION,
        "action": begin["action"],
        "argv": list(begin["argv"]),
        "cwd": begin["cwd"],
        "env": dict(begin["env"]),
        "tty": bool(begin["tty"]),
        "uid": uid,
        "host_id": host_id,
        "nonce": nonce,
        "issued": now,
        "expiry": now + ttl,
    }
    if len(canonical_json(request)) > MAX_REQUEST_BYTES:
        raise ProtocolError("too_large", "request too large")
    return request


def validate_request_shape(request):
    if not isinstance(request, dict) or set(request) != _REQUEST_KEYS:
        raise ProtocolError("bad_request", "request has unexpected fields")
    if request["v"] != VERSION or request["action"] != "exec":
        raise ProtocolError("bad_request", "unsupported request")
    validate_argv(request["argv"])
    validate_cwd(request["cwd"])
    validate_env(request["env"])
    if not isinstance(request["tty"], bool):
        raise ProtocolError("bad_request", "invalid tty flag")
    for key in ("issued", "expiry"):
        value = request[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ProtocolError("bad_request", f"invalid {key}")
    if request["expiry"] < request["issued"]:
        raise ProtocolError("bad_request", "expiry precedes issue time")
    if not isinstance(request["uid"], int) or isinstance(request["uid"], bool):
        raise ProtocolError("bad_request", "invalid uid")
    nonce = request["nonce"]
    if not isinstance(nonce, str) or not nonce or len(nonce) > MAX_NONCE_BYTES:
        raise ProtocolError("bad_request", "invalid nonce")
    host_id = request["host_id"]
    if not isinstance(host_id, str) or not host_id or len(host_id) > 128:
        raise ProtocolError("bad_request", "invalid host id")
    if len(canonical_request(request)) > MAX_REQUEST_BYTES:
        raise ProtocolError("too_large", "request too large")
    return request


def canonical_request(request):
    return canonical_json(request)


def request_hash(request):
    return hashlib.sha256(REQUEST_DOMAIN + canonical_request(request)).digest()


def challenge_for(request):
    return b64u_encode(request_hash(request))


def client_data(challenge):
    return canonical_json({
        "challenge": challenge,
        "origin": ORIGIN,
        "type": CLIENT_DATA_TYPE,
        "v": VERSION,
    })


def client_data_hash(challenge):
    return hashlib.sha256(client_data(challenge)).digest()


def verify_rp_id_hash(authenticator_data):
    expected = hashlib.sha256(RP_ID.encode("ascii")).digest()
    return len(authenticator_data) >= 37 and authenticator_data[:32] == expected


def verify_assertion(request, assertion, public_key):
    """Verify an assertion against a request and a P-256 JWK public key.

    Returns normally on success and raises ProtocolError otherwise.
    Callers must check expiry, replay, peer identity, and credential status.
    """
    validate_request_shape(request)
    if not isinstance(assertion, dict):
        raise ProtocolError("bad_assertion", "assertion must be an object")
    credential_id = assertion.get("credential_id")
    if not isinstance(credential_id, str) or not credential_id:
        raise ProtocolError("bad_assertion", "missing credential id")
    b64u_decode(credential_id, max_bytes=MAX_ASSERTION_BYTES)
    auth_data = b64u_decode(assertion.get("authenticator_data"), max_bytes=MAX_AUTH_DATA_BYTES)
    signature = b64u_decode(assertion.get("signature"), max_bytes=MAX_ASSERTION_BYTES)
    if len(auth_data) < 37:
        raise ProtocolError("bad_assertion", "authenticator data too short")
    if not verify_rp_id_hash(auth_data):
        raise ProtocolError("bad_assertion", "wrong relying party")
    if not auth_data[32] & 0x01:
        raise ProtocolError("bad_assertion", "user presence not asserted")
    if not isinstance(request.get("nonce"), str):
        raise ProtocolError("bad_request", "missing nonce")
    message = auth_data + client_data_hash(challenge_for(request))
    point = public_key_point(public_key)
    if not ecdsa.verify_sha256(point, message, signature):
        raise ProtocolError("bad_signature", "assertion signature does not verify")
    return credential_id


def public_key_point(public_key):
    if not isinstance(public_key, dict) or set(public_key) != {"kty", "crv", "x", "y"}:
        raise ProtocolError("bad_request", "invalid public key")
    if public_key.get("kty") != "EC" or public_key.get("crv") != "P-256":
        raise ProtocolError("bad_request", "unsupported public key")
    try:
        x = ecdsa.decode_coordinate(b64u_decode(public_key["x"], max_bytes=64))
        y = ecdsa.decode_coordinate(b64u_decode(public_key["y"], max_bytes=64))
    except (ecdsa.ECDSAError, KeyError) as exc:
        raise ProtocolError("bad_request", "invalid public key coordinates") from exc
    if not ecdsa.on_curve(x, y):
        raise ProtocolError("bad_request", "public key is not on curve")
    return (x, y)


def make_public_key(point):
    x, y = point
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64u_encode(ecdsa.encode_coordinate(x)),
        "y": b64u_encode(ecdsa.encode_coordinate(y)),
    }


def assertion_auth_data(sign_count=0, flags=0x01):
    return (
        hashlib.sha256(RP_ID.encode("ascii")).digest()
        + bytes([flags])
        + int(sign_count).to_bytes(4, "big")
    )


def unix_now():
    return int(time.time())
