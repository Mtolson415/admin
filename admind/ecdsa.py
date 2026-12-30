"""Minimal P-256 ECDSA (SHA-256, ASN.1 DER) used for assertions and tests.

The broker verifies FIDO2 ES256 assertions with this module so the core has no
third-party dependencies. Keys are non-exportable on real authenticators; the
signing half exists only for the software test authenticator.
"""

import hashlib
import secrets

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)
COORDINATE_BYTES = 32
SIGNATURE_BYTES = 64


class ECDSAError(ValueError):
    pass


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def _mul(k, point):
    k %= N
    result = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def on_curve(x, y):
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def public_from_private(d):
    if not 1 <= d < N:
        raise ECDSAError("private scalar out of range")
    return _mul(d, G)


def encode_coordinate(value):
    if not 0 <= value < P:
        raise ECDSAError("coordinate out of range")
    return value.to_bytes(COORDINATE_BYTES, "big")


def decode_coordinate(data):
    if not isinstance(data, (bytes, bytearray)) or len(data) != COORDINATE_BYTES:
        raise ECDSAError("coordinate must be 32 bytes")
    return int.from_bytes(data, "big")


def _der_int(value):
    if value < 0:
        raise ECDSAError("negative integer")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def encode_der(r, s):
    if not (1 <= r < N and 1 <= s < N):
        raise ECDSAError("signature component out of range")
    body = _der_int(r) + _der_int(s)
    if len(body) > 127:
        raise ECDSAError("unexpectedly long signature")
    return b"\x30" + bytes([len(body)]) + body


def decode_der(signature):
    if not isinstance(signature, (bytes, bytearray)):
        raise ECDSAError("signature must be bytes")
    sig = bytes(signature)
    if len(sig) < 8 or len(sig) > 72 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ECDSAError("bad DER sequence")
    values = []
    offset = 2
    for _ in range(2):
        if offset + 2 > len(sig) or sig[offset] != 0x02:
            raise ECDSAError("bad DER integer")
        length = sig[offset + 1]
        if length == 0 or offset + 2 + length > len(sig):
            raise ECDSAError("bad DER integer length")
        raw = sig[offset + 2:offset + 2 + length]
        if raw[0] & 0x80:
            raise ECDSAError("negative DER integer")
        if length > 1 and raw[0] == 0 and not (raw[1] & 0x80):
            raise ECDSAError("non-minimal DER integer")
        values.append(int.from_bytes(raw, "big"))
        offset += 2 + length
    if offset != len(sig):
        raise ECDSAError("trailing DER data")
    r, s = values
    if not (1 <= r < N and 1 <= s < N):
        raise ECDSAError("signature component out of range")
    return r, s


def _digest(message):
    if not isinstance(message, (bytes, bytearray)):
        raise ECDSAError("message must be bytes")
    return int.from_bytes(hashlib.sha256(bytes(message)).digest(), "big")


def sign_sha256(private_scalar, message):
    """Return a DER signature over SHA-256(message)."""
    if not 1 <= private_scalar < N:
        raise ECDSAError("private scalar out of range")
    z = _digest(message)
    while True:
        k = secrets.randbelow(N - 1) + 1
        point = _mul(k, G)
        if point is None:
            continue
        r = point[0] % N
        if r == 0:
            continue
        s = pow(k, -1, N) * (z + r * private_scalar) % N
        if s == 0:
            continue
        if s > N // 2:
            s = N - s
        return encode_der(r, s)


def verify_sha256(public_point, message, der_signature):
    """Verify a DER signature over SHA-256(message). Returns bool."""
    try:
        qx, qy = public_point
        if not on_curve(qx, qy):
            return False
        r, s = decode_der(der_signature)
        z = _digest(message)
        w = pow(s, -1, N)
        u1 = z * w % N
        u2 = r * w % N
        point = _add(_mul(u1, G), _mul(u2, (qx, qy)))
        if point is None:
            return False
        return point[0] % N == r
    except (ECDSAError, ValueError, TypeError):
        return False
