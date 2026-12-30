#!/usr/bin/env python3
"""Virtual CTAP2/FIDO2 authenticator for testing admind in a VM or host.

This is a test tool and is not installed by the package. It implements enough
of CTAPHID and CTAP2 over a HID transport for `python3-fido2`, `libfido2`, and
`systemd-cryptenroll` to see it as a touch-only security key:

- CTAPHID framing (INIT, PING, CBOR, ERROR) over 64-byte HID reports
- CTAP2 getInfo, makeCredential (discoverable ES256 credentials), getAssertion
- optional `uhid` backend via /dev/uhid (root) and a framed API for tests

Touch behaviour is controlled with --touch approve|deny|timeout. Approve mode
auto-confirms presence, so it validates protocol and policy paths, not a
physical sensor.
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import threading
from pathlib import Path

try:
    from admind import ecdsa
except ImportError:  # running directly from a checkout
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from admind import ecdsa

CTAPHID_PING = 0x01
CTAPHID_INIT = 0x06
CTAPHID_CBOR = 0x10
CTAPHID_ERROR = 0x3F
TYPE_INIT = 0x80
BROADCAST_CID = 0xFFFFFFFF
PACKET_SIZE = 64
CAPABILITY_CBOR = 0x04
PROTOCOL_VERSION = 2

CTAP2_ERR_INVALID_COMMAND = 0x01
CTAP2_ERR_INVALID_PARAMETER = 0x02
CTAP2_ERR_CREDENTIAL_EXCLUDED = 0x19
CTAP2_ERR_UNSUPPORTED_ALGORITHM = 0x26
CTAP2_ERR_OPERATION_DENIED = 0x27
CTAP2_ERR_USER_ACTION_TIMEOUT = 0x2A
CTAP2_ERR_UNSUPPORTED_OPTION = 0x2B
CTAP2_ERR_NO_CREDENTIALS = 0x2E
CTAP2_ERR_PIN_AUTH_INVALID = 0x33
CTAP2_ERR_PIN_NOT_SET = 0x35
CTAP2_CMD_CLIENT_PIN = 0x06
PIN_SUBCMD_GET_RETRIES = 0x01
PIN_SUBCMD_GET_KEY_AGREEMENT = 0x02
CTAP2_CMD_MAKE_CREDENTIAL = 0x01
CTAP2_CMD_GET_ASSERTION = 0x02
CTAP2_CMD_GET_INFO = 0x04

HID_REPORT_DESCRIPTOR = bytes([
    0x06, 0xD0, 0xF1,  # Usage Page (FIDO Alliance)
    0x09, 0x01,        # Usage (CTAPHID)
    0xA1, 0x01,        # Collection (Application)
    0x09, 0x20,        # Usage (Input Report Data)
    0x15, 0x00,        # Logical Minimum (0)
    0x26, 0xFF, 0x00,  # Logical Maximum (255)
    0x75, 0x08,        # Report Size (8)
    0x95, 0x40,        # Report Count (64)
    0x81, 0x02,        # Input (Data, Variable, Absolute)
    0x09, 0x21,        # Usage (Output Report Data)
    0x15, 0x00,
    0x26, 0xFF, 0x00,
    0x75, 0x08,
    0x95, 0x40,
    0x91, 0x02,        # Output (Data, Variable, Absolute)
    0xC0,              # End Collection
])


# -- minimal CBOR (definite lengths) -----------------------------------------

class CborError(ValueError):
    pass


def _cbor_head(major, argument, out):
    if argument < 24:
        out.append((major << 5) | argument)
    elif argument < 0x100:
        out.append((major << 5) | 24)
        out.append(argument)
    elif argument < 0x10000:
        out.append((major << 5) | 25)
        out.extend(struct.pack(">H", argument))
    elif argument < 0x100000000:
        out.append((major << 5) | 26)
        out.extend(struct.pack(">I", argument))
    else:
        out.append((major << 5) | 27)
        out.extend(struct.pack(">Q", argument))


def _cbor_write(value, out):
    if value is False:
        out.append(0xF4)
    elif value is True:
        out.append(0xF5)
    elif value is None:
        out.append(0xF6)
    elif isinstance(value, int):
        if value >= 0:
            _cbor_head(0, value, out)
        else:
            _cbor_head(1, -1 - value, out)
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        _cbor_head(2, len(raw), out)
        out.extend(raw)
    elif isinstance(value, str):
        raw = value.encode("utf-8")
        _cbor_head(3, len(raw), out)
        out.extend(raw)
    elif isinstance(value, (list, tuple)):
        _cbor_head(4, len(value), out)
        for item in value:
            _cbor_write(item, out)
    elif isinstance(value, dict):
        _cbor_head(5, len(value), out)
        for key, item in value.items():
            _cbor_write(key, out)
            _cbor_write(item, out)
    else:
        raise CborError(f"cannot encode {type(value).__name__}")


def cbor_encode(value):
    out = bytearray()
    _cbor_write(value, out)
    return bytes(out)


def _cbor_argument(data, offset, additional):
    if additional < 24:
        return additional, offset
    sizes = {24: (1, ">B"), 25: (2, ">H"), 26: (4, ">I"), 27: (8, ">Q")}
    if additional not in sizes:
        raise CborError("indefinite or reserved CBOR length")
    size, fmt = sizes[additional]
    if offset + size > len(data):
        raise CborError("truncated CBOR argument")
    return struct.unpack_from(fmt, data, offset)[0], offset + size


def _cbor_read(data, offset):
    if offset >= len(data):
        raise CborError("truncated CBOR")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    additional = initial & 0x1F
    if major in (0, 1):
        argument, offset = _cbor_argument(data, offset, additional)
        return (argument if major == 0 else -1 - argument), offset
    if major in (2, 3):
        length, offset = _cbor_argument(data, offset, additional)
        raw = data[offset:offset + length]
        if len(raw) != length:
            raise CborError("truncated CBOR value")
        offset += length
        if major == 2:
            return raw, offset
        return raw.decode("utf-8"), offset
    if major == 4:
        length, offset = _cbor_argument(data, offset, additional)
        result = []
        for _ in range(length):
            item, offset = _cbor_read(data, offset)
            result.append(item)
        return result, offset
    if major == 5:
        length, offset = _cbor_argument(data, offset, additional)
        result = {}
        for _ in range(length):
            key, offset = _cbor_read(data, offset)
            item, offset = _cbor_read(data, offset)
            result[key] = item
        return result, offset
    if major == 7:
        if additional == 20:
            return False, offset
        if additional == 21:
            return True, offset
        if additional == 22:
            return None, offset
    raise CborError(f"unsupported CBOR major {major}, additional {additional}")


def cbor_decode(data):
    value, offset = _cbor_read(bytes(data), 0)
    if offset != len(data):
        raise CborError("trailing CBOR data")
    return value


# -- CTAP2 authenticator ------------------------------------------------------

class Ctap2Error(Exception):
    def __init__(self, code, message=""):
        super().__init__(message or f"CTAP2 error {code:#x}")
        self.code = code


class VirtualAuthenticator:
    """Software touch-only CTAP2 authenticator with discoverable credentials."""

    def __init__(self, *, credentials_path=None, touch="approve", aaguid=None):
        self.touch = touch
        self.aaguid = bytes.fromhex(aaguid) if aaguid else bytes.fromhex(
            "ad01ad01ad01ad01ad01ad01ad01ad01"
        )
        self.credentials = []
        self.lock = threading.Lock()
        self.key_agreement_private = None
        self.credentials_path = Path(credentials_path) if credentials_path else None
        if self.credentials_path and self.credentials_path.exists():
            self._load()

    def _load(self):
        data = json.loads(self.credentials_path.read_text())
        if "aaguid" in data:
            self.aaguid = bytes.fromhex(data["aaguid"])
        self.credentials = []
        for item in data.get("credentials", []):
            self.credentials.append({
                "id": bytes.fromhex(item["id"]),
                "rp_id": item["rp_id"],
                "user": {
                    "id": bytes.fromhex(item["user"]["id"]),
                    "name": item["user"]["name"],
                    "displayName": item["user"]["displayName"],
                },
                "d": int(item["d"], 16),
                "sign_count": int(item.get("sign_count", 0)),
                "hmac_secret": (
                    bytes.fromhex(item["hmac_secret"]) if item.get("hmac_secret") else None
                ),
            })

    def _save(self):
        if not self.credentials_path:
            return
        payload = {
            "aaguid": self.aaguid.hex(),
            "credentials": [{
                "id": entry["id"].hex(),
                "rp_id": entry["rp_id"],
                "user": {
                    "id": entry["user"]["id"].hex(),
                    "name": entry["user"]["name"],
                    "displayName": entry["user"]["displayName"],
                },
                "d": f"{entry['d']:064x}",
                "sign_count": entry["sign_count"],
                **({"hmac_secret": entry["hmac_secret"].hex()}
                   if entry.get("hmac_secret") else {}),
            } for entry in self.credentials],
        }
        self.credentials_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.credentials_path.with_name(self.credentials_path.name + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.credentials_path)

    def _check_touch(self, operation):
        policy = self.touch
        if callable(policy):
            if policy(operation):
                return
            raise Ctap2Error(CTAP2_ERR_OPERATION_DENIED, "user presence denied")
        if policy == "approve":
            return
        if policy == "timeout":
            raise Ctap2Error(CTAP2_ERR_USER_ACTION_TIMEOUT, "user presence timed out")
        raise Ctap2Error(CTAP2_ERR_OPERATION_DENIED, "user presence denied")

    @staticmethod
    def _user_dict(user):
        return {
            "id": bytes(user["id"]),
            "name": str(user.get("name", "user")),
            "displayName": str(user.get("displayName", "")),
        }

    @staticmethod
    def _cose_key(d):
        point = ecdsa.public_from_private(d)
        return {
            1: 2, 3: -7, -1: 1,
            -2: ecdsa.encode_coordinate(point[0]),
            -3: ecdsa.encode_coordinate(point[1]),
        }

    def get_info(self):
        return {
            1: ["FIDO_2_0", "FIDO_2_1"],
            2: ["hmac-secret"],
            3: self.aaguid,
            4: {"rk": True, "up": True, "plat": False},
            5: 1200,
            6: [1],
            9: ["usb"],
            10: [{"alg": -7, "type": "public-key"}],
        }

    def make_credential(self, params):
        for key in (1, 2, 3, 4):
            if key not in params:
                raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "missing makeCredential parameter")
        options = params.get(7) or {}
        if options.get("uv"):
            raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_OPTION, "user verification is not supported")
        if not any(p.get("alg") == -7 and p.get("type", "public-key") == "public-key"
                   for p in params[4]):
            raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_ALGORITHM, "only ES256 is supported")
        rp_id = str(params[2]["id"])
        user = self._user_dict(params[3])
        extensions = params.get(6) or {}
        want_hmac = bool(extensions.get("hmac-secret")) or bool(extensions.get("hmac-secret-mc"))
        with self.lock:
            for descriptor in params.get(5) or []:
                credential_id = bytes(descriptor.get("id", b""))
                if any(e["id"] == credential_id and e["rp_id"] == rp_id
                       for e in self.credentials):
                    raise Ctap2Error(CTAP2_ERR_CREDENTIAL_EXCLUDED, "credential already exists")
        self._check_touch("makeCredential")
        with self.lock:
            d = secrets.randbelow(ecdsa.N - 1) + 1
            credential_id = secrets.token_bytes(32)
            while any(e["id"] == credential_id for e in self.credentials):
                credential_id = secrets.token_bytes(32)
            entry = {
                "id": credential_id, "rp_id": rp_id, "user": user, "d": d, "sign_count": 0,
                "hmac_secret": secrets.token_bytes(32) if want_hmac else None,
            }
            self.credentials.append(entry)
            self._save()
        flags = 0x41 | (0x80 if want_hmac else 0)
        extension_output = cbor_encode({"hmac-secret": True}) if want_hmac else b""
        auth_data = (
            hashlib.sha256(rp_id.encode("ascii")).digest()
            + bytes([flags])
            + (0).to_bytes(4, "big")
            + self.aaguid
            + len(credential_id).to_bytes(2, "big")
            + credential_id
            + cbor_encode(self._cose_key(d))
            + extension_output
        )
        return {1: "none", 2: auth_data, 3: {}}

    @staticmethod
    def _ecdh_shared(private_scalar, peer_x, peer_y):
        if not ecdsa.on_curve(peer_x, peer_y):
            raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "key agreement point is not on curve")
        point = ecdsa._mul(private_scalar, (peer_x, peer_y))
        if point is None:
            raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "key agreement failed")
        # CTAP PIN protocol 1 KDF: SHA-256 of the raw ECDH x-coordinate.
        return hashlib.sha256(ecdsa.encode_coordinate(point[0])).digest()

    @staticmethod
    def _aes_cbc(key, iv, data, encrypt):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        except ImportError as exc:  # pragma: no cover - cryptography is a fido2 dependency
            raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_OPTION, "cryptography is needed for encrypted hmac-secret") from exc
        cipher = Cipher(algorithms.AES(bytes(key)), modes.CBC(bytes(iv)))
        ctx = cipher.encryptor() if encrypt else cipher.decryptor()
        return ctx.update(bytes(data)) + ctx.finalize()

    def _client_pin(self, params):
        protocol = params.get(1)
        subcommand = params.get(2)
        if protocol != 1:
            raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_OPTION, "only PIN protocol 1 is supported")
        if subcommand == PIN_SUBCMD_GET_RETRIES:
            return {3: 8}
        if subcommand == PIN_SUBCMD_GET_KEY_AGREEMENT:
            d = secrets.randbelow(ecdsa.N - 1) + 1
            self.key_agreement_private = d
            return {1: self._cose_key(d)}
        if subcommand in (3, 4, 5):
            raise Ctap2Error(CTAP2_ERR_PIN_NOT_SET, "no PIN is configured on this authenticator")
        raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_OPTION, "unsupported clientPIN subcommand")

    def _decrypt_hmac_request(self, request):
        if not isinstance(request, dict):
            raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "invalid hmac-secret input")
        if isinstance(request.get(1), dict):
            # Encrypted hmac-secret (hmac-secret-mc) input:
            # {1: platform keyAgreement COSE key, 2: encrypted salt, 3: pinUvAuthParam, 4: protocol?}
            protocol = request.get(4, 1)
            if protocol != 1:
                raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_OPTION, "only PIN protocol 1 is supported")
            platform_key = request[1]
            encrypted = request.get(2)
            auth_param = request.get(3)
            if not isinstance(encrypted, (bytes, bytearray)) or not encrypted or len(encrypted) % 16:
                raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "invalid encrypted hmac-secret salt")
            if not isinstance(auth_param, (bytes, bytearray)) or not auth_param:
                raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "missing pinUvAuthParam")
            if self.key_agreement_private is None:
                raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "no key agreement in progress")
            try:
                peer_x = int.from_bytes(bytes(platform_key[-2]), "big")
                peer_y = int.from_bytes(bytes(platform_key[-3]), "big")
            except (KeyError, TypeError) as exc:
                raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "invalid platform key agreement key") from exc
            shared = self._ecdh_shared(self.key_agreement_private, peer_x, peer_y)
            expected_auth = hmac.new(shared, bytes(encrypted), hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(expected_auth, bytes(auth_param)):
                raise Ctap2Error(CTAP2_ERR_PIN_AUTH_INVALID, "pinUvAuthParam does not verify")
            salt = self._aes_cbc(shared, b"\x00" * 16, encrypted, False)
            return [salt], shared
        salt1 = request.get(1, request.get("salt1"))
        salt2 = request.get(2, request.get("salt2"))
        if not isinstance(salt1, (bytes, bytearray)) or not salt1:
            raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "missing hmac-secret salt1")
        salts = [bytes(salt1)]
        if salt2 is not None:
            if not isinstance(salt2, (bytes, bytearray)) or not salt2:
                raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "invalid hmac-secret salt2")
            salts.append(bytes(salt2))
        return salts, None

    def _hmac_secret_outputs(self, secret, salts):
        outputs = []
        for salt in salts:
            if len(salt) >= 64:
                outputs.append(hmac.new(secret, salt[:32], hashlib.sha256).digest())
                outputs.append(hmac.new(secret, salt[32:64], hashlib.sha256).digest())
            else:
                outputs.append(hmac.new(secret, salt, hashlib.sha256).digest())
        return b"".join(outputs)

    def get_assertion(self, params):
        if 1 not in params or 2 not in params:
            raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "missing getAssertion parameter")
        rp_id = str(params[1])
        client_data_hash = bytes(params[2])
        options = params.get(5) or {}
        if options.get("uv"):
            raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_OPTION, "user verification is not supported")
        allow = None
        if params.get(3) is not None:
            allow = {bytes(d["id"]) for d in params[3] if "id" in d}
        with self.lock:
            matches = [e for e in self.credentials if e["rp_id"] == rp_id]
            if allow is not None:
                matches = [e for e in matches if e["id"] in allow]
        if not matches:
            raise Ctap2Error(CTAP2_ERR_NO_CREDENTIALS, "no matching credential")
        extensions_input = params.get(4) or {}
        hmac_request = extensions_input.get("hmac-secret")
        entry = matches[-1]
        extension_output = None
        if hmac_request is not None:
            salts, shared_secret = self._decrypt_hmac_request(hmac_request)
            secret = entry.get("hmac_secret")
            if secret is None:
                raise Ctap2Error(CTAP2_ERR_UNSUPPORTED_OPTION, "credential has no hmac-secret")
            output = self._hmac_secret_outputs(secret, salts)
            if shared_secret is not None:
                output = self._aes_cbc(shared_secret, b"\x00" * 16, output, True)
            extension_output = cbor_encode({"hmac-secret": output})
        self._check_touch("getAssertion")
        with self.lock:
            entry["sign_count"] += 1
            sign_count = entry["sign_count"]
            self._save()
        flags = 0x01 | (0x80 if extension_output is not None else 0)
        auth_data = (
            hashlib.sha256(rp_id.encode("ascii")).digest()
            + bytes([flags])
            + sign_count.to_bytes(4, "big")
            + (extension_output or b"")
        )
        signature = ecdsa.sign_sha256(entry["d"], auth_data + client_data_hash)
        return {
            1: {"id": entry["id"], "type": "public-key"},
            2: auth_data,
            3: signature,
            4: {
                "id": entry["user"]["id"],
                "name": entry["user"]["name"],
                "displayName": entry["user"]["displayName"],
            },
        }

    def handle_cbor_command(self, command, payload):
        try:
            params = cbor_decode(payload) if payload else {}
            if os.environ.get("VIRTUAL_FIDO_DEBUG"):
                print(f"virtual_fido: cmd={command:#x} params={params!r}", file=sys.stderr, flush=True)
            if not isinstance(params, dict):
                raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, "CBOR request must be a map")
            if command == CTAP2_CMD_GET_INFO:
                result = self.get_info()
            elif command == CTAP2_CMD_MAKE_CREDENTIAL:
                result = self.make_credential(params)
            elif command == CTAP2_CMD_GET_ASSERTION:
                result = self.get_assertion(params)
            elif command == CTAP2_CMD_CLIENT_PIN:
                result = self._client_pin(params)
            else:
                raise Ctap2Error(CTAP2_ERR_INVALID_COMMAND, "unsupported command")
            return cbor_encode(result)
        except Ctap2Error:
            raise
        except (CborError, KeyError, TypeError, ValueError) as exc:
            raise Ctap2Error(CTAP2_ERR_INVALID_PARAMETER, str(exc)) from exc


# -- CTAPHID framing ----------------------------------------------------------

class HidSession:
    def __init__(self, authenticator, packet_size=PACKET_SIZE):
        self.authenticator = authenticator
        self.packet_size = packet_size
        self._next_cid = 1
        self._assembling = {}

    def frames(self, cid, command, payload):
        header = struct.pack(">IBH", cid, TYPE_INIT | command, len(payload))
        remaining = payload
        packets = []
        seq = 0
        while remaining or seq == 0:
            size = min(len(remaining), self.packet_size - len(header))
            body, remaining = remaining[:size], remaining[size:]
            packets.append((header + body).ljust(self.packet_size, b"\x00"))
            header = struct.pack(">IB", cid, 0x7F & seq)
            seq += 1
        return packets

    def _error(self, cid, code):
        return self.frames(cid, CTAPHID_ERROR, bytes([code]))

    def handle_packet(self, packet):
        if len(packet) < 5:
            return []
        packet = bytes(packet).ljust(self.packet_size, b"\x00")[:self.packet_size]
        cid = struct.unpack_from(">I", packet)[0]
        cmd = packet[4]
        if cmd & TYPE_INIT:
            command = cmd & 0x7F
            length = struct.unpack_from(">H", packet, 5)[0]
            body = packet[7:]
            buffer = bytearray(body[:length])
            if len(buffer) >= length:
                self._assembling.pop(cid, None)
                return self._dispatch(cid, command, bytes(buffer[:length]))
            self._assembling[cid] = {
                "command": command, "length": length, "buffer": buffer, "seq": 0,
            }
            return []
        state = self._assembling.get(cid)
        if state is None:
            return self._error(cid, CTAP2_ERR_INVALID_COMMAND)
        seq = cmd & 0x7F
        if seq != state["seq"]:
            del self._assembling[cid]
            return self._error(cid, CTAP2_ERR_INVALID_COMMAND)
        state["seq"] += 1
        remaining = state["length"] - len(state["buffer"])
        state["buffer"].extend(packet[5:5 + max(0, remaining)])
        if len(state["buffer"]) >= state["length"]:
            del self._assembling[cid]
            return self._dispatch(cid, state["command"], bytes(state["buffer"][:state["length"]]))
        return []

    def _dispatch(self, cid, command, payload):
        if command == CTAPHID_INIT:
            nonce = payload[:8]
            new_cid = self._next_cid
            self._next_cid += 1
            response = (
                nonce
                + struct.pack(">IBBBBB", new_cid, PROTOCOL_VERSION, 1, 0, 0, CAPABILITY_CBOR)
            )
            return self.frames(cid, CTAPHID_INIT, response)
        if command == CTAPHID_PING:
            return self.frames(cid, CTAPHID_PING, payload)
        if command == CTAPHID_CBOR:
            if not payload:
                return self._error(cid, CTAP2_ERR_INVALID_COMMAND)
            try:
                response = self.authenticator.handle_cbor_command(payload[0], payload[1:])
                return self.frames(cid, CTAPHID_CBOR, b"\x00" + response)
            except Ctap2Error as exc:
                return self._error(cid, exc.code)
        return self._error(cid, CTAP2_ERR_INVALID_COMMAND)


def join_frames(packets, cid, command):
    """Reassemble a response from outbound HID packets (test helper)."""
    if not packets:
        raise AssertionError("no response packets")
    if len(packets[0]) != PACKET_SIZE and len(packets[0]) % PACKET_SIZE:
        raise AssertionError("unexpected packet size")
    size = len(packets[0])
    buffer = b""
    expected = None
    for index, packet in enumerate(packets):
        r_cid, r_cmd = struct.unpack_from(">IB", packet)
        if r_cid != cid:
            raise AssertionError(f"wrong response channel {r_cid:#x}")
        if index == 0:
            if r_cmd == TYPE_INIT | CTAPHID_ERROR:
                raise Ctap2Error(packet[7])
            if r_cmd != TYPE_INIT | command:
                raise AssertionError(f"unexpected response command {r_cmd:#x}")
            expected = struct.unpack_from(">H", packet, 5)[0]
            buffer = packet[7:7 + expected]
        else:
            if r_cmd != ((index - 1) & 0x7F):
                raise AssertionError("bad response sequence number")
            remaining = max(0, expected - len(buffer))
            buffer += packet[5:5 + remaining]
        if len(packet) != size:
            raise AssertionError("inconsistent packet size")
    if expected is None:
        raise AssertionError("empty response")
    return buffer[:expected]


class VirtualKey:
    """A virtual security key with channel bookkeeping for tests."""

    def __init__(self, authenticator=None, *, credentials_path=None, touch="approve",
                 packet_size=PACKET_SIZE):
        self.authenticator = authenticator or VirtualAuthenticator(
            credentials_path=credentials_path, touch=touch,
        )
        self.session = HidSession(self.authenticator, packet_size=packet_size)
        self.cid = None
        self.packet_size = packet_size

    def handle_packet(self, packet):
        return self.session.handle_packet(packet)

    def init(self, nonce=None):
        nonce = nonce or secrets.token_bytes(8)
        request = self.session.frames(BROADCAST_CID, CTAPHID_INIT, nonce)[0]
        packets = self.handle_packet(request)
        payload = join_frames(packets, BROADCAST_CID, CTAPHID_INIT)
        if payload[:8] != nonce:
            raise AssertionError("INIT nonce mismatch")
        self.cid = struct.unpack_from(">I", payload, 8)[0]
        return payload

    def call(self, command, payload=b""):
        if self.cid is None:
            self.init()
        packets = []
        for frame in self.session.frames(self.cid, command, payload):
            packets.extend(self.handle_packet(frame))
        return packets

    def call_cbor(self, command, params):
        response = self.call(CTAPHID_CBOR, bytes([command]) + cbor_encode(params))
        payload = join_frames(response, self.cid, CTAPHID_CBOR)
        if not payload:
            raise AssertionError("empty CBOR response")
        if payload[0] != 0x00:
            raise Ctap2Error(payload[0])
        return cbor_decode(payload[1:]) if len(payload) > 1 else {}

    def ping(self, data):
        response = self.call(CTAPHID_PING, data)
        return join_frames(response, self.cid, CTAPHID_PING)


# -- uhid backend -------------------------------------------------------------

UHID_CREATE2 = 11
UHID_START = 2
UHID_STOP = 3
UHID_OPEN = 4
UHID_CLOSE = 5
UHID_OUTPUT = 6
UHID_INPUT2 = 12
BUS_USB = 0x03


def uhid_create2_event(*, name="admind Virtual FIDO2", serial="admind-test",
                       vendor=0x1209, product=0xAD01):
    def pad(value, size):
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        return raw[:size].ljust(size, b"\x00")

    return (
        struct.pack("<I", UHID_CREATE2)
        + pad(name, 128)
        + pad("admind-virtual", 64)
        + pad(serial, 64)
        + struct.pack("<HHIIII", len(HID_REPORT_DESCRIPTOR), BUS_USB, vendor, product, 0x0100, 0)
        + HID_REPORT_DESCRIPTOR
    )


def uhid_input2_event(packet):
    packet = bytes(packet).ljust(PACKET_SIZE, b"\x00")[:PACKET_SIZE]
    return struct.pack("<IH", UHID_INPUT2, len(packet)) + packet


def parse_uhid_output(event):
    """Extract a 64-byte CTAPHID output report from a UHID_OUTPUT event."""
    if len(event) < 4 + 4096 + 3:
        return None
    if struct.unpack_from("<I", event)[0] != UHID_OUTPUT:
        return None
    data = event[4:4 + 4096]
    size = struct.unpack_from("<H", event, 4 + 4096)[0]
    data = data[:min(size, 4096)]
    if len(data) == PACKET_SIZE + 1 and data[0] == 0:
        data = data[1:]
    return data[:PACKET_SIZE] if data else None


def run_uhid(key, path="/dev/uhid", **kwargs):
    fd = os.open(path, os.O_RDWR)
    try:
        os.write(fd, uhid_create2_event(**kwargs))
        while True:
            event = os.read(fd, 4 + 4096 + 16)
            if len(event) < 4:
                continue
            kind = struct.unpack_from("<I", event)[0]
            if kind == UHID_OUTPUT:
                report = parse_uhid_output(event)
                if report:
                    if os.environ.get("VIRTUAL_FIDO_DEBUG"):
                        print(f"virtual_fido: out {report[:20].hex()}", file=sys.stderr, flush=True)
                    try:
                        responses = key.handle_packet(report)
                    except Exception as exc:
                        print(f"virtual_fido: handler error {exc!r}", file=sys.stderr, flush=True)
                        raise
                    for response in responses:
                        if os.environ.get("VIRTUAL_FIDO_DEBUG"):
                            print(f"virtual_fido: in {response[:20].hex()} len={len(response)}", file=sys.stderr, flush=True)
                        os.write(fd, uhid_input2_event(response))
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    uhid = sub.add_parser("uhid", help="create a /dev/uhid virtual FIDO2 key (needs root)")
    uhid.add_argument("--uhid", default="/dev/uhid")
    uhid.add_argument("--credentials", default=None, help="JSON file for persistent credentials")
    uhid.add_argument("--touch", choices=("approve", "deny", "timeout"), default="approve")
    uhid.add_argument("--name", default="admind Virtual FIDO2")
    uhid.add_argument("--serial", default=None)
    args = parser.parse_args(argv)
    if args.command == "uhid":
        serial = args.serial or secrets.token_hex(4)
        key = VirtualKey(credentials_path=args.credentials, touch=args.touch)
        try:
            run_uhid(key, path=args.uhid, name=args.name, serial=serial)
        except KeyboardInterrupt:
            return 0
        except PermissionError as exc:
            print(f"virtual_fido: cannot open {args.uhid}: {exc} (run as root)", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
