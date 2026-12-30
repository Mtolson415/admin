import hashlib
import hmac
import importlib.util
import os
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import virtual_fido as vf  # noqa: E402

from admind import ecdsa, protocol  # noqa: E402
from admind.fido2_backend import cose_to_jwk  # noqa: E402

RP_ID = protocol.RP_ID
CMD_MAKE = vf.CTAP2_CMD_MAKE_CREDENTIAL
CMD_ASSERT = vf.CTAP2_CMD_GET_ASSERTION
CMD_INFO = vf.CTAP2_CMD_GET_INFO


def make_cred_params(client_data_hash, display="test key", exclude=None, options=None):
    params = {
        1: client_data_hash,
        2: {"id": RP_ID, "name": "admind"},
        3: {"id": b"admind-admin", "name": "admin", "displayName": display},
        4: [{"alg": -7, "type": "public-key"}],
    }
    if exclude is not None:
        params[5] = exclude
    if options is not None:
        params[7] = options
    return params


def parse_attestation(auth_data):
    assert auth_data[:32] == hashlib.sha256(RP_ID.encode()).digest()
    assert auth_data[32] & 0x41 == 0x41
    assert auth_data[37:53] == bytes.fromhex("ad01ad01ad01ad01ad01ad01ad01ad01")
    cred_len = struct.unpack_from(">H", auth_data, 53)[0]
    credential_id = auth_data[55:55 + cred_len]
    cose, _ = vf._cbor_read(auth_data, 55 + cred_len)
    return credential_id, cose


def point_from_cose(cose):
    return (int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"))


class CborTests(unittest.TestCase):
    def test_roundtrip(self):
        values = [
            0, 1, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1,
            -1, -24, -25, -256, -65536, -2**32,
            True, False, None, b"", b"\x00\xffbytes", "", "hello", "héllo",
            [1, "two", b"three", [4]], {1: "one", "k": [True, None, -7]},
            {1: {"id": b"abc"}, 5: {"uv": False, "rk": True}},
        ]
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(vf.cbor_decode(vf.cbor_encode(value)), value)

    def test_rejects_bad_cbor(self):
        for bad in (b"", b"\x18", b"\x45abc", b"\x82\x01", b"\x01\x02", b"\x1f"):
            with self.subTest(bad=bad):
                with self.assertRaises(vf.CborError):
                    vf.cbor_decode(bad)
        with self.assertRaises(vf.CborError):
            vf.cbor_encode(object())


class HidTests(unittest.TestCase):
    def test_init(self):
        key = vf.VirtualKey()
        payload = key.init(nonce=b"12345678")
        self.assertEqual(payload[:8], b"12345678")
        cid = struct.unpack_from(">I", payload, 8)[0]
        self.assertEqual(cid, key.cid)
        self.assertNotEqual(cid, vf.BROADCAST_CID)
        version, major, minor, build, caps = struct.unpack_from(">BBBBB", payload, 12)
        self.assertEqual(version, 2)
        self.assertEqual(major, 1)
        self.assertTrue(caps & vf.CAPABILITY_CBOR)
        self.assertEqual(len(payload), 17)

    def test_ping_fragmented(self):
        key = vf.VirtualKey()
        key.init()
        data = bytes(range(256)) + b"end"
        self.assertEqual(key.ping(data), data)
        frames = key.call(vf.CTAPHID_PING, data)
        self.assertGreater(len(frames), 1)
        self.assertEqual(len(frames[0]), vf.PACKET_SIZE)
        self.assertEqual(frames[0][4], vf.TYPE_INIT | vf.CTAPHID_PING)

    def test_bad_sequence_and_short_packet(self):
        key = vf.VirtualKey()
        key.init()
        self.assertEqual(key.handle_packet(b"\x01\x02"), [])
        cid = key.cid
        start = struct.pack(">IBH", cid, vf.TYPE_INIT | vf.CTAPHID_PING, 100) + b"x" * 57
        self.assertEqual(key.handle_packet(start), [])
        bad = struct.pack(">IB", cid, 5) + b"\x00" * 59
        response = key.handle_packet(bad)
        self.assertEqual(response[0][4], vf.TYPE_INIT | vf.CTAPHID_ERROR)
        self.assertEqual(response[0][7], vf.CTAP2_ERR_INVALID_COMMAND)
        self.assertEqual(key.ping(b"still alive"), b"still alive")

    def test_unknown_channel_and_command(self):
        key = vf.VirtualKey()
        key.init()
        stray = struct.pack(">IB", 0x12345678, 0) + b"\x00" * 59
        response = key.handle_packet(stray)
        self.assertEqual(response[0][4], vf.TYPE_INIT | vf.CTAPHID_ERROR)
        with self.assertRaises(vf.Ctap2Error) as ctx:
            frames = key.call(0x03, b"")  # CTAPHID_MSG is not implemented
            vf.join_frames(frames, key.cid, 0x03)
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_INVALID_COMMAND)

    def test_get_info(self):
        key = vf.VirtualKey()
        info = key.call_cbor(CMD_INFO, {})
        self.assertIn("FIDO_2_0", info[1])
        self.assertIn("hmac-secret", info[2])
        self.assertEqual(len(info[3]), 16)
        self.assertTrue(info[4]["rk"])
        self.assertTrue(info[4]["up"])
        self.assertFalse(info[4].get("clientPin", False))
        self.assertEqual(info[5], 1200)


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.key = vf.VirtualKey()
        self.client_data_hash = hashlib.sha256(b"enroll").digest()

    def enroll(self, key=None, **kwargs):
        key = key or self.key
        response = key.call_cbor(CMD_MAKE, make_cred_params(
            self.client_data_hash, options={"rk": True, "uv": False}, **kwargs,
        ))
        credential_id, cose = parse_attestation(response[2])
        self.assertEqual(response[1], "none")
        self.assertEqual(response[3], {})
        return key, credential_id, cose

    def assertion(self, key, credential_id, client_data_hash, allow=None, options=None):
        params = {1: RP_ID, 2: client_data_hash}
        if allow is not None:
            params[3] = [{"id": cid, "type": "public-key"} for cid in allow]
        params[5] = {"uv": False} if options is None else options
        return key.call_cbor(CMD_ASSERT, params)

    def test_attestation_and_assertion_signature(self):
        key, credential_id, cose = self.enroll()
        point = point_from_cose(cose)
        self.assertTrue(ecdsa.on_curve(*point))
        self.assertEqual(cose_to_jwk(cose), protocol.make_public_key(point))
        client_data_hash = hashlib.sha256(b"approve").digest()
        response = self.assertion(key, credential_id, client_data_hash)
        self.assertEqual(response[1]["id"], credential_id)
        self.assertEqual(response[4]["id"], b"admind-admin")
        self.assertEqual(response[4]["name"], "admin")
        auth_data = response[2]
        self.assertEqual(auth_data[:32], hashlib.sha256(RP_ID.encode()).digest())
        self.assertEqual(auth_data[32] & 0x01, 0x01)
        self.assertEqual(int.from_bytes(auth_data[33:37], "big"), 1)
        self.assertTrue(ecdsa.verify_sha256(
            point, auth_data + client_data_hash, response[3],
        ))
        self.assertFalse(ecdsa.verify_sha256(
            point, auth_data + hashlib.sha256(b"other").digest(), response[3],
        ))

    def test_assertion_verifies_with_admind_protocol(self):
        key, credential_id, cose = self.enroll()
        begin, _ = protocol.normalize_begin({
            "type": "begin", "v": 1, "action": "exec", "argv": ["/usr/bin/id", "-u"],
            "cwd": "/tmp", "env": {}, "tty": False,
        })
        request = protocol.build_request(
            begin=begin, uid=1000, host_id="host", nonce=protocol.make_nonce(),
            now=1000, ttl=60,
        )
        challenge = protocol.challenge_for(request)
        response = self.assertion(
            key, credential_id, protocol.client_data_hash(challenge),
        )
        assertion = {
            "credential_id": protocol.b64u_encode(response[1]["id"]),
            "authenticator_data": protocol.b64u_encode(response[2]),
            "signature": protocol.b64u_encode(response[3]),
        }
        jwk = cose_to_jwk(cose)
        verified = protocol.verify_assertion(request, assertion, jwk)
        self.assertEqual(verified, protocol.b64u_encode(credential_id))

    def test_allow_list(self):
        key, credential_id, _ = self.enroll()
        other = b"\x01" * 32
        client_data_hash = hashlib.sha256(b"x").digest()
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.assertion(key, credential_id, client_data_hash, allow=[other])
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_NO_CREDENTIALS)
        response = self.assertion(key, credential_id, client_data_hash, allow=[credential_id])
        self.assertEqual(response[1]["id"], credential_id)

    def test_exclude_list(self):
        key, credential_id, _ = self.enroll()
        params = make_cred_params(
            self.client_data_hash,
            exclude=[{"id": credential_id, "type": "public-key"}],
            options={"rk": True},
        )
        with self.assertRaises(vf.Ctap2Error) as ctx:
            key.call_cbor(CMD_MAKE, params)
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_CREDENTIAL_EXCLUDED)

    def test_no_credentials_and_key_isolation(self):
        key, credential_id, _ = self.enroll()
        empty = vf.VirtualKey()
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.assertion(empty, credential_id, hashlib.sha256(b"x").digest())
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_NO_CREDENTIALS)
        self.assertEqual(empty.authenticator.credentials, [])

    def test_hmac_secret_extension(self):
        import hmac
        key = self.key
        params = make_cred_params(self.client_data_hash, options={"rk": True, "uv": False})
        params[6] = {"hmac-secret": True}
        attestation = key.call_cbor(CMD_MAKE, params)
        auth_data = attestation[2]
        self.assertEqual(auth_data[32] & 0x80, 0x80)
        credential_id, cose = parse_attestation(auth_data)
        # authData carries the credential public key CBOR, then extension output.
        _, offset = vf._cbor_read(auth_data, 55 + len(credential_id))
        self.assertEqual(vf.cbor_decode(auth_data[offset:]), {"hmac-secret": True})
        secret = key.authenticator.credentials[-1]["hmac_secret"]
        self.assertEqual(len(secret), 32)

        salt1 = b"\x01" * 32
        salt2 = b"\x02" * 32
        cdh = hashlib.sha256(b"approve").digest()
        response = key.call_cbor(CMD_ASSERT, {
            1: RP_ID, 2: cdh, 3: [{"id": credential_id, "type": "public-key"}],
            4: {"hmac-secret": {1: salt1, 2: salt2}}, 5: {"uv": False},
        })
        self.assertEqual(response[2][32] & 0x80, 0x80)
        extension = vf.cbor_decode(response[2][37:])
        expected = (
            hmac.new(secret, salt1, hashlib.sha256).digest()
            + hmac.new(secret, salt2, hashlib.sha256).digest()
        )
        self.assertEqual(extension, {"hmac-secret": expected})
        point = point_from_cose(cose)
        self.assertTrue(ecdsa.verify_sha256(point, response[2] + cdh, response[3]))
        # One salt produces 32 bytes; a credential without hmac-secret refuses.
        single = key.call_cbor(CMD_ASSERT, {
            1: RP_ID, 2: cdh, 4: {"hmac-secret": {"salt1": salt1}}, 5: {"uv": False},
        })
        self.assertEqual(len(vf.cbor_decode(single[2][37:])["hmac-secret"]), 32)
        plain_key, plain_id, _ = self.enroll(key=vf.VirtualKey())
        with self.assertRaises(vf.Ctap2Error) as ctx:
            plain_key.call_cbor(CMD_ASSERT, {
                1: RP_ID, 2: cdh, 4: {"hmac-secret": {1: salt1}}, 5: {"uv": False},
            })
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_UNSUPPORTED_OPTION)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography is not installed")
    def test_encrypted_hmac_secret_with_key_agreement(self):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        def aes_cbc(key, data, encrypt):
            cipher = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
            ctx = cipher.encryptor() if encrypt else cipher.decryptor()
            return ctx.update(data) + ctx.finalize()

        key = self.key
        params = make_cred_params(self.client_data_hash, options={"rk": True, "uv": False})
        params[6] = {"hmac-secret": True}
        attestation = key.call_cbor(CMD_MAKE, params)
        credential_id, _cose = parse_attestation(attestation[2])
        info = key.call_cbor(CMD_INFO, {})
        self.assertEqual(info[6], [1])
        # CTAP PIN protocol 1 key agreement, as libfido2 does for hmac-secret.
        agreement = key.call_cbor(0x06, {1: 1, 2: 2})
        auth_point = point_from_cose(agreement[1])
        platform_d = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
        platform_point = ecdsa.public_from_private(platform_d)
        platform_cose = {
            1: 2, 3: -25, -1: 1,
            -2: ecdsa.encode_coordinate(platform_point[0]),
            -3: ecdsa.encode_coordinate(platform_point[1]),
        }
        raw_shared = ecdsa._mul(platform_d, auth_point)[0]
        shared = hashlib.sha256(ecdsa.encode_coordinate(raw_shared)).digest()
        salt = b"\x03" * 32
        encrypted_salt = aes_cbc(shared, salt, True)
        auth_param = hmac.new(shared, encrypted_salt, hashlib.sha256).digest()[:16]
        cdh = hashlib.sha256(b"approve").digest()
        request = {
            1: RP_ID, 2: cdh, 3: [{"id": credential_id, "type": "public-key"}],
            4: {"hmac-secret": {1: platform_cose, 2: encrypted_salt, 3: auth_param}},
            5: {"uv": False},
        }
        response = key.call_cbor(CMD_ASSERT, request)
        encrypted_output = vf.cbor_decode(response[2][37:])["hmac-secret"]
        secret = key.authenticator.credentials[-1]["hmac_secret"]
        self.assertEqual(aes_cbc(shared, encrypted_output, False),
                         hmac.new(secret, salt, hashlib.sha256).digest())
        self.assertTrue(ecdsa.verify_sha256(point_from_cose(_cose), response[2] + cdh, response[3]))
        # Wrong pinUvAuthParam must be refused with PIN_AUTH_INVALID.
        bad = {
            **request,
            4: {"hmac-secret": {1: platform_cose, 2: encrypted_salt, 3: b"\x00" * 16}},
        }
        with self.assertRaises(vf.Ctap2Error) as ctx:
            key.call_cbor(CMD_ASSERT, bad)
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_PIN_AUTH_INVALID)
        # getPINRetries reports 8; setting a PIN is refused (touch-only device).
        self.assertEqual(key.call_cbor(0x06, {1: 1, 2: 1}), {3: 8})
        # A platform key that is not a curve point must be refused.
        with self.assertRaises(vf.Ctap2Error) as ctx:
            key.call_cbor(CMD_ASSERT, {**request, 4: {"hmac-secret": {
                1: {**platform_cose, -2: b"\x00" * 32}, 2: encrypted_salt, 3: auth_param,
            }}})
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_INVALID_PARAMETER)

    def test_unsupported_algorithm_and_uv(self):
        params = make_cred_params(self.client_data_hash, options={"uv": False})
        params[4] = [{"alg": -257, "type": "public-key"}]
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.key.call_cbor(CMD_MAKE, params)
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_UNSUPPORTED_ALGORITHM)
        params = make_cred_params(self.client_data_hash, options={"uv": True})
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.key.call_cbor(CMD_MAKE, params)
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_UNSUPPORTED_OPTION)

    def test_unsupported_cbor_command_and_bad_params(self):
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.key.call_cbor(0x09, {})  # largeBlobs is not implemented
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_INVALID_COMMAND)
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.key.call_cbor(vf.CTAP2_CMD_CLIENT_PIN, {1: 2, 2: 2})
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_UNSUPPORTED_OPTION)
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.key.call_cbor(vf.CTAP2_CMD_CLIENT_PIN, {1: 1, 2: 3, 5: b"1234"})
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_PIN_NOT_SET)
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.key.call_cbor(CMD_MAKE, {1: b"missing"})
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_INVALID_PARAMETER)
        with self.assertRaises(vf.Ctap2Error) as ctx:
            self.key.call_cbor(CMD_ASSERT, {1: RP_ID})
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_INVALID_PARAMETER)


class TouchTests(unittest.TestCase):
    def test_deny_and_timeout(self):
        for policy, code in (("deny", vf.CTAP2_ERR_OPERATION_DENIED),
                             ("timeout", vf.CTAP2_ERR_USER_ACTION_TIMEOUT)):
            key = vf.VirtualKey(touch=policy)
            with self.subTest(policy=policy):
                with self.assertRaises(vf.Ctap2Error) as ctx:
                    key.call_cbor(CMD_MAKE, make_cred_params(hashlib.sha256(b"x").digest()))
                self.assertEqual(ctx.exception.code, code)
                self.assertEqual(key.authenticator.credentials, [])

    def test_callable_touch_gate(self):
        state = {"touch": True, "operations": []}

        def touch(operation):
            state["operations"].append(operation)
            return state["touch"]

        key = vf.VirtualKey(touch=touch)
        key.call_cbor(CMD_MAKE, make_cred_params(hashlib.sha256(b"x").digest(), options={"rk": True}))
        state["touch"] = False
        with self.assertRaises(vf.Ctap2Error) as ctx:
            key.call_cbor(CMD_ASSERT, {1: RP_ID, 2: hashlib.sha256(b"y").digest(), 5: {"uv": False}})
        self.assertEqual(ctx.exception.code, vf.CTAP2_ERR_OPERATION_DENIED)
        self.assertEqual(state["operations"], ["makeCredential", "getAssertion"])
        state["touch"] = True
        response = key.call_cbor(CMD_ASSERT, {1: RP_ID, 2: hashlib.sha256(b"y").digest(), 5: {"uv": False}})
        self.assertIn(1, response)


class PersistenceTests(unittest.TestCase):
    def test_credentials_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key.json"
            first = vf.VirtualKey(credentials_path=path, touch="approve")
            client_data_hash = hashlib.sha256(b"enroll").digest()
            att = first.call_cbor(CMD_MAKE, make_cred_params(client_data_hash, options={"rk": True}))
            credential_id, cose = parse_attestation(att[2])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            second = vf.VirtualKey(credentials_path=path, touch="approve")
            self.assertEqual(len(second.authenticator.credentials), 1)
            response = second.call_cbor(CMD_ASSERT, {
                1: RP_ID, 2: hashlib.sha256(b"approve").digest(), 5: {"uv": False},
            })
            self.assertEqual(response[1]["id"], credential_id)
            point = point_from_cose(cose)
            self.assertTrue(ecdsa.verify_sha256(
                point, response[2] + hashlib.sha256(b"approve").digest(), response[3],
            ))
            self.assertEqual(second.authenticator.credentials[0]["sign_count"], 1)


class UhidEncodingTests(unittest.TestCase):
    def test_create2_event_layout(self):
        event = vf.uhid_create2_event(name="test key", serial="serial-1")
        self.assertEqual(struct.unpack_from("<I", event)[0], vf.UHID_CREATE2)
        self.assertEqual(len(event), 4 + 128 + 64 + 64 + 20 + len(vf.HID_REPORT_DESCRIPTOR))
        name = event[4:132].rstrip(b"\x00")
        self.assertEqual(name, b"test key")
        rd_size, bus, vendor, product, version, country = struct.unpack_from("<HHIIII", event, 4 + 128 + 64 + 64)
        self.assertEqual(rd_size, len(vf.HID_REPORT_DESCRIPTOR))
        self.assertEqual(bus, vf.BUS_USB)
        self.assertEqual(event[-len(vf.HID_REPORT_DESCRIPTOR):], vf.HID_REPORT_DESCRIPTOR)

    def test_input2_and_output_parsing(self):
        packet = bytes(range(64))
        event = vf.uhid_input2_event(packet)
        self.assertEqual(struct.unpack_from("<I", event)[0], vf.UHID_INPUT2)
        self.assertEqual(struct.unpack_from("<H", event, 4)[0], 64)
        self.assertEqual(event[6:], packet)

        output = struct.pack("<I", vf.UHID_OUTPUT) + packet.ljust(4096, b"\x00") + struct.pack("<HB", 64, 0)
        self.assertEqual(vf.parse_uhid_output(output), packet)
        with_report_id = struct.pack("<I", vf.UHID_OUTPUT) + (b"\x00" + packet).ljust(4096, b"\x00") + struct.pack("<HB", 65, 0)
        self.assertEqual(vf.parse_uhid_output(with_report_id), packet)
        self.assertIsNone(vf.parse_uhid_output(struct.pack("<I", vf.UHID_START) + b"\x00" * 4100))
        self.assertIsNone(vf.parse_uhid_output(b"short"))

    def test_cli_help(self):
        import subprocess
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "virtual_fido.py"), "--help"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Virtual CTAP2", result.stdout)


if __name__ == "__main__":
    unittest.main()
