import unittest

from admind import protocol
from admind.fake_backend import SoftAuthenticator


def sample_begin(argv=None):
    return {
        "type": "begin",
        "v": 1,
        "action": "exec",
        "argv": argv or ["/usr/bin/id", "-u"],
        "cwd": "/tmp",
        "env": {"LANG": "C.UTF-8"},
        "tty": False,
    }


def sample_request(begin=None, uid=1000, host_id="host-1", nonce="nonce-1", now=1000, ttl=60):
    begin_norm, _ = protocol.normalize_begin(begin or {
        "type": "begin", "v": 1, "action": "exec", "argv": ["/usr/bin/id", "-u"],
        "cwd": "/tmp", "env": {"LANG": "C.UTF-8"}, "tty": False,
    })
    return protocol.build_request(
        begin=begin_norm, uid=uid, host_id=host_id, nonce=nonce, now=now, ttl=ttl
    )


class Canonical(unittest.TestCase):
    def test_canonical_is_stable(self):
        a = {"b": 1, "a": ["x", {"d": None, "c": "é"}]}
        b = {"a": ["x", {"c": "é", "d": None}], "b": 1}
        self.assertEqual(protocol.canonical_json(a), protocol.canonical_json(b))
        self.assertEqual(protocol.canonical_json(a), b'{"a":["x",{"c":"\\u00e9","d":null}],"b":1}')

    def test_b64u_roundtrip_and_rejects_padding(self):
        raw = b"\x00\xffhello"
        encoded = protocol.b64u_encode(raw)
        self.assertNotIn("=", encoded)
        self.assertEqual(protocol.b64u_decode(encoded), raw)
        for bad in ("", "abc=", "a b", "!!!!", None, 5):
            with self.assertRaises(protocol.ProtocolError):
                protocol.b64u_decode(bad)

    def test_request_hash_domain(self):
        request = sample_request()
        self.assertEqual(
            protocol.request_hash(request),
            __import__("hashlib").sha256(b"admind-request-v1\n" + protocol.canonical_request(request)).digest(),
        )
        self.assertEqual(protocol.challenge_for(request), protocol.b64u_encode(protocol.request_hash(request)))

    def test_client_data_shape(self):
        request = sample_request()
        data = protocol.client_data(protocol.challenge_for(request))
        parsed = __import__("json").loads(data)
        self.assertEqual(parsed["type"], "admind.exec")
        self.assertEqual(parsed["origin"], "https://admind.local")
        self.assertEqual(parsed["v"], 1)
        self.assertEqual(data, protocol.canonical_json(parsed))


class Validation(unittest.TestCase):
    def test_begin_normalization(self):
        begin, extra = protocol.normalize_begin(sample_begin())
        self.assertEqual(begin["argv"], ["/usr/bin/id", "-u"])
        self.assertEqual(extra, {})
        tty_begin = sample_begin()
        tty_begin.update(tty=True, rows=50, cols=120)
        begin, extra = protocol.normalize_begin(tty_begin)
        self.assertTrue(begin["tty"])
        self.assertEqual(extra, {"rows": 50, "cols": 120})

    def test_rejects_bad_begin(self):
        cases = [
            ({"type": "nope"}, "bad_request"),
            ({**sample_begin(), "extra": 1}, "bad_request"),
            ({**sample_begin(), "v": 2}, "bad_request"),
            ({**sample_begin(), "action": "shell"}, "unknown_action"),
            ({**sample_begin(), "argv": []}, "bad_request"),
            ({**sample_begin(), "argv": ["id", "-u"]}, "bad_request"),
            ({**sample_begin(), "argv": ["/usr/bin/id", "a\x00b"]}, "bad_request"),
            ({**sample_begin(), "env": {"LD_PRELOAD": "/tmp/x"}}, "bad_request"),
            ({**sample_begin(), "env": {"TERM": "x\nEVIL=1"}}, "bad_request"),
            ({**sample_begin(), "cwd": "relative"}, "bad_request"),
            ({**sample_begin(), "tty": "yes"}, "bad_request"),
            ({**sample_begin(), "tty": True, "rows": 0, "cols": 80}, "bad_request"),
        ]
        for message, code in cases:
            with self.subTest(message=message):
                with self.assertRaises(protocol.ProtocolError) as ctx:
                    protocol.normalize_begin(message)
                self.assertEqual(ctx.exception.code, code)

    def test_env_allowlist(self):
        env = protocol.validate_env({"TERM": "xterm-256color", "LANG": "C.UTF-8", "TZ": "UTC-5", "LC_ALL": "C"})
        self.assertEqual(set(env), {"TERM", "LANG", "TZ", "LC_ALL"})
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_env({"PATH": "/tmp"})

    def test_request_shape(self):
        request = sample_request()
        self.assertIs(protocol.validate_request_shape(request), request)
        for field, value in [("uid", "1000"), ("nonce", ""), ("host_id", ""), ("issued", -1), ("tty", 1)]:
            bad = dict(request)
            bad[field] = value
            with self.assertRaises(protocol.ProtocolError):
                protocol.validate_request_shape(bad)
        bad = dict(request)
        bad["expiry"] = bad["issued"] - 1
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_request_shape(bad)
        bad = dict(request)
        bad["extra"] = 1
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_request_shape(bad)
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_request_shape({k: v for k, v in request.items() if k != "nonce"})

    def test_request_size_limit(self):
        huge = sample_begin(["/usr/bin/true", "a" * 33000])
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.normalize_begin(huge)
        self.assertEqual(ctx.exception.code, "too_large")

    def test_build_request(self):
        request = sample_request(now=100, ttl=10)
        self.assertEqual(request["issued"], 100)
        self.assertEqual(request["expiry"], 110)
        self.assertEqual(request["v"], 1)
        for ttl in (0, -1, 601, "60", True):
            with self.assertRaises(protocol.ProtocolError):
                sample_request(ttl=ttl)


class Assertions(unittest.TestCase):
    def setUp(self):
        self.key = SoftAuthenticator.generate()
        self.request = sample_request(now=1000, ttl=60)
        self.challenge = protocol.challenge_for(self.request)

    def test_valid_assertion(self):
        assertion = self.key.authenticate(self.request, self.challenge)
        cred = protocol.verify_assertion(self.request, assertion, self.key.public_key)
        self.assertEqual(cred, self.key.credential_id)

    def test_tampered_request_fields_fail(self):
        assertion = self.key.authenticate(self.request, self.challenge)
        changes = {
            "argv": ["/usr/bin/id", "-un"],
            "cwd": "/",
            "env": {"LANG": "C"},
            "tty": True,
            "uid": 1001,
            "host_id": "host-2",
            "nonce": "nonce-2",
            "issued": 1001,
            "expiry": 1061,
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                bad = dict(self.request)
                bad[field] = value
                with self.assertRaises(protocol.ProtocolError) as ctx:
                    protocol.verify_assertion(bad, assertion, self.key.public_key)
                self.assertEqual(ctx.exception.code, "bad_signature")

    def test_tampered_assertion(self):
        assertion = self.key.authenticate(self.request, self.challenge)
        broken = dict(assertion)
        sig = bytearray(protocol.b64u_decode(assertion["signature"]))
        sig[-1] ^= 0x01
        broken["signature"] = protocol.b64u_encode(bytes(sig))
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.verify_assertion(self.request, broken, self.key.public_key)
        self.assertEqual(ctx.exception.code, "bad_signature")

    def test_other_key_fails(self):
        other = SoftAuthenticator.generate()
        assertion = other.authenticate(self.request, self.challenge)
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.verify_assertion(self.request, assertion, self.key.public_key)
        self.assertEqual(ctx.exception.code, "bad_signature")

    def test_wrong_relying_party(self):
        evil = SoftAuthenticator.generate(rp_id="evil.local")
        assertion = evil.authenticate(self.request, self.challenge)
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.verify_assertion(self.request, assertion, evil.public_key)
        self.assertEqual(ctx.exception.code, "bad_assertion")

    def test_user_presence_required(self):
        import hashlib
        from admind import ecdsa

        auth_data = hashlib.sha256(b"admind.local").digest() + bytes([0x00]) + (0).to_bytes(4, "big")
        message = auth_data + protocol.client_data_hash(self.challenge)
        sig = ecdsa.sign_sha256(self.key.private_scalar, message)
        assertion = {
            "credential_id": self.key.credential_id,
            "authenticator_data": protocol.b64u_encode(auth_data),
            "signature": protocol.b64u_encode(sig),
        }
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.verify_assertion(self.request, assertion, self.key.public_key)
        self.assertEqual(ctx.exception.code, "bad_assertion")

    def test_short_authenticator_data(self):
        assertion = self.key.authenticate(self.request, self.challenge)
        assertion["authenticator_data"] = protocol.b64u_encode(b"short")
        with self.assertRaises(protocol.ProtocolError) as ctx:
            protocol.verify_assertion(self.request, assertion, self.key.public_key)
        self.assertEqual(ctx.exception.code, "bad_assertion")

    def test_public_key_validation(self):
        for bad in (None, {}, {"kty": "RSA", "crv": "P-256", "x": "AA", "y": "AA"},
                    {**self.key.public_key, "x": protocol.b64u_encode(b"\x00" * 32)}):
            with self.assertRaises(protocol.ProtocolError):
                protocol.verify_assertion(self.request, self.key.authenticate(self.request, self.challenge), bad)


if __name__ == "__main__":
    unittest.main()
