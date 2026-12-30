import unittest
from types import SimpleNamespace

from admind import ecdsa, protocol
from admind.fake_backend import SoftAuthenticator
from admind.fido2_backend import (
    Fido2Authenticator,
    Fido2Error,
    assertion_to_response,
    attestation_to_credential,
    cose_to_jwk,
)


class FakeCtapError(Exception):
    class ERR:
        NO_CREDENTIALS = 0x2E

    def __init__(self, code):
        super().__init__(f"ctap error {code:#x}")
        self.code = code


def cose_for(soft):
    x = protocol.public_key_point(soft.public_key)[0].to_bytes(32, "big")
    y = protocol.public_key_point(soft.public_key)[1].to_bytes(32, "big")
    return {1: 2, 3: -7, -1: 1, -2: x, -3: y}


class CoseTests(unittest.TestCase):
    def test_cose_to_jwk_roundtrip(self):
        soft = SoftAuthenticator.generate()
        jwk = cose_to_jwk(cose_for(soft))
        self.assertEqual(jwk, soft.public_key)
        self.assertTrue(ecdsa.on_curve(*protocol.public_key_point(jwk)))

    def test_cose_to_jwk_rejects(self):
        soft = SoftAuthenticator.generate()
        good = cose_for(soft)
        for bad in (
            {**good, 3: -257},
            {**good, 1: 3},
            {**good, -1: 2},
            {**good, -2: b"short"},
            {k: v for k, v in good.items() if k != -3},
            {**good, -2: (1).to_bytes(32, "big"), -3: (2).to_bytes(32, "big")},
        ):
            with self.assertRaises(Fido2Error):
                cose_to_jwk(bad)


class EnrollTests(unittest.TestCase):
    def test_enroll_arguments_and_result(self):
        soft = SoftAuthenticator.generate()
        calls = {}

        class FakeCtap:
            info = SimpleNamespace(options={"rk": True, "clientPin": False})

            def make_credential(self, client_data_hash, rp, user, key_params,
                                exclude_list=None, options=None):
                calls.update(
                    client_data_hash=client_data_hash, rp=rp, user=user,
                    key_params=key_params, exclude_list=exclude_list, options=options,
                )
                credential_data = SimpleNamespace(
                    credential_id=protocol.b64u_decode(soft.credential_id),
                    public_key=cose_for(soft),
                )
                return SimpleNamespace(
                    auth_data=SimpleNamespace(credential_data=credential_data)
                )

        class FakeDevice:
            closed = False

            def close(self):
                self.closed = True

        device = FakeDevice()
        auth = Fido2Authenticator(
            device_provider=lambda: [device],
            ctap_factory=lambda dev: FakeCtap(),
            ctap_error=FakeCtapError,
        )
        result = auth.enroll("laptop", exclude_ids=[soft.credential_id])
        self.assertEqual(result["credential_id"], soft.credential_id)
        self.assertEqual(result["public_key"], soft.public_key)
        self.assertEqual(calls["rp"]["id"], "admind.local")
        self.assertEqual(calls["options"], {"rk": True, "uv": False})
        self.assertEqual(calls["key_params"], [{"type": "public-key", "alg": -7}])
        self.assertEqual(calls["exclude_list"], [{"type": "public-key", "id": protocol.b64u_decode(soft.credential_id)}])
        self.assertEqual(len(calls["client_data_hash"]), 32)
        self.assertTrue(device.closed)

    def test_enroll_refuses_pin_and_no_resident(self):
        for options, message in (
            ({"rk": True, "clientPin": True}, "PIN"),
            ({"rk": False, "clientPin": False}, "discoverable"),
        ):
            class FakeCtap:
                info = SimpleNamespace(options=options)
            auth = Fido2Authenticator(
                device_provider=lambda: [SimpleNamespace()],
                ctap_factory=lambda dev: FakeCtap(),
                ctap_error=FakeCtapError,
            )
            with self.subTest(options=options):
                with self.assertRaises(Fido2Error) as ctx:
                    auth.enroll("key")
                self.assertIn(message, str(ctx.exception))

    def test_no_devices(self):
        auth = Fido2Authenticator(device_provider=lambda: [])
        with self.assertRaises(Fido2Error):
            auth.enroll("key")


class AuthenticateTests(unittest.TestCase):
    def setUp(self):
        self.soft = SoftAuthenticator.generate()
        self.request = {
            "v": 1, "action": "exec", "argv": ["/usr/bin/id", "-u"], "cwd": "/tmp",
            "env": {}, "tty": False, "uid": 1000, "host_id": "host",
            "nonce": "nonce", "issued": 1000, "expiry": 1060,
        }
        self.challenge = protocol.challenge_for(self.request)
        assertion = self.soft.authenticate(self.request, self.challenge)
        self.raw_assertion = assertion

    def test_skips_devices_without_credentials(self):
        challenge = self.challenge
        raw = self.raw_assertion
        devices = [
            SimpleNamespace(has_credential=False, close=lambda: None),
            SimpleNamespace(has_credential=True, close=lambda: None),
        ]

        class FakeCtap:
            def __init__(self, dev):
                self.dev = dev
                self.info = SimpleNamespace(options={"rk": True, "clientPin": False})

            def get_assertion(self, rp_id, client_data_hash, options=None):
                if not self.dev.has_credential:
                    raise FakeCtapError(FakeCtapError.ERR.NO_CREDENTIALS)
                if rp_id != protocol.RP_ID or options != {"uv": False}:
                    raise AssertionError("unexpected get_assertion arguments")
                if client_data_hash != protocol.client_data_hash(challenge):
                    raise AssertionError("wrong client data hash")
                return SimpleNamespace(
                    credential={"id": protocol.b64u_decode(raw["credential_id"]), "type": "public-key"},
                    auth_data=protocol.b64u_decode(raw["authenticator_data"]),
                    signature=protocol.b64u_decode(raw["signature"]),
                )

        auth = Fido2Authenticator(
            device_provider=lambda: devices,
            ctap_factory=FakeCtap,
            ctap_error=FakeCtapError,
        )
        result = auth.authenticate(self.request, self.challenge)
        self.assertEqual(result, self.raw_assertion)
        protocol.verify_assertion(self.request, result, self.soft.public_key)

    def test_no_credential_anywhere(self):
        devices = [SimpleNamespace(has_credential=False, close=lambda: None)]
        auth = Fido2Authenticator(
            device_provider=lambda: devices,
            ctap_factory=lambda dev: SimpleNamespace(
                info=SimpleNamespace(options={}),
                get_assertion=lambda *a, **k: (_ for _ in ()).throw(FakeCtapError(FakeCtapError.ERR.NO_CREDENTIALS)),
            ),
            ctap_error=FakeCtapError,
        )
        with self.assertRaises(Fido2Error):
            auth.authenticate(self.request, self.challenge)

    def test_mismatched_challenge(self):
        auth = Fido2Authenticator(device_provider=lambda: [])
        with self.assertRaises(Fido2Error):
            auth.authenticate(self.request, protocol.b64u_encode(b"wrong"))

    def test_other_ctap_error_propagates(self):
        class Oops(FakeCtapError):
            pass

        devices = [SimpleNamespace(close=lambda: None)]
        def factory(dev):
            def get_assertion(*a, **k):
                raise FakeCtapError(0x36)
            return SimpleNamespace(info=SimpleNamespace(options={}), get_assertion=get_assertion)
        auth = Fido2Authenticator(device_provider=lambda: devices, ctap_factory=factory, ctap_error=FakeCtapError)
        with self.assertRaises(Fido2Error) as ctx:
            auth.authenticate(self.request, self.challenge)
        self.assertIn("refused", str(ctx.exception))

    def test_attestation_and_assertion_helpers(self):
        soft = self.soft
        credential_data = SimpleNamespace(
            credential_id=protocol.b64u_decode(soft.credential_id),
            public_key=cose_for(soft),
        )
        att = SimpleNamespace(auth_data=SimpleNamespace(credential_data=credential_data))
        self.assertEqual(attestation_to_credential(att)["credential_id"], soft.credential_id)
        with self.assertRaises(Fido2Error):
            attestation_to_credential(SimpleNamespace(auth_data=SimpleNamespace(credential_data=None)))
        resp = assertion_to_response(SimpleNamespace(
            credential={"id": protocol.b64u_decode(soft.credential_id)},
            auth_data=protocol.b64u_decode(self.raw_assertion["authenticator_data"]),
            signature=protocol.b64u_decode(self.raw_assertion["signature"]),
        ))
        self.assertEqual(resp, self.raw_assertion)
        with self.assertRaises(Fido2Error):
            assertion_to_response(SimpleNamespace(credential=None, auth_data=b"", signature=b""))


if __name__ == "__main__":
    unittest.main()
