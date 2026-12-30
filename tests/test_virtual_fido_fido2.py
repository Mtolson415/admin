"""Optional integration test: the virtual CTAP2 key through real python-fido2.

Skipped automatically when python-fido2 is not installed. CI installs fido2 so
this path runs there as well as on Fedora with python3-fido2.
"""

import hashlib
import importlib.util
import sys
import unittest
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import virtual_fido as vf  # noqa: E402

from admind import protocol  # noqa: E402
from admind.fido2_backend import Fido2Authenticator, Fido2Error  # noqa: E402

HAS_FIDO2 = importlib.util.find_spec("fido2") is not None


@unittest.skipUnless(HAS_FIDO2, "python-fido2 is not installed")
class PythonFido2IntegrationTests(unittest.TestCase):
    def setUp(self):
        from fido2.ctap import CtapError
        from fido2.ctap2 import Ctap2
        from fido2.hid import CtapHidDevice
        from fido2.hid.base import CtapHidConnection, HidDescriptor

        self.CtapError = CtapError
        self.Ctap2 = Ctap2
        self.vkey = vf.VirtualKey()
        self.hid = CtapHidDevice(
            HidDescriptor("virtual", 0x1209, 0xAD01, 64, 64, "admind Virtual FIDO2", "test"),
            self._connection(self.vkey),
        )
        self.device = type("Device", (), {"close": lambda self: None})()
        self.ctap = Ctap2(self.hid)
        self.ctap_cls = Ctap2

    @staticmethod
    def _connection(key):
        from fido2.hid.base import CtapHidConnection

        class Connection(CtapHidConnection):
            def __init__(self, vkey):
                self.vkey = vkey
                self.rx = deque()

            def write_packet(self, data):
                self.rx.extend(self.vkey.handle_packet(data))

            def read_packet(self):
                return self.rx.popleft()

            def close(self):
                pass

        return Connection(key)

    def _authenticator(self):
        ctap = self.ctap

        class Facade:
            @property
            def info(self):
                return ctap.info

            def make_credential(self, *args, **kwargs):
                return ctap.make_credential(*args, **kwargs)

            def get_assertion(self, *args, **kwargs):
                return ctap.get_assertion(*args, **kwargs)

        return Fido2Authenticator(
            device_provider=lambda: [self.device],
            ctap_factory=lambda _device: Facade(),
            ctap_error=self.CtapError,
        )

    def _request(self):
        begin, _ = protocol.normalize_begin({
            "type": "begin", "v": 1, "action": "exec",
            "argv": ["/usr/bin/id", "-u"], "cwd": "/tmp", "env": {}, "tty": False,
        })
        return protocol.build_request(
            begin=begin, uid=1000, host_id="test-host",
            nonce=protocol.make_nonce(), now=1000, ttl=60,
        )

    def test_enroll_assert_and_verify_through_real_fido2(self):
        auth = self._authenticator()
        credential = auth.enroll("virtual", exclude_ids=[])
        self.assertEqual(credential["public_key"]["kty"], "EC")
        request = self._request()
        challenge = protocol.challenge_for(request)
        assertion = auth.authenticate(request, challenge)
        verified = protocol.verify_assertion(request, assertion, credential["public_key"])
        self.assertEqual(verified, credential["credential_id"])
        # The credential is discoverable, so exclude_ids must refuse a second enrollment.
        with self.assertRaises(Fido2Error) as ctx:
            auth.enroll("virtual again", exclude_ids=[credential["credential_id"]])
        self.assertIn("excluded", str(ctx.exception).lower())

    def test_touch_denial_and_timeout_through_real_fido2(self):
        auth = self._authenticator()
        credential = auth.enroll("virtual", exclude_ids=[])
        request = self._request()
        challenge = protocol.challenge_for(request)
        self.vkey.authenticator.touch = "deny"
        with self.assertRaises(Fido2Error):
            auth.authenticate(request, challenge)
        self.vkey.authenticator.touch = "timeout"
        with self.assertRaises(Fido2Error):
            auth.authenticate(request, challenge)
        self.vkey.authenticator.touch = "approve"
        self.assertEqual(
            protocol.verify_assertion(
                request, auth.authenticate(request, challenge), credential["public_key"],
            ),
            credential["credential_id"],
        )

    def test_real_ctap2_get_assertion_verify(self):
        client_data_hash = hashlib.sha256(b"enroll").digest()
        attestation = self.ctap.make_credential(
            client_data_hash,
            {"id": protocol.RP_ID, "name": "admind"},
            {"id": b"admind-admin", "name": "admin", "displayName": "test"},
            [{"type": "public-key", "alg": -7}],
            options={"rk": True, "uv": False},
        )
        credential_data = attestation.auth_data.credential_data
        assertion_hash = hashlib.sha256(b"approve").digest()
        assertion = self.ctap.get_assertion(
            protocol.RP_ID, assertion_hash, options={"uv": False},
        )
        self.assertEqual(assertion.credential["id"], credential_data.credential_id)
        # python-fido2's own verification of the virtual authenticator's signature.
        assertion.verify(assertion_hash, credential_data.public_key)


if __name__ == "__main__":
    unittest.main()
