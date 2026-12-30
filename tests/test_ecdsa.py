import unittest

from admind import ecdsa


class P256(unittest.TestCase):
    def test_sign_verify(self):
        d = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
        point = ecdsa.public_from_private(d)
        self.assertTrue(ecdsa.on_curve(*point))
        message = b"admind-request-v1\nhello"
        sig = ecdsa.sign_sha256(d, message)
        self.assertTrue(ecdsa.verify_sha256(point, message, sig))
        self.assertFalse(ecdsa.verify_sha256(point, message + b"!", sig))

    def test_tampered_signature(self):
        soft = __import__("admind.fake_backend", fromlist=["SoftAuthenticator"]).SoftAuthenticator.generate()
        message = b"payload"
        sig = ecdsa.sign_sha256(soft.private_scalar, message)
        broken = bytearray(sig)
        broken[-1] ^= 0x01
        self.assertFalse(ecdsa.verify_sha256(ecdsa.public_from_private(soft.private_scalar), message, bytes(broken)))
        self.assertFalse(ecdsa.verify_sha256((1, 2), message, sig))
        self.assertFalse(ecdsa.verify_sha256(ecdsa.public_from_private(soft.private_scalar), message, b"garbage"))

    def test_der_roundtrip_and_rejects(self):
        r = 0x80 + 5
        s = 0x123456789ABCDEF
        der = ecdsa.encode_der(r, s)
        self.assertEqual(ecdsa.decode_der(der), (r, s))
        for bad in (b"", b"0\x00", der[:-1], der + b"\x00", b"\x30\x06\x02\x01\x80\x02\x01\x05"):
            with self.assertRaises(ecdsa.ECDSAError):
                ecdsa.decode_der(bad)
        with self.assertRaises(ecdsa.ECDSAError):
            ecdsa.encode_der(0, 1)
        with self.assertRaises(ecdsa.ECDSAError):
            ecdsa.decode_coordinate(b"short")

    def test_public_point_validation(self):
        with self.assertRaises(ecdsa.ECDSAError):
            ecdsa.public_from_private(0)


if __name__ == "__main__":
    unittest.main()
