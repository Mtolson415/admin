"""Software authenticator for tests, CI, and development. Never used in production."""

import hashlib
import json
import os
import secrets

from . import ecdsa, protocol
from .registry import new_entry


class SoftAuthenticator:
    def __init__(self, private_scalar, credential_id, sign_count=0, rp_id=protocol.RP_ID):
        if not 1 <= private_scalar < ecdsa.N:
            raise ValueError("invalid private scalar")
        self.private_scalar = private_scalar
        self.credential_id = credential_id
        self.sign_count = sign_count
        self.rp_id = rp_id
        self.public_key = protocol.make_public_key(ecdsa.public_from_private(private_scalar))

    @classmethod
    def generate(cls, rp_id=protocol.RP_ID):
        private_scalar = secrets.randbelow(ecdsa.N - 1) + 1
        credential_id = protocol.b64u_encode(secrets.token_bytes(32))
        return cls(private_scalar, credential_id, rp_id=rp_id)

    def entry(self, label="test-key", **kwargs):
        return new_entry(
            credential_id=self.credential_id,
            public_key=self.public_key,
            label=label,
            **kwargs,
        )

    def authenticate(self, request, challenge):
        """Produce a FIDO2-style assertion over the canonical request challenge."""
        if protocol.challenge_for(request) != challenge:
            raise ValueError("challenge does not match request")
        auth_data = (
            hashlib.sha256(self.rp_id.encode("ascii")).digest()
            + bytes([0x01])
            + self.sign_count.to_bytes(4, "big")
        )
        self.sign_count = (self.sign_count + 1) & 0xFFFFFFFF
        signature = ecdsa.sign_sha256(
            self.private_scalar, auth_data + protocol.client_data_hash(challenge)
        )
        return {
            "credential_id": self.credential_id,
            "authenticator_data": protocol.b64u_encode(auth_data),
            "signature": protocol.b64u_encode(signature),
        }

    def to_json(self):
        return json.dumps({
            "d": protocol.b64u_encode(self.private_scalar.to_bytes(32, "big")),
            "credential_id": self.credential_id,
            "sign_count": self.sign_count,
            "rp_id": self.rp_id,
        })

    @classmethod
    def from_json(cls, text):
        data = json.loads(text)
        return cls(
            int.from_bytes(protocol.b64u_decode(data["d"], max_bytes=64), "big"),
            str(data["credential_id"]),
            int(data.get("sign_count", 0)),
            str(data.get("rp_id", protocol.RP_ID)),
        )

    @classmethod
    def from_file(cls, path):
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_json(handle.read())

    def save(self, path):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(self.to_json())
        os.chmod(path, 0o600)
