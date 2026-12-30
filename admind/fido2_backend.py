"""Real FIDO2/CTAP2 backend (touch-only) using python3-fido2 on Fedora."""

import hashlib
import os

from . import ecdsa, protocol


class Fido2Error(RuntimeError):
    pass


def _load_fido2():
    try:
        from fido2.ctap import CtapError
        from fido2.ctap2 import Ctap2
        from fido2.hid import CtapHidDevice
    except ImportError as exc:
        raise Fido2Error(
            "python3-fido2 is required for the real security key backend "
            "(install the Fedora python3-fido2 package)"
        ) from exc
    return CtapHidDevice, Ctap2, CtapError


def cose_to_jwk(cose_key):
    """Convert a COSE ES256 P-256 public key mapping to our registry JWK form."""

    def field(label):
        try:
            return cose_key[label]
        except (KeyError, TypeError, IndexError) as exc:
            raise Fido2Error("credential public key is missing fields") from exc

    if field(1) != 2 or field(3) != -7 or field(-1) != 1:
        raise Fido2Error("only ES256 P-256 credentials are supported")
    x = bytes(field(-2))
    y = bytes(field(-3))
    if len(x) != ecdsa.COORDINATE_BYTES or len(y) != ecdsa.COORDINATE_BYTES:
        raise Fido2Error("invalid credential public key length")
    x_int = int.from_bytes(x, "big")
    y_int = int.from_bytes(y, "big")
    if not ecdsa.on_curve(x_int, y_int):
        raise Fido2Error("credential public key is not on curve")
    return protocol.make_public_key((x_int, y_int))


def attestation_to_credential(attestation):
    auth_data = attestation.auth_data
    credential_data = getattr(auth_data, "credential_data", None)
    if credential_data is None:
        raise Fido2Error("authenticator did not return credential data")
    credential_id = bytes(credential_data.credential_id)
    if not credential_id or len(credential_id) > protocol.MAX_ASSERTION_BYTES:
        raise Fido2Error("authenticator returned an invalid credential id")
    return {
        "credential_id": protocol.b64u_encode(credential_id),
        "public_key": cose_to_jwk(credential_data.public_key),
    }


def assertion_to_response(assertion):
    credential = getattr(assertion, "credential", None)
    if isinstance(credential, dict) or hasattr(credential, "get"):
        raw_id = credential.get("id") if hasattr(credential, "get") else None
    else:
        raw_id = None
    if raw_id is None:
        raw_id = getattr(assertion, "credential_id", None)
    if not raw_id:
        raise Fido2Error("assertion is missing a credential id")
    auth_data = bytes(assertion.auth_data)
    signature = bytes(assertion.signature)
    if len(auth_data) < 37 or not signature:
        raise Fido2Error("assertion is missing authenticator data or signature")
    return {
        "credential_id": protocol.b64u_encode(bytes(raw_id)),
        "authenticator_data": protocol.b64u_encode(auth_data),
        "signature": protocol.b64u_encode(signature),
    }


class Fido2Authenticator:
    """CTAP2 authenticator: discoverable credentials, user presence only."""

    def __init__(self, device_provider=None, ctap_factory=None, ctap_error=None):
        self._device_provider = device_provider
        self._ctap_factory = ctap_factory
        self._ctap_error = ctap_error

    def _devices(self):
        if self._device_provider is not None:
            devices = list(self._device_provider())
        else:
            CtapHidDevice, _Ctap2, _CtapError = _load_fido2()
            devices = list(CtapHidDevice.list_devices())
        if not devices:
            raise Fido2Error("no FIDO2 security key found")
        return devices

    def _ctap(self, device):
        if self._ctap_factory is not None:
            return self._ctap_factory(device)
        _CtapHidDevice, Ctap2, _CtapError = _load_fido2()
        return Ctap2(device)

    def _error_class(self):
        if self._ctap_error is not None:
            return self._ctap_error
        return _load_fido2()[2]

    @staticmethod
    def _close(device):
        close = getattr(device, "close", None)
        if close is not None:
            try:
                close()
            except Exception:
                pass

    @staticmethod
    def _check_touch_only(info):
        options = getattr(info, "options", None) or {}
        if options.get("clientPin"):
            raise Fido2Error(
                "security key has a PIN configured; touch-only mode refuses PIN-protected keys"
            )
        return options

    def enroll(self, label, exclude_ids=()):
        """Create a discoverable touch-only credential on the first key and return it."""
        device = self._devices()[0]
        try:
            ctap = self._ctap(device)
            options = self._check_touch_only(ctap.info)
            if options.get("rk") is False:
                raise Fido2Error("security key does not support discoverable credentials")
            exclude = []
            for credential_id in exclude_ids:
                try:
                    exclude.append({"type": "public-key", "id": protocol.b64u_decode(credential_id)})
                except protocol.ProtocolError:
                    continue
            client_data = protocol.canonical_json({
                "challenge": protocol.b64u_encode(os.urandom(32)),
                "origin": protocol.ORIGIN,
                "type": "admind.enroll",
                "v": protocol.VERSION,
            })
            error_class = self._error_class()
            try:
                attestation = ctap.make_credential(
                    hashlib.sha256(client_data).digest(),
                    {"id": protocol.RP_ID, "name": "admind"},
                    {"id": b"admind-admin", "name": "admin", "displayName": str(label)},
                    [{"type": "public-key", "alg": -7}],
                    exclude_list=exclude or None,
                    options={"rk": True, "uv": False},
                )
            except error_class as exc:
                raise Fido2Error(f"security key refused enrollment: {exc}") from exc
            return attestation_to_credential(attestation)
        finally:
            self._close(device)

    def authenticate(self, request, challenge):
        if protocol.challenge_for(request) != challenge:
            raise Fido2Error("challenge does not match the request")
        client_data_hash = protocol.client_data_hash(challenge)
        error_class = self._error_class()
        no_credentials = getattr(getattr(error_class, "ERR", object()), "NO_CREDENTIALS", 0x2E)
        saw_no_credentials = False
        for device in self._devices():
            try:
                ctap = self._ctap(device)
                try:
                    assertion = ctap.get_assertion(
                        protocol.RP_ID,
                        client_data_hash,
                        options={"uv": False},
                    )
                except error_class as exc:
                    if getattr(exc, "code", None) == no_credentials:
                        saw_no_credentials = True
                        continue
                    raise Fido2Error(f"security key refused the request: {exc}") from exc
                return assertion_to_response(assertion)
            finally:
                self._close(device)
        if saw_no_credentials:
            raise Fido2Error("no enrolled credential was found on the connected security key")
        raise Fido2Error("no FIDO2 security key produced an assertion")
