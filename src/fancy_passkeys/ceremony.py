"""The only file that touches python-fido2. It reads what the browser sent, within limits,
and asks python-fido2 to verify it. No cryptography is written here.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

from fido2 import cbor
from fido2.attestation.base import Attestation
from fido2.cose import CoseKey
from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (
    Aaguid,
    AttestationConveyancePreference,
    AttestationObject,
    AttestedCredentialData,
    AuthenticatorData,
    CollectedClientData,
    PublicKeyCredentialRpEntity,
    UserVerificationRequirement,
)

from .encoding import from_base64url, is_text, to_base64url
from .errors import PasskeyError, PasskeyErrorCode
from .policy import PasskeyPolicy
from .types import StoredCredential

# Characters of base64url. Generous next to what authenticators send; an attestation
# with a certificate chain is the largest at a few KB.
MAX_CREDENTIAL_ID = 1364  # 1023 bytes, WebAuthn's limit
MAX_CLIENT_DATA = 8192
MAX_AUTHENTICATOR_DATA = 4096
MAX_ATTESTATION_OBJECT = 32768
MAX_SIGNATURE = 2048
MAX_USER_HANDLE = 86  # 64 bytes, WebAuthn's limit
MAX_TRANSPORTS = 10
MAX_TRANSPORT = 32

# A valid public point nobody uses. Checking a signature against it takes the time a
# real check takes, and the answer is thrown away. See `PasskeyServer`.
_STAND_IN_KEY = to_base64url(
    cbor.encode(
        {
            1: 2,
            3: -7,
            -1: 1,
            -2: bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            -3: bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        }
    )
)


@dataclass(frozen=True, slots=True)
class Registration:
    credential_id: str
    origin: str
    transports: tuple[str, ...]
    attestation: AttestationObject
    fields: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Assertion:
    credential_id: str
    origin: str
    user_handle: str | None
    auth_data: AuthenticatorData
    fields: dict[str, Any]


def parse_registration(raw: object) -> Registration:
    try:
        credential_id, response, client_data, fields = _common(raw)
        encoded = _field(response, "attestationObject", MAX_ATTESTATION_OBJECT)
        attestation = AttestationObject(from_base64url(encoded))
        if not isinstance(attestation.fmt, str):
            raise ValueError("The attestation format must be text.")
        fields["response"]["attestationObject"] = encoded
        transports = _transports(response.get("transports"))
        return Registration(credential_id, client_data.origin, transports, attestation, fields)
    except Exception as error:
        # Hostile bytes make a parser raise many things, RecursionError included.
        raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE) from error


def parse_assertion(raw: object) -> Assertion:
    try:
        credential_id, response, client_data, fields = _common(raw)
        encoded = _field(response, "authenticatorData", MAX_AUTHENTICATOR_DATA)
        fields["response"]["authenticatorData"] = encoded
        fields["response"]["signature"] = _field(response, "signature", MAX_SIGNATURE)
        # Browsers send null, and some libraries "", when the authenticator gave none.
        user_handle = None
        if response.get("userHandle") not in (None, ""):
            user_handle = _field(response, "userHandle", MAX_USER_HANDLE)
        auth_data = AuthenticatorData(from_base64url(encoded))
        return Assertion(credential_id, client_data.origin, user_handle, auth_data, fields)
    except Exception as error:
        raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE) from error


def _common(raw: object) -> tuple[str, Mapping[str, Any], CollectedClientData, dict[str, Any]]:
    if not isinstance(raw, Mapping):
        raise ValueError("The response must be an object.")
    credential_id = _field(raw, "id", MAX_CREDENTIAL_ID)
    if raw.get("rawId") != credential_id:
        raise ValueError("id and rawId must be the same.")
    if raw.get("type") != "public-key":
        raise ValueError("The type must be public-key.")
    response = raw.get("response")
    if not isinstance(response, Mapping):
        raise ValueError("The inner response must be an object.")
    encoded = _field(response, "clientDataJSON", MAX_CLIENT_DATA)
    client_data = CollectedClientData(from_base64url(encoded))
    if not isinstance(client_data.origin, str):
        raise ValueError("The origin must be text.")
    # Only what was checked goes on to python-fido2.
    fields = {
        "id": credential_id,
        "rawId": credential_id,
        "type": "public-key",
        "response": {"clientDataJSON": encoded},
    }
    return credential_id, response, client_data, fields


def _field(source: Mapping[str, Any], name: str, limit: int) -> str:
    value = source.get(name)
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"{name} must be text of at most {limit} characters.")
    from_base64url(value)
    return value


def _transports(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > MAX_TRANSPORTS:
        raise ValueError(f"transports must be a list of at most {MAX_TRANSPORTS}.")
    if not all(is_text(item) and 0 < len(item) <= MAX_TRANSPORT for item in value):
        raise ValueError("A transport must be a short text.")
    return tuple(dict.fromkeys(value))


class Verifier:
    """python-fido2's `Fido2Server`, plus the checks it leaves to its caller."""

    def __init__(self, rp_id: str, rp_name: str, policy: PasskeyPolicy) -> None:
        self._rp = PublicKeyCredentialRpEntity(id=rp_id, name=rp_name)
        self._policy = policy

    def registration(self, parsed: Registration, challenge: str, origins: Sequence[str]) -> AttestedCredentialData:
        """The new passkey, or `verification_failed`."""
        try:
            auth_data = self._server(origins).register_complete(self._state(challenge), parsed.fields)
            _check_backup_flags(auth_data)
            credential = auth_data.credential_data
            assert credential is not None  # register_complete raises without it
            if to_base64url(credential.credential_id) != parsed.credential_id:
                raise ValueError("The authenticator vouched for another credential ID.")
            if self._policy.attestation == "none":
                _check_statement("none", parsed.attestation, b"")
            return credential
        except Exception as error:
            raise PasskeyError(PasskeyErrorCode.VERIFICATION_FAILED) from error

    def assertion(
        self, parsed: Assertion, challenge: str, origins: Sequence[str], stored: StoredCredential | None
    ) -> None:
        """Raise `verification_failed` unless `stored` signed this. Without a stored
        passkey a stand-in is checked, for the time it takes; the caller refuses.
        """
        try:
            key = CoseKey.parse(
                cast(
                    Mapping[int, Any],
                    cbor.decode(from_base64url(stored.public_key if stored else _STAND_IN_KEY)),
                )
            )
            if stored is not None and key[3] not in self._policy.algorithms:
                raise ValueError("The policy no longer allows this passkey's algorithm.")
            candidate = AttestedCredentialData.create(Aaguid.NONE, from_base64url(parsed.credential_id), key)
            self._server(origins).authenticate_complete(self._state(challenge), [candidate], parsed.fields)
            _check_backup_flags(parsed.auth_data)
            eligible = stored.backup_eligible if stored else None
            if eligible is not None and eligible != parsed.auth_data.is_backup_eligible():
                raise ValueError("Backup eligibility never changes, and it did.")
        except Exception as error:
            raise PasskeyError(PasskeyErrorCode.VERIFICATION_FAILED) from error

    def _server(self, origins: Sequence[str]) -> Fido2Server:
        return Fido2Server(
            self._rp,
            attestation=AttestationConveyancePreference(self._policy.attestation),
            verify_origin=lambda origin: origin in origins,
            verify_attestation=lambda statement, digest: _check_statement(statement.fmt, statement, digest),
            verify_top_origin=reject_cross_origin,
        )

    def _state(self, challenge: str) -> dict[str, Any]:
        return {
            "challenge": challenge,
            "user_verification": UserVerificationRequirement(self._policy.user_verification),
            "allowed_algorithms": list(self._policy.algorithms),
        }


def _check_statement(fmt: str, statement: AttestationObject, client_data_hash: bytes) -> None:
    """The statement must be of this format and hold together. Says nothing about trust."""
    if statement.fmt != fmt:
        raise ValueError("An attestation statement came back that was not asked for.")
    Attestation.for_type(fmt)().verify(statement.att_stmt, statement.auth_data, client_data_hash)


def _check_backup_flags(auth_data: AuthenticatorData) -> None:
    if auth_data.is_backed_up() and not auth_data.is_backup_eligible():
        raise ValueError("A passkey that cannot be backed up says it is.")


def encode_public_key(credential: AttestedCredentialData) -> str:
    return to_base64url(cbor.encode(credential.public_key))
