"""A software authenticator and a server around it. The keys, COSE and CBOR are those
python-fido2 and `cryptography` already bring; nothing here is in the package.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from fido2.cose import ES256, ES384, ES512, PS256, RS256, CoseKey, EdDSA
from fido2.utils import sha256
from fido2.webauthn import AttestationObject, AttestedCredentialData, AuthenticatorData

from fancy_passkeys import (
    MemoryChallengeStore,
    MemoryCredentialStore,
    PasskeyError,
    PasskeyServer,
    PasskeyUser,
    RelyingParty,
    to_base64url,
)

FIXTURES = Path(__file__).parent / "fixtures"
RP_ID = "example.com"
ORIGIN = "https://example.com"
SESSION = "browser-one"
ALICE = PasskeyUser(to_base64url(b"alice-handle-32-bytes-long-xxxxx"), "alice@example.com", "Alice")
BOB = PasskeyUser(to_base64url(b"bob-handle-32-bytes-long-xxxxxxx"), "bob@example.com", "Bob")
FLAG = AuthenticatorData.FLAG
ZERO_AAGUID = bytes(16)
CURVES: dict[int, Any] = {
    -7: (ec.SECP256R1(), hashes.SHA256(), ES256),
    -35: (ec.SECP384R1(), hashes.SHA384(), ES384),
    -36: (ec.SECP521R1(), hashes.SHA512(), ES512),
}


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeClock:
    def __init__(self, at: int = 1_800_000_000_000) -> None:
        self.at = at

    def __call__(self) -> int:
        return self.at


class Authenticator:
    """One passkey on one device. Every part of what it sends can be bent."""

    def __init__(self, algorithm: int = -7, credential_id: bytes = b"software-credential-0001") -> None:
        self.credential_id = credential_id
        self.count = 0
        self.cose: CoseKey
        self._private: Any
        if algorithm in CURVES:
            curve, self._hash, kind = CURVES[algorithm]
            self._private = ec.generate_private_key(curve)
        elif algorithm == -8:
            self._private, kind = ed25519.Ed25519PrivateKey.generate(), EdDSA
        else:
            self._private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            kind = PS256 if algorithm == -37 else RS256
        self.cose = kind.from_cryptography_key(self._private.public_key())

    @property
    def id(self) -> str:
        return to_base64url(self.credential_id)

    def sign(self, message: bytes) -> bytes:
        signature: bytes
        if isinstance(self.cose, EdDSA):
            signature = self._private.sign(message)
        elif isinstance(self.cose, PS256):
            pss = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.DIGEST_LENGTH)
            signature = self._private.sign(message, pss, hashes.SHA256())
        elif isinstance(self.cose, RS256):
            signature = self._private.sign(message, padding.PKCS1v15(), hashes.SHA256())
        else:
            signature = self._private.sign(message, ec.ECDSA(self._hash))
        return signature

    def register(
        self,
        options: dict[str, Any],
        *,
        flags: int = FLAG.UP | FLAG.UV,
        rp_id: str = RP_ID,
        count: int = 0,
        transports: Any = ("internal",),
        cose: CoseKey | None = None,
        attested_id: bytes | None = None,
        statement: Callable[[bytes, bytes], tuple[str, dict[str, Any]]] | None = None,
        **client: Any,
    ) -> dict[str, Any]:
        data = client_data("webauthn.create", options["challenge"], **client)
        attested = AttestedCredentialData.create(ZERO_AAGUID, attested_id or self.credential_id, cose or self.cose)
        auth_data = AuthenticatorData.create(sha256(rp_id.encode()), FLAG(flags | FLAG.AT), count, attested)
        fmt, body = statement(auth_data, sha256(data)) if statement else ("none", {})
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {"credProps": {"rk": True}},
            "response": {
                "clientDataJSON": to_base64url(data),
                "attestationObject": to_base64url(AttestationObject.create(fmt, auth_data, body)),
                "transports": list(transports) if isinstance(transports, tuple) else transports,
            },
        }

    def respond(
        self,
        options: dict[str, Any],
        user_handle: str | None = ALICE.handle,
        *,
        flags: int = FLAG.UP | FLAG.UV,
        rp_id: str = RP_ID,
        count: int | None = None,
        signature: bytes | None = None,
        **client: Any,
    ) -> dict[str, Any]:
        if count is None:
            self.count += 1
            count = self.count
        data = client_data("webauthn.get", options["challenge"], **client)
        auth_data = AuthenticatorData.create(sha256(rp_id.encode()), FLAG(flags), count)
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": to_base64url(data),
                "authenticatorData": to_base64url(auth_data),
                "signature": to_base64url(signature or self.sign(auth_data + sha256(data))),
                "userHandle": user_handle,
            },
        }


def client_data(type_: str, challenge_: str, *, origin: Any = ORIGIN, **extra: Any) -> bytes:
    values = {"type": type_, "challenge": challenge_, "origin": origin, "crossOrigin": False, **extra}
    return json.dumps(values, separators=(",", ":")).encode()


class World:
    """A server on stores of your choice, with a clock you move."""

    def __init__(self, *, challenges: Any = None, credentials: Any = None, **options: Any) -> None:
        self.clock = FakeClock()
        self.challenges = MemoryChallengeStore(now=self.clock) if challenges is None else challenges
        self.credentials = MemoryCredentialStore() if credentials is None else credentials
        self.server = PasskeyServer(
            options.pop("relying_party", None) or RelyingParty(RP_ID, "Example App", [ORIGIN]),
            challenges=self.challenges,
            credentials=self.credentials,
            now=self.clock,
            **options,
        )

    def enrol(self, device: Authenticator, user: PasskeyUser = ALICE, **bend: Any) -> Any:
        started = self.server.start_registration(user, session=SESSION)
        response = device.register(started.public_key, **bend)
        return self.server.finish_registration(started.state, response, user_handle=user.handle, session=SESSION)

    def sign_in(self, device: Authenticator, user_handle: str | None = ALICE.handle, **bend: Any) -> Any:
        started = self.server.start_authentication(session=SESSION)
        response = device.respond(started.public_key, user_handle, **bend)
        return self.server.finish_authentication(started.state, response, session=SESSION)


def refused(run: Callable[[], object]) -> str:
    """The exact code of the refusal."""
    try:
        run()
    except PasskeyError as error:
        return error.code.value
    raise AssertionError("It was allowed.")
