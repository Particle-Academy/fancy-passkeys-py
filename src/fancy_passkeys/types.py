"""The records that move between your app, the stores and the server."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .encoding import from_base64url, is_text
from .errors import ConfigurationError

# WebAuthn's limit. A browser refuses to create a passkey for a longer handle.
MAX_USER_HANDLE_BYTES = 64


class CeremonyType(StrEnum):
    REGISTRATION = "registration"
    AUTHENTICATION = "authentication"


def check_user_handle(handle: object) -> str:
    """The handle, or ConfigurationError: handles come from your app, never a request."""
    try:
        raw = from_base64url(handle)
    except ValueError as error:
        raise ConfigurationError("A user handle must be a non-empty, unpadded base64url string.") from error
    if len(raw) > MAX_USER_HANDLE_BYTES:
        raise ConfigurationError(f"A user handle holds at most {MAX_USER_HANDLE_BYTES} bytes.")
    assert isinstance(handle, str)
    return handle


@dataclass(frozen=True, slots=True)
class PasskeyUser:
    """The account a passkey is for.

    `handle` is 32 random bytes as base64url, made once per user and kept. Every
    authenticator stores a copy, so never use a primary key or an email address.
    """

    handle: str
    name: str
    display_name: str = ""

    def __post_init__(self) -> None:
        check_user_handle(self.handle)
        if not is_text(self.name) or not self.name.strip():
            raise ConfigurationError("A user name is required.")
        if not is_text(self.display_name):
            raise ConfigurationError("A display name must be text.")


@dataclass(frozen=True, slots=True)
class ChallengeRecord:
    """One challenge in flight, stored under an opaque handle and never under itself."""

    challenge: str
    type: CeremonyType
    # The account it was issued for, or None when the authenticator says who it is.
    user_handle: str | None
    # A digest of the browser session it was issued to.
    session: str
    # Epoch milliseconds.
    expires_at: int


@dataclass(frozen=True, slots=True)
class StoredCredential:
    """One passkey. Everything binary is base64url text, as in the PHP and Node packages."""

    id: str
    public_key: str
    user_handle: str
    sign_count: int = 0
    transports: tuple[str, ...] = ()
    aaguid: str = "00000000-0000-0000-0000-000000000000"
    backed_up: bool = False
    # None when an import did not know: then it is not compared at sign-in.
    backup_eligible: bool | None = None
    uv_initialized: bool = False
    # Stored, never trusted.
    attestation_format: str = "none"
    name: str | None = None
    created_at: str = ""
    last_used_at: str | None = None
    # When a sign count went backwards, which may mean the passkey was copied.
    cloned_at: str | None = None

    def to_summary(self) -> dict[str, Any]:
        """What a client may see. No public key, no sign count, no user handle."""
        return {
            "id": self.id,
            "name": self.name,
            "createdAt": self.created_at,
            "lastUsedAt": self.last_used_at,
            "transports": list(self.transports),
            "backedUp": self.backed_up,
            "aaguid": self.aaguid,
            "clonedAt": self.cloned_at,
        }


@dataclass(frozen=True, slots=True)
class CeremonyOptions:
    """Send both to the browser. It sends `state` back with its answer."""

    state: str
    public_key: dict[str, Any] = field(repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {"state": self.state, "publicKey": self.public_key}
