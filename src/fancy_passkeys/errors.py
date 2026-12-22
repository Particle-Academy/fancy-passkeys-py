"""What a client may be told, and what is only for your logs."""

from __future__ import annotations

from enum import StrEnum
from typing import Any


class ConfigurationError(ValueError):
    """The host set something up wrong. Never a client's fault, so never a 4xx:
    let it reach your error handler.
    """


class PasskeyErrorCode(StrEnum):
    """The closed set of codes the Fancy passkey backends share."""

    CHALLENGE_EXPIRED = "challenge_expired"
    CHALLENGE_NOT_FOUND = "challenge_not_found"
    CHALLENGE_TYPE_MISMATCH = "challenge_type_mismatch"
    ORIGIN_NOT_ALLOWED = "origin_not_allowed"
    RP_ID_MISMATCH = "rp_id_mismatch"
    UNKNOWN_CREDENTIAL = "unknown_credential"
    CREDENTIAL_ALREADY_REGISTERED = "credential_already_registered"
    COUNTER_REGRESSED = "counter_regressed"
    USER_VERIFICATION_REQUIRED = "user_verification_required"
    USER_HANDLE_MISMATCH = "user_handle_mismatch"
    VERIFICATION_FAILED = "verification_failed"
    INVALID_RESPONSE = "invalid_response"
    NOT_SUPPORTED = "not_supported"


# code -> (HTTP status, message). Everything is a 4xx: a refused sign-in is not a
# server error.
_ANSWERS: dict[PasskeyErrorCode, tuple[int, str]] = {
    PasskeyErrorCode.CHALLENGE_EXPIRED: (400, "That sign-in request expired. Please try again."),
    PasskeyErrorCode.CHALLENGE_NOT_FOUND: (400, "That sign-in request is no longer valid. Please try again."),
    PasskeyErrorCode.CHALLENGE_TYPE_MISMATCH: (400, "That sign-in request is no longer valid. Please try again."),
    PasskeyErrorCode.ORIGIN_NOT_ALLOWED: (400, "This site is not allowed to complete that request."),
    PasskeyErrorCode.RP_ID_MISMATCH: (400, "This site is not allowed to complete that request."),
    PasskeyErrorCode.UNKNOWN_CREDENTIAL: (401, "That passkey could not be verified."),
    PasskeyErrorCode.CREDENTIAL_ALREADY_REGISTERED: (409, "That passkey is already registered."),
    PasskeyErrorCode.COUNTER_REGRESSED: (401, "That passkey could not be verified. It may have been copied."),
    PasskeyErrorCode.USER_VERIFICATION_REQUIRED: (401, "This passkey requires a biometric or PIN check."),
    PasskeyErrorCode.USER_HANDLE_MISMATCH: (401, "That passkey does not belong to this account."),
    PasskeyErrorCode.VERIFICATION_FAILED: (401, "That passkey could not be verified."),
    PasskeyErrorCode.INVALID_RESPONSE: (400, "The passkey response was malformed."),
    PasskeyErrorCode.NOT_SUPPORTED: (400, "Passkeys are not supported here."),
}

# Each of these says something about a passkey the server holds, so a stranger is
# told only that verification failed.
_REDACTED = frozenset(
    {
        PasskeyErrorCode.UNKNOWN_CREDENTIAL,
        PasskeyErrorCode.USER_HANDLE_MISMATCH,
        PasskeyErrorCode.COUNTER_REGRESSED,
    }
)


class PasskeyError(Exception):
    """A refusal a client may be told about.

    `code` is exact and for your logs. Send `to_dict()` with `http_status`: those are
    redacted. The library's own error, when there is one, is `__cause__`.
    """

    def __init__(self, code: PasskeyErrorCode | str, message: str | None = None) -> None:
        self.code = PasskeyErrorCode(code)
        self._message = message
        super().__init__(message or _ANSWERS[self.code][1])

    @property
    def wire_code(self) -> PasskeyErrorCode:
        """The code a client may see."""
        return PasskeyErrorCode.VERIFICATION_FAILED if self.code in _REDACTED else self.code

    @property
    def http_status(self) -> int:
        return _ANSWERS[self.wire_code][0]

    def to_dict(self) -> dict[str, Any]:
        """The response body: `{"error": {"code", "message"}}`."""
        wire = self.wire_code
        message = self._message if self._message is not None and wire is self.code else _ANSWERS[wire][1]
        return {"error": {"code": wire.value, "message": message}}


class LastPasskeyError(PasskeyError):
    """Removing this passkey would leave the account with none."""

    def __init__(self) -> None:
        super().__init__(PasskeyErrorCode.NOT_SUPPORTED, "That is the last passkey on this account.")
