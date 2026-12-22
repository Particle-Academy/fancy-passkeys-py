"""Login certificates: an optional record of a ceremony, and a token that is its SHA-256.

For tracing: log the token, keep the certificate, compare them later. A token is a hash
and not a signature, so it never proves who wrote the record or that a session is real.
Certificates and tokens are byte for byte those of the PHP and Node packages.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .encoding import canonical_json, is_text
from .errors import ConfigurationError
from .types import CeremonyType

LOGIN_CERTIFICATE_TYPE = "fancy-passkeys.login-certificate"
LOGIN_CERTIFICATE_VERSION = 1
LOGIN_CERTIFICATE_TOKEN_PREFIX = "fplc_v1_"

_TOKEN = re.compile(r"fplc_v1_[0-9a-f]{64}")
_NONCE = re.compile(r"[A-Za-z0-9_-]+")
# PHP turns an all-digit key into a list index, so the same claims would hash differently.
_KEY = re.compile(r"(?!-?[0-9]+\Z)[\x20-\x7e]*")
_MAX_SAFE_INTEGER = 2**53 - 1

_SENSITIVE_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "privatekey",
    "sessionid",
    "recoverycode",
)
_SENSITIVE_NAMES = frozenset({"otp", "totp", "pin", "pwd", "cvv", "ssn", "session", "auth"})


@dataclass(frozen=True, slots=True)
class IssuedLoginCertificate:
    certificate: dict[str, Any]
    # The exact text that was hashed. Store this one.
    canonical: str
    token: str
    # Claims removed because their name looks like a credential, sorted.
    stripped: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class LoginCertificates:
    """Turns login certificates on. `claims` is called with the ceremony's facts;
    `deliver` gets the result, and if it raises, the call fails.
    """

    ceremonies: Sequence[CeremonyType | str] = (CeremonyType.REGISTRATION, CeremonyType.AUTHENTICATION)
    claims: Callable[[dict[str, str]], Mapping[str, Any]] | None = None
    deliver: Callable[[IssuedLoginCertificate], object] | None = None

    def __post_init__(self) -> None:
        try:
            resolved = tuple(CeremonyType(ceremony) for ceremony in self.ceremonies)
        except ValueError as error:
            raise ConfigurationError("ceremonies may hold registration and authentication.") from error
        object.__setattr__(self, "ceremonies", resolved)


def is_sensitive_claim_key(key: str) -> bool:
    """Whether a claim's name looks like a credential. A backstop, not a guarantee."""
    name = re.sub(r"[^a-z0-9]", "", key.lower())
    return name in _SENSITIVE_NAMES or any(fragment in name for fragment in _SENSITIVE_FRAGMENTS)


def issue_login_certificate(
    *,
    ceremony: CeremonyType | str,
    issued_at: str,
    nonce: str,
    rp_id: str,
    credential_id: str,
    user_handle: str,
    claims: Mapping[str, Any] | None = None,
) -> IssuedLoginCertificate:
    """Raises ValueError for a claim that PHP, Node and Python would not write alike: a
    float, an integer past 2^53-1, a key that is not printable ASCII or is all digits.
    """
    if _NONCE.fullmatch(nonce) is None:
        raise ValueError("nonce must be a non-empty base64url string.")
    if not all((issued_at, rp_id, credential_id, user_handle)):
        raise ValueError("issued_at, rp_id, credential_id and user_handle must not be empty.")
    stripped: list[str] = []
    certificate = {
        "type": LOGIN_CERTIFICATE_TYPE,
        "version": LOGIN_CERTIFICATE_VERSION,
        "ceremony": CeremonyType(ceremony).value,
        "issuedAt": issued_at,
        "nonce": nonce,
        "rpId": rp_id,
        "credentialId": credential_id,
        "userHandle": user_handle,
        "claims": _clean_object({} if claims is None else claims, "claims", stripped),
    }
    canonical = canonical_json(certificate)
    return IssuedLoginCertificate(certificate, canonical, _token(canonical), sorted(stripped))


def login_certificate_token(certificate: Mapping[str, Any] | str) -> str:
    """The token of a certificate, or of its stored JSON. Nothing is stripped."""
    value = json.loads(certificate) if isinstance(certificate, str) else certificate
    return _token(canonical_json(_clean_object(value, "certificate", None)))


def verify_login_certificate(certificate: object, token: object) -> bool:
    """Whether the two belong together. Never raises."""
    if not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
        return False
    try:
        value = json.loads(certificate) if isinstance(certificate, str) else certificate
        if not isinstance(value, Mapping):
            return False
        version = value.get("version")
        if value.get("type") != LOGIN_CERTIFICATE_TYPE or type(version) is not int:
            return False
        if version != LOGIN_CERTIFICATE_VERSION:
            return False
        return hmac.compare_digest(login_certificate_token(value), token)
    except (ValueError, TypeError, RecursionError):
        return False


def _token(canonical: str) -> str:
    return LOGIN_CERTIFICATE_TOKEN_PREFIX + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _clean_object(value: object, path: str, stripped: list[str] | None) -> dict[str, Any]:
    """`stripped` is None when nothing may be removed."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{path} must be an object.")
    out: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str) or _KEY.fullmatch(key) is None:
            raise ValueError(f"The key {key!r} at {path} must be printable ASCII and not all digits.")
        child = f"{path}.{key}"
        if stripped is not None and is_sensitive_claim_key(key):
            stripped.append(child)
            continue
        out[key] = _clean_value(item, child, stripped)
    return out


def _clean_value(value: object, path: str, stripped: list[str] | None) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if not is_text(value):
            raise ValueError(f"The text at {path} is not valid Unicode.")
        return value
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INTEGER:
            raise ValueError(f"The integer at {path} is past 2^53-1; send it as text.")
        return value
    if isinstance(value, (list, tuple)):
        return [_clean_value(item, f"{path}[{index}]", stripped) for index, item in enumerate(value)]
    if isinstance(value, Mapping):
        return _clean_object(value, path, stripped)
    raise ValueError(f"The value at {path} has no agreed JSON form; send floats and dates as text.")
