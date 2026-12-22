"""Passkey (WebAuthn) registration, sign-in and management for any Python web framework.

The Python twin of `particle-academy/fancy-passkeys` (PHP) and
`@particle-academy/fancy-passkeys` (Node). python-fido2 does the verification.
"""

from __future__ import annotations

from .certificates import (
    LOGIN_CERTIFICATE_TOKEN_PREFIX,
    LOGIN_CERTIFICATE_TYPE,
    LOGIN_CERTIFICATE_VERSION,
    IssuedLoginCertificate,
    LoginCertificates,
    is_sensitive_claim_key,
    issue_login_certificate,
    login_certificate_token,
    verify_login_certificate,
)
from .encoding import canonical_json, from_base64url, to_base64url
from .errors import ConfigurationError, LastPasskeyError, PasskeyError, PasskeyErrorCode
from .http import PasskeyHandlers, PasskeyResponse, read_body
from .policy import SUPPORTED_ALGORITHMS, PasskeyPolicy, counter_regressed
from .relying_party import RelyingParty
from .server import AuthenticationResult, PasskeyServer, RegistrationResult
from .sqlite import SqliteChallengeStore, SqliteCredentialStore
from .stores import (
    ChallengeStore,
    CredentialStore,
    DeleteOutcome,
    MemoryChallengeStore,
    MemoryCredentialStore,
)
from .types import CeremonyOptions, CeremonyType, ChallengeRecord, PasskeyUser, StoredCredential

__version__ = "0.1.0"

__all__ = [
    "LOGIN_CERTIFICATE_TOKEN_PREFIX",
    "LOGIN_CERTIFICATE_TYPE",
    "LOGIN_CERTIFICATE_VERSION",
    "SUPPORTED_ALGORITHMS",
    "AuthenticationResult",
    "CeremonyOptions",
    "CeremonyType",
    "ChallengeRecord",
    "ChallengeStore",
    "ConfigurationError",
    "CredentialStore",
    "DeleteOutcome",
    "IssuedLoginCertificate",
    "LastPasskeyError",
    "LoginCertificates",
    "MemoryChallengeStore",
    "MemoryCredentialStore",
    "PasskeyError",
    "PasskeyErrorCode",
    "PasskeyHandlers",
    "PasskeyPolicy",
    "PasskeyResponse",
    "PasskeyServer",
    "PasskeyUser",
    "RegistrationResult",
    "RelyingParty",
    "SqliteChallengeStore",
    "SqliteCredentialStore",
    "StoredCredential",
    "canonical_json",
    "counter_regressed",
    "from_base64url",
    "is_sensitive_claim_key",
    "issue_login_certificate",
    "login_certificate_token",
    "read_body",
    "to_base64url",
    "verify_login_certificate",
]
