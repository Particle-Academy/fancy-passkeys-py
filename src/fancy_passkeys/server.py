"""Both passkey ceremonies and passkey management, with no web framework."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from .ceremony import Verifier, encode_public_key, parse_assertion, parse_registration
from .certificates import IssuedLoginCertificate, LoginCertificates, issue_login_certificate
from .encoding import is_text, to_base64url
from .errors import ConfigurationError, LastPasskeyError, PasskeyError, PasskeyErrorCode
from .policy import PasskeyPolicy, counter_regressed
from .relying_party import RelyingParty
from .stores import ChallengeStore, Clock, CredentialStore, DeleteOutcome, system_clock
from .types import (
    CeremonyOptions,
    CeremonyType,
    ChallengeRecord,
    PasskeyUser,
    StoredCredential,
    check_user_handle,
)

MAX_NAME = 255
_RANDOM_BYTES = 32
_NONCE_BYTES = 16
# How often a sign-in starts over because another one moved the sign count.
_ATTEMPTS = 5


@dataclass(frozen=True, slots=True)
class RegistrationResult:
    credential: StoredCredential
    certificate: IssuedLoginCertificate | None = None


@dataclass(frozen=True, slots=True)
class AuthenticationResult:
    """Sign in the account that holds `user_handle`."""

    credential: StoredCredential
    # Whether THIS sign-in checked a biometric or PIN, for your second-factor policy.
    user_verified: bool
    certificate: IssuedLoginCertificate | None = None

    @property
    def user_handle(self) -> str:
        return self.credential.user_handle


class PasskeyServer:
    """Make one per app.

    `session` in every ceremony call is text that identifies the caller's browser session
    and is the same for start and finish. Only a digest of it is stored.

    `list_credentials_for_username` lists the account's passkeys when somebody types a name.
    THIS TELLS ANYBODY WHETHER THAT NAME HAS PASSKEYS, and how many. Turn it on only if your
    users have passkeys a browser cannot find without the list, which older security keys make.
    """

    def __init__(
        self,
        relying_party: RelyingParty,
        *,
        challenges: ChallengeStore,
        credentials: CredentialStore,
        policy: PasskeyPolicy | None = None,
        list_credentials_for_username: bool = False,
        certificates: LoginCertificates | None = None,
        now: Clock = system_clock,
        random_bytes: Callable[[int], bytes] = secrets.token_bytes,
    ) -> None:
        # The text "false" would otherwise turn it on.
        if not isinstance(list_credentials_for_username, bool):
            raise ConfigurationError("list_credentials_for_username must be True or False.")
        self.relying_party = relying_party
        self.policy = policy or PasskeyPolicy()
        self._challenges = challenges
        self._credentials = credentials
        self._list_for_username = list_credentials_for_username
        self._certificates = certificates
        self._now = now
        self._random_bytes = random_bytes
        self._verifier = Verifier(relying_party.id, relying_party.name, self.policy)

    # Registration

    def start_registration(self, user: PasskeyUser, *, session: str) -> CeremonyOptions:
        """For somebody who is already signed in."""
        existing = self._credentials.find_by_user_handle(user.handle)
        challenge = self._random()
        state = self._issue(CeremonyType.REGISTRATION, challenge, user.handle, session)
        policy = self.policy
        return CeremonyOptions(
            state,
            {
                "challenge": challenge,
                "rp": {"name": self.relying_party.name, "id": self.relying_party.id},
                "user": {"id": user.handle, "name": user.name, "displayName": user.display_name or user.name},
                "pubKeyCredParams": [{"alg": alg, "type": "public-key"} for alg in policy.algorithms],
                "timeout": policy.timeout_ms,
                "attestation": policy.attestation,
                "excludeCredentials": _descriptors(existing),
                "authenticatorSelection": {
                    "residentKey": policy.resident_key,
                    "userVerification": policy.user_verification,
                    "requireResidentKey": policy.resident_key == "required",
                },
                "extensions": {"credProps": True},
                "hints": [],
            },
        )

    def finish_registration(
        self,
        state: str,
        response: object,
        *,
        user_handle: str,
        session: str,
        name: str | None = None,
        certificate_claims: Mapping[str, Any] | None = None,
    ) -> RegistrationResult:
        """Verify and store. `user_handle` is the account signed in NOW: a passkey never
        goes to anyone but the person who started.
        """
        check_user_handle(user_handle)
        # Consumed before anything is read, so a second try finds nothing.
        record = self._redeem(state, CeremonyType.REGISTRATION, session)
        if record.user_handle != user_handle:
            raise PasskeyError(PasskeyErrorCode.USER_HANDLE_MISMATCH)
        label = clean_name(name)
        parsed = parse_registration(response)
        origins = self._check_origin(parsed.origin)
        if self._credentials.find_by_id(parsed.credential_id) is not None:
            raise PasskeyError(PasskeyErrorCode.CREDENTIAL_ALREADY_REGISTERED)
        created = self._verifier.registration(parsed, record.challenge, origins)
        flags = parsed.attestation.auth_data
        credential = StoredCredential(
            id=parsed.credential_id,
            public_key=encode_public_key(created),
            user_handle=user_handle,
            sign_count=flags.counter,
            transports=parsed.transports,
            aaguid=str(created.aaguid),
            backed_up=flags.is_backed_up(),
            backup_eligible=flags.is_backup_eligible(),
            uv_initialized=flags.is_user_verified(),
            attestation_format=parsed.attestation.fmt,
            name=label,
            created_at=self._timestamp(),
        )
        # The store refuses a taken id again. The check above can race; its index cannot.
        self._credentials.save(credential)
        return RegistrationResult(
            credential, self._certificate(CeremonyType.REGISTRATION, credential, certificate_claims)
        )

    # Sign-in

    def start_authentication(self, *, session: str) -> CeremonyOptions:
        """The usual flow: no username, and the browser offers the passkeys it has."""
        return self._start_authentication(None, [], session)

    def start_authentication_for(self, user_handle: str | None, *, session: str) -> CeremonyOptions:
        """Sign-in by a typed name. Pass None when you do not know the name.

        Every name gets the same answer, which lists no passkeys unless the server was told
        to. Only that account can finish. For an unknown name nobody can: it is bound to a
        handle no account has.
        """
        bound = self._random() if user_handle is None else check_user_handle(user_handle)
        listed = user_handle is not None and self._list_for_username
        allowed = _descriptors(self._credentials.find_by_user_handle(bound)) if listed else []
        return self._start_authentication(bound, allowed, session)

    def finish_authentication(
        self,
        state: str,
        response: object,
        *,
        session: str,
        certificate_claims: Mapping[str, Any] | None = None,
    ) -> AuthenticationResult:
        record = self._redeem(state, CeremonyType.AUTHENTICATION, session)
        parsed = parse_assertion(response)
        # Before the lookup, so the answer says nothing about which passkeys exist.
        origins = self._check_origin(parsed.origin)
        stored = self._credentials.find_by_id(parsed.credential_id)
        failure: PasskeyError | None = None
        try:
            # Also without a stored passkey, for the time it takes.
            self._verifier.assertion(parsed, record.challenge, origins, stored)
        except PasskeyError as error:
            failure = error
        if stored is None:
            raise PasskeyError(PasskeyErrorCode.UNKNOWN_CREDENTIAL) from failure
        # Without a username the authenticator must say whose passkey this is.
        claimed = parsed.user_handle if record.user_handle is None else record.user_handle
        if claimed != stored.user_handle or parsed.user_handle not in (None, stored.user_handle):
            raise PasskeyError(PasskeyErrorCode.USER_HANDLE_MISMATCH) from failure
        if failure is not None:
            raise failure
        credential = self._advance(stored, parsed.auth_data.counter)
        return AuthenticationResult(
            credential,
            parsed.auth_data.is_user_verified(),
            self._certificate(CeremonyType.AUTHENTICATION, credential, certificate_claims),
        )

    # Management

    def list_passkeys(self, user_handle: str) -> list[StoredCredential]:
        return list(self._credentials.find_by_user_handle(check_user_handle(user_handle)))

    def rename_passkey(self, user_handle: str, credential_id: str, name: str | None) -> StoredCredential:
        label = clean_name(name)
        if self._credentials.rename(credential_id, check_user_handle(user_handle), label):
            renamed = self._credentials.find_by_id(credential_id)
            if renamed is not None:
                return renamed
        raise PasskeyError(PasskeyErrorCode.UNKNOWN_CREDENTIAL)

    def delete_passkey(self, user_handle: str, credential_id: str, *, allow_last: bool = False) -> None:
        """Raises `LastPasskeyError` rather than remove an account's only passkey, unless
        `allow_last` says the person has another way in or accepted losing this one.
        """
        outcome = self._credentials.delete(
            credential_id, check_user_handle(user_handle), keep_last=allow_last is not True
        )
        if outcome is DeleteOutcome.LAST:
            raise LastPasskeyError
        if outcome is not DeleteOutcome.DELETED:
            raise PasskeyError(PasskeyErrorCode.UNKNOWN_CREDENTIAL)

    # Internals

    def _start_authentication(
        self, user_handle: str | None, allowed: list[dict[str, Any]], session: str
    ) -> CeremonyOptions:
        challenge = self._random()
        state = self._issue(CeremonyType.AUTHENTICATION, challenge, user_handle, session)
        return CeremonyOptions(
            state,
            {
                "rpId": self.relying_party.id,
                "challenge": challenge,
                "allowCredentials": allowed,
                "timeout": self.policy.timeout_ms,
                "userVerification": self.policy.user_verification,
            },
        )

    def _issue(self, ceremony: CeremonyType, challenge: str, user_handle: str | None, session: str) -> str:
        state = self._random()
        expires_at = self._now() + self.policy.challenge_ttl_seconds * 1000
        record = ChallengeRecord(challenge, ceremony, user_handle, _session_digest(session), expires_at)
        self._challenges.put(state, record)
        return state

    def _redeem(self, state: str, ceremony: CeremonyType, session: str) -> ChallengeRecord:
        digest = _session_digest(session)
        if not is_text(state) or not 0 < len(state) <= 128:
            raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE)
        record = self._challenges.pull(state)
        if record is None:
            raise PasskeyError(PasskeyErrorCode.CHALLENGE_NOT_FOUND)
        if not isinstance(record, ChallengeRecord):
            raise TypeError(
                "ChallengeStore.pull must return a ChallengeRecord or None. Async stores are not supported."
            )
        if not hmac.compare_digest(record.session, digest):
            raise PasskeyError(PasskeyErrorCode.CHALLENGE_NOT_FOUND)
        # Checked here whatever the store does: its clock is not ours.
        if self._now() >= record.expires_at:
            raise PasskeyError(PasskeyErrorCode.CHALLENGE_EXPIRED)
        if record.type is not ceremony:
            raise PasskeyError(PasskeyErrorCode.CHALLENGE_TYPE_MISMATCH)
        return record

    def _check_origin(self, origin: str) -> tuple[str, ...]:
        origins = self.relying_party.origins()
        if origin not in origins:
            raise PasskeyError(PasskeyErrorCode.ORIGIN_NOT_ALLOWED)
        return origins

    def _advance(self, stored: StoredCredential, sign_count: int) -> StoredCredential:
        """Apply the counter policy and store the new count, also when it is 0."""
        for _ in range(_ATTEMPTS):
            at = self._timestamp()
            if counter_regressed(stored.sign_count, sign_count) and self.policy.counter_policy != "ignore":
                # Recorded even when refused: the real device's next sign-in would hide it.
                self._credentials.flag_cloned(stored.id, at)
                if self.policy.counter_policy == "reject":
                    raise PasskeyError(PasskeyErrorCode.COUNTER_REGRESSED)
                stored = replace(stored, cloned_at=at)
            if self._credentials.record_sign_in(
                stored.id, expected_count=stored.sign_count, sign_count=sign_count, used_at=at
            ):
                return replace(stored, sign_count=sign_count, last_used_at=at)
            # Somebody else signed in with it, or it was deleted, since we read it.
            fresh = self._credentials.find_by_id(stored.id)
            if fresh is None or (fresh.user_handle, fresh.public_key) != (stored.user_handle, stored.public_key):
                raise PasskeyError(PasskeyErrorCode.UNKNOWN_CREDENTIAL)
            stored = fresh
        raise PasskeyError(PasskeyErrorCode.VERIFICATION_FAILED)

    def _certificate(
        self, ceremony: CeremonyType, credential: StoredCredential, claims: Mapping[str, Any] | None
    ) -> IssuedLoginCertificate | None:
        options = self._certificates
        if options is None or ceremony not in options.ceremonies:
            return None
        subject = {
            "ceremony": ceremony.value,
            "rpId": self.relying_party.id,
            "credentialId": credential.id,
            "userHandle": credential.user_handle,
        }
        defaults = {} if options.claims is None else options.claims(subject)
        issued = issue_login_certificate(
            ceremony=ceremony,
            issued_at=self._timestamp(),
            nonce=self._random(_NONCE_BYTES),
            rp_id=self.relying_party.id,
            credential_id=credential.id,
            user_handle=credential.user_handle,
            claims={**defaults, **(claims or {})},
        )
        if options.deliver is not None:
            options.deliver(issued)
        return issued

    def _random(self, size: int = _RANDOM_BYTES) -> str:
        raw = self._random_bytes(size)
        if not isinstance(raw, bytes) or len(raw) != size:
            raise ConfigurationError(f"random_bytes({size}) must return {size} bytes.")
        return to_base64url(raw)

    def _timestamp(self) -> str:
        seconds, milliseconds = divmod(self._now(), 1000)
        return f"{datetime.fromtimestamp(seconds, UTC):%Y-%m-%dT%H:%M:%S}.{milliseconds:03d}Z"


def clean_name(name: object) -> str | None:
    """A passkey's label: trimmed, at most 255 characters, None when empty."""
    if name is None:
        return None
    if not isinstance(name, str) or not is_text(name) or len(name) > MAX_NAME:
        raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE)
    return name.strip() or None


def _descriptors(credentials: Iterable[StoredCredential]) -> list[dict[str, Any]]:
    return [
        {"id": credential.id, "transports": list(credential.transports), "type": "public-key"}
        for credential in credentials
    ]


def _session_digest(session: object) -> str:
    if not isinstance(session, str) or not session:
        raise ConfigurationError("session must be non-empty text that identifies the caller's browser session.")
    return hashlib.sha256(b"fancy-passkeys session\0" + session.encode("utf-8", "surrogatepass")).hexdigest()
