"""The HTTP contract as plain functions: a request and a body in, a status and a body out.
Call them from FastAPI, Starlette, Flask, Django or anything else.
"""

from __future__ import annotations

import inspect
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, NoReturn

from .encoding import is_text
from .errors import ConfigurationError, PasskeyError, PasskeyErrorCode
from .server import AuthenticationResult, PasskeyServer
from .types import PasskeyUser

logger = logging.getLogger("fancy_passkeys")

MAX_BODY = 65_536
MAX_EMAIL = 255


@dataclass(frozen=True, slots=True)
class PasskeyResponse:
    status: int
    body: dict[str, Any]
    # Challenges and passkey lists do not belong in any cache.
    headers: dict[str, str] = field(default_factory=lambda: {"Cache-Control": "no-store"})


class PasskeyHandlers:
    """Your request type is never looked at; it goes to your hooks as it is.

    A hook you leave out refuses what depends on it, and says so in the
    `fancy_passkeys` log. Hooks are ordinary functions; an async one raises here.

    - `session(request)`: text that identifies the browser session, before and after
      sign-in starts. Needed by both ceremonies.
    - `current_user(request)`: the signed-in `PasskeyUser`, or None.
    - `on_authenticated(result, request)`: sign in the account that has `result.user_handle`
      and return its public fields as a dict. Return None when the account is gone or blocked: that refuses.
    - `resolve_user_by_email(email, request)`: the `PasskeyUser`, or None. Only for
      sign-in by email. Every email is answered alike.
    - `certificate_claims(request)`: claims for login certificates.
    """

    def __init__(
        self,
        server: PasskeyServer,
        *,
        session: Callable[[Any], str | None] | None = None,
        current_user: Callable[[Any], PasskeyUser | None] | None = None,
        on_authenticated: Callable[[AuthenticationResult, Any], Mapping[str, Any] | None] | None = None,
        resolve_user_by_email: Callable[[str, Any], PasskeyUser | None] | None = None,
        certificate_claims: Callable[[Any], Mapping[str, Any]] | None = None,
    ) -> None:
        hooks = {
            "session": session,
            "current_user": current_user,
            "on_authenticated": on_authenticated,
            "resolve_user_by_email": resolve_user_by_email,
            "certificate_claims": certificate_claims,
        }
        for name, hook in hooks.items():
            if hook is None:
                continue
            if not callable(hook):
                raise ConfigurationError(f"{name} must be a function.")
            if inspect.iscoroutinefunction(hook):
                raise ConfigurationError(f"{name} is async. Use an ordinary function and run the handler in a thread.")
        self._server = server
        self._session = session
        self._current_user = current_user
        self._on_authenticated = on_authenticated
        self._resolve_user_by_email = resolve_user_by_email
        self._certificate_claims = certificate_claims

    # The four routes `@particle-academy/fancy-passkeys-ui` calls

    def register_options(self, request: Any, body: object = None) -> PasskeyResponse:
        """POST {prefix}/register/options"""

        def run() -> PasskeyResponse:
            user = self._user(request)
            options = self._server.start_registration(user, session=self._session_of(request))
            return PasskeyResponse(200, options.to_dict())

        return _answer(run)

    def register(self, request: Any, body: object) -> PasskeyResponse:
        """POST {prefix}/register"""

        def run() -> PasskeyResponse:
            user = self._user(request)
            session = self._session_of(request)
            data = read_body(body)
            result = self._server.finish_registration(
                _text(data, "state"),
                data.get("response"),
                user_handle=user.handle,
                session=session,
                name=data.get("name"),
                certificate_claims=self._claims(request),
            )
            return PasskeyResponse(201, {"credential": result.credential.to_summary()})

        return _answer(run)

    def login_options(self, request: Any, body: object = None) -> PasskeyResponse:
        """POST {prefix}/login/options"""

        def run() -> PasskeyResponse:
            if self._on_authenticated is None:
                _unbound("on_authenticated")
            session = self._session_of(request)
            email = read_body(body).get("email")
            if email is not None and (not isinstance(email, str) or not is_text(email) or len(email) > MAX_EMAIL):
                raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE)
            if self._resolve_user_by_email is None or email is None or not email.strip():
                return PasskeyResponse(200, self._server.start_authentication(session=session).to_dict())
            user = _checked_user("resolve_user_by_email", self._resolve_user_by_email(email.strip(), request))
            handle = None if user is None else user.handle
            options = self._server.start_authentication_for(handle, session=session)
            return PasskeyResponse(200, options.to_dict())

        return _answer(run)

    def login(self, request: Any, body: object) -> PasskeyResponse:
        """POST {prefix}/login"""

        def run() -> PasskeyResponse:
            if self._on_authenticated is None:
                _unbound("on_authenticated")
            session = self._session_of(request)
            data = read_body(body)
            result = self._server.finish_authentication(
                _text(data, "state"),
                data.get("response"),
                session=session,
                certificate_claims=self._claims(request),
            )
            user = self._on_authenticated(result, request)
            if user is None:
                raise PasskeyError(PasskeyErrorCode.UNKNOWN_CREDENTIAL)
            if not isinstance(user, Mapping):
                raise TypeError("on_authenticated must return a dict, or None to refuse.")
            return PasskeyResponse(200, {"user": dict(user), "credential": result.credential.to_summary()})

        return _answer(run)

    # Management. The other backends leave these three to the app.

    def list_passkeys(self, request: Any, body: object = None) -> PasskeyResponse:
        """`{"passkeys": [...]}`"""

        def run() -> PasskeyResponse:
            passkeys = self._server.list_passkeys(self._user(request).handle)
            return PasskeyResponse(200, {"passkeys": [passkey.to_summary() for passkey in passkeys]})

        return _answer(run)

    def rename_passkey(self, request: Any, body: object) -> PasskeyResponse:
        """Body `{"id", "name"}`; answers `{"credential": {...}}`."""

        def run() -> PasskeyResponse:
            user = self._user(request)
            data = read_body(body)
            renamed = self._server.rename_passkey(user.handle, _text(data, "id"), data.get("name"))
            return PasskeyResponse(200, {"credential": renamed.to_summary()})

        return _answer(run)

    def delete_passkey(self, request: Any, body: object) -> PasskeyResponse:
        """Body `{"id", "allowLast"?}`; answers `{"deleted": id}`. Without `allowLast: true`
        the last passkey is refused with `not_supported`.
        """

        def run() -> PasskeyResponse:
            user = self._user(request)
            data = read_body(body)
            credential_id = _text(data, "id")
            self._server.delete_passkey(user.handle, credential_id, allow_last=data.get("allowLast") is True)
            return PasskeyResponse(200, {"deleted": credential_id})

        return _answer(run)

    # Internals

    def _user(self, request: Any) -> PasskeyUser:
        if self._current_user is None:
            _unbound("current_user")
        user = _checked_user("current_user", self._current_user(request))
        if user is None:
            raise _UnauthenticatedError
        return user

    def _session_of(self, request: Any) -> str:
        if self._session is None:
            _unbound("session")
        session = self._session(request)
        if session is None or session == "":
            logger.warning("fancy-passkeys: `session` returned nothing, so the ceremony was refused.")
            raise PasskeyError(PasskeyErrorCode.NOT_SUPPORTED)
        if not isinstance(session, str):
            raise TypeError("session must return text.")
        return session

    def _claims(self, request: Any) -> Mapping[str, Any] | None:
        return None if self._certificate_claims is None else self._certificate_claims(request)


class _UnauthenticatedError(PasskeyError):
    """The closed set has no code for this. The Node package answers the same way."""

    def __init__(self) -> None:
        super().__init__(PasskeyErrorCode.NOT_SUPPORTED, "Passkey management requires an authenticated user.")

    @property
    def http_status(self) -> int:
        return 401


def read_body(body: object) -> Mapping[str, Any]:
    """A JSON object from bytes, text or an already parsed dict. Nothing is `{}`. Raw
    bodies over 64 KB are refused unread; limit what your server accepts as well.
    """
    if body is None or body == b"" or body == "":
        return {}
    if isinstance(body, (bytes, bytearray, str)):
        if len(body) > MAX_BODY:
            raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE)
        try:
            body = json.loads(body)
        except (ValueError, RecursionError) as error:
            raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE) from error
        if body is None:
            return {}
    if not isinstance(body, Mapping):
        raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE)
    return body


def _text(data: Mapping[str, Any], name: str) -> str:
    value = data.get(name)
    # A credential id is the longest of these.
    if not isinstance(value, str) or not is_text(value) or not 0 < len(value) <= 1364:
        raise PasskeyError(PasskeyErrorCode.INVALID_RESPONSE)
    return value


def _checked_user(hook: str, user: object) -> PasskeyUser | None:
    if user is not None and not isinstance(user, PasskeyUser):
        raise TypeError(f"{hook} must return a PasskeyUser or None, not {type(user).__name__}.")
    return user


def _unbound(hook: str) -> NoReturn:
    logger.warning("fancy-passkeys: `%s` is not set, so the request was refused.", hook)
    raise PasskeyError(PasskeyErrorCode.NOT_SUPPORTED)


def _answer(run: Callable[[], PasskeyResponse]) -> PasskeyResponse:
    """Refusals become responses. Anything else is your app's 500 and passes through."""
    try:
        return run()
    except PasskeyError as error:
        return PasskeyResponse(error.http_status, error.to_dict())
