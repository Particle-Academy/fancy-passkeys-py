"""The HTTP contract, as the browser package reads it."""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from fancy_passkeys import (
    ConfigurationError,
    LoginCertificates,
    PasskeyHandlers,
    PasskeyResponse,
    PasskeyUser,
    read_body,
)
from support import ALICE, BOB, FLAG, SESSION, Authenticator, World, refused


class App:
    """A host whose request is a dict: who is signed in, and the browser session."""

    def __init__(self, world: World | None = None, **hooks: Any) -> None:
        self.world = world or World()
        self.signed_in: list[str] = []
        self.request: dict[str, Any] = {"user": ALICE, "session": SESSION}

        def on_authenticated(result: Any, request: Any) -> dict[str, Any]:
            assert request is self.request
            self.signed_in.append(result.user_handle)
            return {"name": "Alice"}

        bound = {
            "session": lambda request: request["session"],
            "current_user": lambda request: request["user"],
            "on_authenticated": on_authenticated,
            "resolve_user_by_email": lambda email, _: {ALICE.name: ALICE, BOB.name: BOB}.get(email),
        }
        self.handlers = PasskeyHandlers(self.world.server, **{**bound, **hooks})

    def enrol(self, device: Authenticator, name: Any = None) -> PasskeyResponse:
        options = self.handlers.register_options(self.request).body
        body = {"state": options["state"], "response": device.register(options["publicKey"]), "name": name}
        return self.handlers.register(self.request, json.dumps(body).encode())

    def sign_in(self, device: Authenticator, options_body: Any = None, **bend: Any) -> PasskeyResponse:
        options = self.handlers.login_options(self.request, options_body).body
        body = {"state": options["state"], "response": device.respond(options["publicKey"], **bend)}
        return self.handlers.login(self.request, body)


SUMMARY = ["id", "name", "createdAt", "lastUsedAt", "transports", "backedUp", "aaguid", "clonedAt"]


def test_the_whole_way_through() -> None:
    app, device = App(), Authenticator()
    added = app.enrol(device, "Laptop")
    assert added.status == 201
    assert list(added.body) == ["credential"]
    assert list(added.body["credential"]) == SUMMARY
    assert (added.body["credential"]["id"], added.body["credential"]["name"]) == (device.id, "Laptop")
    entered = app.sign_in(device)
    assert entered.status == 200
    assert list(entered.body) == ["user", "credential"]
    assert entered.body["user"] == {"name": "Alice"}
    assert entered.body["credential"]["lastUsedAt"] == "2027-01-15T08:00:00.000Z"
    assert app.signed_in == [ALICE.handle]
    for answer in (added, entered):
        json.dumps(answer.body)
        assert answer.headers == {"Cache-Control": "no-store"}


def test_options_have_the_state_and_the_public_key() -> None:
    app = App()
    for answer in (app.handlers.register_options(app.request), app.handlers.login_options(app.request)):
        assert answer.status == 200
        assert list(answer.body) == ["state", "publicKey"]


def test_a_summary_holds_nothing_private() -> None:
    app = App()
    stored = app.world.enrol(Authenticator()).credential
    text = json.dumps(stored.to_summary())
    assert stored.public_key not in text
    assert stored.user_handle not in text
    assert "ount" not in text


@pytest.mark.parametrize("case", ["unknown", "forged", "copied", "wrong user", "no presence", "wrong site"])
def test_every_refused_sign_in_reads_the_same(case: str) -> None:
    app, device = App(), Authenticator()
    app.world.enrol(device, count=5)
    who: Authenticator = Authenticator() if case == "forged" else device
    bend: dict[str, Any] = {
        "copied": {"count": 1},
        "wrong user": {"user_handle": BOB.handle},
        "no presence": {"flags": FLAG.UV, "count": 9},
        "wrong site": {"rp_id": "evil.example", "count": 9},
    }.get(case, {})
    if case == "unknown":
        who = Authenticator(credential_id=b"never-seen-before")
    answer = app.sign_in(who, **bend)
    message = "That passkey could not be verified."
    assert (answer.status, answer.body) == (401, {"error": {"code": "verification_failed", "message": message}})
    assert app.signed_in == []


def test_signing_in_by_email_does_not_say_who_has_an_account() -> None:
    app, device = App(), Authenticator()
    app.world.enrol(device)
    seen = set()
    for body in ({"email": ALICE.name}, {"email": BOB.name}, {"email": "nobody@example.com"}, {}):
        answer = app.handlers.login_options(app.request, body)
        text = json.dumps([answer.status, answer.headers, answer.body])
        for random in (answer.body["state"], answer.body["publicKey"]["challenge"]):
            text = text.replace(random, "random")
        seen.add(text)
    assert len(seen) == 1
    assert '"allowCredentials": []' in seen.pop()
    assert app.sign_in(device, {"email": f" {ALICE.name} "}).status == 200
    for email in (BOB.name, "nobody@example.com"):
        refusal = app.sign_in(device, {"email": email})
        assert (refusal.status, refusal.body["error"]["code"]) == (401, "verification_failed")


@pytest.mark.parametrize("body", [None, {}, {"email": None}, {"email": ""}, {"email": "  "}, b"", b"null", "{}"])
def test_no_email_means_the_browser_offers_its_passkeys(body: Any) -> None:
    app = App()
    assert app.handlers.login_options(app.request, body).body["publicKey"]["allowCredentials"] == []


def test_an_email_is_ignored_when_the_app_does_not_look_users_up() -> None:
    app = App(resolve_user_by_email=None)
    answer = app.handlers.login_options(app.request, {"email": ALICE.name})
    assert answer.body["publicKey"]["allowCredentials"] == []


@pytest.mark.parametrize("email", [5, [], "x" * 256, "\ud800"])
def test_a_bad_email_is_malformed(email: Any) -> None:
    app = App()
    assert app.handlers.login_options(app.request, {"email": email}).status == 400


def test_request_claims_reach_the_certificate_and_never_the_browser() -> None:
    delivered: list[Any] = []
    world = World(certificates=LoginCertificates(deliver=delivered.append))
    app, device = App(world, certificate_claims=lambda request: {"from": request["session"]}), Authenticator()
    answers = [app.enrol(device), app.sign_in(device)]
    assert [issued.certificate["claims"] for issued in delivered] == [{"from": SESSION}] * 2
    assert "fplc_v1_" not in json.dumps([answer.body for answer in answers])


# Hooks that are missing refuse


REFUSED = (400, {"error": {"code": "not_supported", "message": "Passkeys are not supported here."}})
CALLS = {
    "session": ["register_options", "register", "login_options", "login"],
    "current_user": ["register_options", "register", "list_passkeys", "rename_passkey", "delete_passkey"],
    "on_authenticated": ["login_options", "login"],
}


@pytest.mark.parametrize(("hook", "call"), [(hook, call) for hook, calls in CALLS.items() for call in calls])
def test_a_missing_hook_refuses_and_says_so_in_the_log(hook: str, call: str, caplog: Any) -> None:
    app = App(**{hook: None})
    with caplog.at_level(logging.WARNING, "fancy_passkeys"):
        answer = getattr(app.handlers, call)(app.request, {})
    assert (answer.status, answer.body) == REFUSED
    assert f"`{hook}`" in caplog.text


def test_with_no_hooks_at_all_everything_is_refused() -> None:
    handlers = PasskeyHandlers(World().server)
    for call in {call for calls in CALLS.values() for call in calls}:
        answer = getattr(handlers, call)(None, {})
        assert (answer.status, answer.body) == REFUSED


@pytest.mark.parametrize("session", [None, ""])
def test_a_request_without_a_session_is_refused(session: Any) -> None:
    app = App()
    app.request["session"] = session
    for answer in (app.handlers.register_options(app.request), app.handlers.login_options(app.request)):
        assert (answer.status, answer.body) == REFUSED


@pytest.mark.parametrize("call", CALLS["current_user"])
def test_nobody_signed_in_is_a_401(call: str) -> None:
    app = App()
    app.request["user"] = None
    answer = getattr(app.handlers, call)(app.request, {})
    message = "Passkey management requires an authenticated user."
    assert (answer.status, answer.body) == (401, {"error": {"code": "not_supported", "message": message}})


def test_an_account_the_app_refuses_does_not_sign_in() -> None:
    app = App(on_authenticated=lambda *_: None)
    device = Authenticator()
    app.world.enrol(device)
    answer = app.sign_in(device)
    assert (answer.status, answer.body["error"]["code"]) == (401, "verification_failed")


@pytest.mark.parametrize(
    "hooks",
    [
        {"current_user": lambda _: {"handle": ALICE.handle}},
        {"current_user": lambda _: True},
        {"session": lambda _: 5},
    ],
)
def test_a_hook_that_returns_the_wrong_thing_raises(hooks: Any) -> None:
    app = App(**hooks)
    with pytest.raises(TypeError):
        app.handlers.register_options(app.request)


def test_login_hooks_that_return_the_wrong_thing_raise() -> None:
    device = Authenticator()
    app = App(on_authenticated=lambda *_: True)
    app.world.enrol(device)
    with pytest.raises(TypeError):
        app.sign_in(device)
    app = App(resolve_user_by_email=lambda *_: ALICE.handle)
    with pytest.raises(TypeError):
        app.handlers.login_options(app.request, {"email": ALICE.name})


async def _async(*_: Any) -> None: ...


def test_bad_hooks_raise_at_the_start() -> None:
    for name in ("session", "current_user", "on_authenticated", "resolve_user_by_email", "certificate_claims"):
        for bad in (_async, "text"):
            with pytest.raises(ConfigurationError):
                App(**{name: bad})


# Bodies


@pytest.mark.parametrize(
    "body", [b"{", b"[]", b"5", "x", b"\xff", [], 5, b"[" * 60_000, b'{"a":"' + b"x" * 65_536 + b'"}', {}, {"state": 5}]
)
def test_bad_bodies_are_malformed(body: Any) -> None:
    app = App()
    for call in ("register", "login", "rename_passkey", "delete_passkey"):
        answer = getattr(app.handlers, call)(app.request, body)
        assert (answer.status, answer.body["error"]["code"]) == (400, "invalid_response"), call


def test_the_body_limit_is_64_kb() -> None:
    frame = len(b'{"a":""}')
    assert read_body(b'{"a":"' + b"x" * (65_536 - frame) + b'"}')
    assert refused(lambda: read_body(b'{"a":"' + b"x" * (65_537 - frame) + b'"}')) == "invalid_response"


# Management


def test_managing_passkeys() -> None:
    app, one, two = App(), Authenticator(), Authenticator(credential_id=b"second-credential")
    app.enrol(one)
    app.enrol(two)
    listed = app.handlers.list_passkeys(app.request)
    assert [item["id"] for item in listed.body["passkeys"]] == [one.id, two.id]
    renamed = app.handlers.rename_passkey(app.request, {"id": one.id, "name": "Key"})
    assert (renamed.status, renamed.body["credential"]["name"]) == (200, "Key")
    gone = app.handlers.delete_passkey(app.request, {"id": one.id})
    assert (gone.status, gone.body) == (200, {"deleted": one.id})
    for allow in (None, False, "true", 1):
        last = app.handlers.delete_passkey(app.request, {"id": two.id, "allowLast": allow})
        assert last.status == 400
        assert last.body["error"] == {"code": "not_supported", "message": "That is the last passkey on this account."}
    assert app.handlers.delete_passkey(app.request, {"id": two.id, "allowLast": True}).status == 200


def test_anothers_passkey_looks_like_one_that_does_not_exist() -> None:
    app, device = App(), Authenticator()
    app.world.enrol(device, BOB)
    for call in (app.handlers.rename_passkey, app.handlers.delete_passkey):
        theirs = call(app.request, {"id": device.id, "allowLast": True})
        nobodys = call(app.request, {"id": "bm9uZQ", "allowLast": True})
        assert (theirs.status, theirs.body) == (nobodys.status, nobodys.body)
        assert theirs.status == 401
    assert app.handlers.list_passkeys(app.request).body == {"passkeys": []}
    assert app.world.credentials.find_by_id(device.id) is not None


def test_registering_while_signed_in_as_somebody_else_is_refused() -> None:
    app, device = App(), Authenticator()
    options = app.handlers.register_options(app.request).body
    app.request["user"] = PasskeyUser(BOB.handle, "bob")
    answer = app.handlers.register(
        app.request, {"state": options["state"], "response": device.register(options["publicKey"])}
    )
    assert (answer.status, answer.body["error"]["code"]) == (401, "verification_failed")
    assert app.world.credentials.find_by_id(device.id) is None


def test_a_parser_that_runs_out_of_stack_is_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    """How deep a body must nest before `json` gives up differs per Python (3.14 parses
    any body under the size limit), so the error is raised here rather than provoked."""
    from fancy_passkeys import PasskeyError, PasskeyErrorCode
    from fancy_passkeys import http as passkeys_http

    def gives_up(_body: object) -> object:
        raise RecursionError

    monkeypatch.setattr(passkeys_http.json, "loads", gives_up)
    with pytest.raises(PasskeyError) as caught:
        passkeys_http.read_body(b"[[]]")
    assert caught.value.code == PasskeyErrorCode.INVALID_RESPONSE
