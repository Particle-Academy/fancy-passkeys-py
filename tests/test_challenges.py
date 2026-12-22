"""One challenge, one browser session, one purpose, one use. And what malformed input does."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest
from fido2 import cbor

from fancy_passkeys import (
    ConfigurationError,
    MemoryChallengeStore,
    SqliteChallengeStore,
    SqliteCredentialStore,
    from_base64url,
    to_base64url,
)
from support import ALICE, SESSION, Authenticator, FakeClock, World, refused


@pytest.fixture(params=["memory", "sqlite"])
def world(request: pytest.FixtureRequest, tmp_path: Path) -> World:
    if request.param == "memory":
        return World()
    made = World(credentials=SqliteCredentialStore(tmp_path / "p.sqlite"))
    made.challenges = made.server._challenges = SqliteChallengeStore(tmp_path / "p.sqlite", now=made.clock)
    return made


def finish_login(world: World, state: Any, response: Any, session: str = SESSION) -> Any:
    return world.server.finish_authentication(state, response, session=session)


def finish_register(world: World, state: Any, response: Any, session: str = SESSION) -> Any:
    return world.server.finish_registration(state, response, user_handle=ALICE.handle, session=session)


def test_a_challenge_works_once(world: World) -> None:
    device = Authenticator()
    started = world.server.start_registration(ALICE, session=SESSION)
    response = device.register(started.public_key)
    finish_register(world, started.state, response)
    assert refused(lambda: finish_register(world, started.state, response)) == "challenge_not_found"
    started = world.server.start_authentication(session=SESSION)
    response = device.respond(started.public_key, count=0)
    finish_login(world, started.state, response)
    assert refused(lambda: finish_login(world, started.state, response)) == "challenge_not_found"


def test_a_failed_try_uses_the_challenge_up(world: World) -> None:
    device = Authenticator()
    world.enrol(device)
    started = world.server.start_authentication(session=SESSION)
    assert refused(lambda: finish_login(world, started.state, {})) == "invalid_response"
    good = device.respond(started.public_key)
    assert refused(lambda: finish_login(world, started.state, good)) == "challenge_not_found"


def test_a_challenge_belongs_to_the_browser_session_it_was_made_for(world: World) -> None:
    device = Authenticator()
    started = world.server.start_registration(ALICE, session=SESSION)
    response = device.register(started.public_key)
    assert refused(lambda: finish_register(world, started.state, response, "browser-two")) == "challenge_not_found"
    assert refused(lambda: finish_register(world, started.state, response)) == "challenge_not_found"
    world.enrol(device)
    started = world.server.start_authentication(session=SESSION)
    response = device.respond(started.public_key)
    assert refused(lambda: finish_login(world, started.state, response, "browser-two")) == "challenge_not_found"


def test_a_challenge_expires_at_its_time_to_live(world: World) -> None:
    device = Authenticator()
    world.enrol(device)
    for wait, code in ((299_999, None), (300_000, "challenge_expired")):
        started = world.server.start_authentication(session=SESSION)
        response = device.respond(started.public_key)
        world.clock.at += wait
        if code is None:
            finish_login(world, started.state, response)
        else:
            assert refused(lambda s=started, r=response: finish_login(world, s.state, r)) == code


def test_a_challenge_is_for_one_purpose(world: World) -> None:
    device = Authenticator()
    started = world.server.start_authentication(session=SESSION)
    response = device.register(started.public_key)
    assert refused(lambda: finish_register(world, started.state, response)) == "challenge_type_mismatch"
    world.enrol(device)
    started = world.server.start_registration(ALICE, session=SESSION)
    answer = device.respond(started.public_key)
    assert refused(lambda: finish_login(world, started.state, answer)) == "challenge_type_mismatch"


@pytest.mark.parametrize("state", ["", "x" * 129, None, 7, ["a"], "\ud800"])
def test_a_state_that_is_no_handle_is_malformed(state: Any) -> None:
    assert refused(lambda: finish_login(World(), state, {})) == "invalid_response"


def test_an_invented_state_finds_nothing() -> None:
    assert refused(lambda: finish_login(World(), "x" * 43, {})) == "challenge_not_found"


@pytest.mark.parametrize("session", ["", None, 7])
def test_a_missing_session_is_a_configuration_error(session: Any) -> None:
    world = World()
    with pytest.raises(ConfigurationError):
        world.server.start_authentication(session=session)
    with pytest.raises(ConfigurationError):
        finish_login(world, "x", {}, session)


def test_challenges_and_states_are_random_and_unrelated() -> None:
    world = World()
    seen = set()
    for _ in range(50):
        started = world.server.start_authentication(session=SESSION)
        for value in (started.state, started.public_key["challenge"]):
            assert len(from_base64url(value)) == 32
            seen.add(value)
    assert len(seen) == 100


def test_neither_the_challenge_nor_the_session_is_the_key_or_stored_openly() -> None:
    world = World()
    started = world.server.start_authentication(session=SESSION)
    [(handle, record)] = world.challenges._records.items()
    assert handle == started.state
    assert SESSION not in repr(record)
    assert started.public_key["challenge"] not in repr(started)


def race(work: Any, count: int = 8) -> list[Any]:
    """Run `work` on many threads at once and give back what each got."""
    barrier, results = threading.Barrier(count), []

    def run() -> None:
        barrier.wait()
        try:
            results.append(work())
        except Exception as error:
            results.append(error)

    threads = [threading.Thread(target=run) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def test_two_requests_racing_for_one_challenge_have_one_winner(world: World) -> None:
    device = Authenticator()
    world.enrol(device)
    for _ in range(5):
        started = world.server.start_authentication(session=SESSION)
        response = device.respond(started.public_key)
        results = race(lambda s=started, r=response: finish_login(world, s.state, r))
        lost = [result for result in results if isinstance(result, Exception)]
        assert len(lost) == len(results) - 1
        assert {error.code.value for error in lost} == {"challenge_not_found"}


def test_two_requests_racing_to_register_one_passkey_have_one_winner(world: World) -> None:
    device = Authenticator()

    def enrol() -> Any:
        return world.enrol(device)

    lost = [result for result in race(enrol) if isinstance(result, Exception)]
    assert len(lost) == 7
    assert {error.code.value for error in lost} == {"credential_already_registered"}
    assert len(world.server.list_passkeys(ALICE.handle)) == 1


def test_two_requests_racing_to_delete_leave_one_passkey(world: World) -> None:
    ids = [bytes([65 + n]) * 16 for n in range(4)]
    for credential_id in ids:
        world.enrol(Authenticator(credential_id=credential_id))
    todo = [to_base64url(credential_id) for credential_id in ids]
    race(lambda: world.server.delete_passkey(ALICE.handle, todo.pop()), 4)
    assert len(world.server.list_passkeys(ALICE.handle)) == 1


# Malformed and oversized input


def edit(response: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    changed = json.loads(json.dumps(response))
    target, parts = changed, path.split(".")
    for part in parts[:-1]:
        target = target[part]
    if value is KeyError:
        del target[parts[-1]]
    else:
        target[parts[-1]] = value
    return changed


def b64(value: Any) -> str:
    return to_base64url(json.dumps(value).encode())


CLIENT = {"type": "webauthn.create", "challenge": "AAAA", "origin": "https://example.com"}
BAD_TEXT: list[Any] = [KeyError, None, "", 5, [], {}, "not base64url!", "AAAA=", "AB", "\ud800"]
SHARED: list[tuple[str, Any]] = [
    *(("id", bad) for bad in BAD_TEXT),
    ("rawId", KeyError),
    ("rawId", "AAAA"),
    ("type", KeyError),
    ("type", "password"),
    *(("response", bad) for bad in (KeyError, None, [], "x")),
    *(("response.clientDataJSON", bad) for bad in BAD_TEXT),
    ("response.clientDataJSON", to_base64url(b"\xff\xfe")),
    ("response.clientDataJSON", to_base64url(b"{")),
    ("response.clientDataJSON", b64([])),
    ("response.clientDataJSON", b64({})),
    ("response.clientDataJSON", b64({**CLIENT, "origin": ["https://example.com"]})),
    ("response.clientDataJSON", b64({**CLIENT, "pad": "x" * 7000})),
    ("response.clientDataJSON", to_base64url(b"[" * 6000)),
]


def refuse_registration(path: str, value: Any) -> str:
    world, device = World(), Authenticator()
    started = world.server.start_registration(ALICE, session=SESSION)
    response = edit(device.register(started.public_key), path, value)
    return refused(lambda: finish_register(world, started.state, response))


def refuse_login(path: str, value: Any) -> str:
    world, device = World(), Authenticator()
    world.enrol(device)
    started = world.server.start_authentication(session=SESSION)
    response = edit(device.respond(started.public_key), path, value)
    return refused(lambda: finish_login(world, started.state, response))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        *SHARED,
        *(("response.attestationObject", bad) for bad in BAD_TEXT),
        ("response.attestationObject", to_base64url(cbor.encode([]))),
        ("response.attestationObject", to_base64url(cbor.encode({}))),
        ("response.attestationObject", to_base64url(cbor.encode({"fmt": 5, "authData": bytes(37), "attStmt": {}}))),
        ("response.attestationObject", to_base64url(cbor.encode({"fmt": "none", "authData": b"x", "attStmt": {}}))),
        ("response.attestationObject", to_base64url(b"\x81" * 20_000)),
        ("response.attestationObject", "A" * 32_772),
        ("response.transports", "usb"),
        ("response.transports", {"0": "usb"}),
        ("response.transports", ["usb"] * 11),
        ("response.transports", ["x" * 33]),
        ("response.transports", [""]),
        ("response.transports", [5]),
        ("response.transports", ["\ud800"]),
        ("id", "A" * 1368),
    ],
)
def test_malformed_registrations_are_refused_as_malformed(path: str, value: Any) -> None:
    assert refuse_registration(path, value) == "invalid_response"


@pytest.mark.parametrize(
    ("path", "value"),
    [
        *SHARED,
        *(("response.authenticatorData", bad) for bad in BAD_TEXT),
        ("response.authenticatorData", to_base64url(bytes(36))),
        ("response.authenticatorData", "A" * 4100),
        *(("response.signature", bad) for bad in BAD_TEXT),
        ("response.signature", "A" * 2052),
        ("response.userHandle", 5),
        ("response.userHandle", "a b"),
        ("response.userHandle", "A" * 88),
        ("id", "A" * 1368),
    ],
)
def test_malformed_assertions_are_refused_as_malformed(path: str, value: Any) -> None:
    assert refuse_login(path, value) == "invalid_response"


@pytest.mark.parametrize("response", [None, [], "x", 5])
def test_a_response_that_is_no_object_is_malformed(response: Any) -> None:
    for start, finish in (
        (lambda w: w.server.start_registration(ALICE, session=SESSION), finish_register),
        (lambda w: w.server.start_authentication(session=SESSION), finish_login),
    ):
        world = World()
        state = start(world).state
        assert refused(lambda f=finish, w=world, s=state: f(w, s, response)) == "invalid_response"


def test_the_largest_credential_id_works() -> None:
    world, device = World(), Authenticator(credential_id=b"i" * 1023)
    world.enrol(device)
    world.sign_in(device)


def test_repeated_transports_are_stored_once_and_absent_ones_as_none() -> None:
    world = World()
    device, other = Authenticator(), Authenticator(credential_id=b"second-credential")
    assert world.enrol(device, transports=("usb", "nfc", "usb")).credential.transports == ("usb", "nfc")
    assert world.enrol(other, transports=None).credential.transports == ()


@pytest.mark.parametrize("name", [5, [], "x" * 256, "\ud800"])
def test_a_bad_name_is_malformed(name: Any) -> None:
    world = World()
    started = world.server.start_registration(ALICE, session=SESSION)
    response = Authenticator().register(started.public_key)
    assert (
        refused(
            lambda: world.server.finish_registration(
                started.state, response, user_handle=ALICE.handle, session=SESSION, name=name
            )
        )
        == "invalid_response"
    )


def test_the_memory_store_is_bounded_and_drops_expired_challenges() -> None:
    clock = FakeClock()
    world = World(challenges=MemoryChallengeStore(now=clock, max_records=3))
    world.server._now = clock
    states = [world.server.start_authentication(session=SESSION).state for _ in range(5)]
    assert len(world.challenges) == 3
    assert world.challenges.pull(states[0]) is None
    assert world.challenges.pull(states[4]) is not None
    clock.at += 300_000
    world.server.start_authentication(session=SESSION)
    assert len(world.challenges) == 1
