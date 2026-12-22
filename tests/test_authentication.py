"""Signing in: whose passkey, is it real, was it copied."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from fancy_passkeys import ConfigurationError, PasskeyPolicy, to_base64url
from support import ALICE, BOB, FLAG, SESSION, Authenticator, World, refused


@pytest.mark.parametrize(
    ("bend", "code"),
    [
        ({"origin": "https://evil.example"}, "origin_not_allowed"),
        ({"rp_id": "evil.example"}, "verification_failed"),
        ({"crossOrigin": True}, "verification_failed"),
        ({"crossOrigin": True, "topOrigin": "https://evil.example"}, "verification_failed"),
        ({"type": "webauthn.create"}, "verification_failed"),
        ({"challenge": to_base64url(bytes(32))}, "verification_failed"),
        ({"challenge": 5}, "verification_failed"),
        ({"flags": FLAG.UV}, "verification_failed"),
        ({"flags": FLAG.UP | FLAG.BS}, "verification_failed"),
        ({"flags": FLAG.UP | FLAG.BE}, "verification_failed"),
        ({"signature": b"not a signature"}, "verification_failed"),
    ],
)
def test_a_bent_assertion_is_refused_and_changes_nothing(bend: dict[str, Any], code: str) -> None:
    world, device = World(), Authenticator()
    before = world.enrol(device).credential
    assert refused(lambda: world.sign_in(device, **bend)) == code
    assert world.credentials.find_by_id(device.id) == before


def test_a_signature_by_another_key_is_refused() -> None:
    world, device = World(), Authenticator()
    world.enrol(device)
    assert refused(lambda: world.sign_in(Authenticator(credential_id=device.credential_id))) == "verification_failed"


def test_user_verification_follows_the_policy_and_is_reported() -> None:
    world, device = World(), Authenticator()
    world.enrol(device)
    assert world.sign_in(device, flags=FLAG.UP).user_verified is False
    strict = World(credentials=world.credentials, policy=PasskeyPolicy(user_verification="required"))
    assert refused(lambda: strict.sign_in(device, flags=FLAG.UP)) == "verification_failed"
    assert strict.sign_in(device).user_verified is True


def test_an_algorithm_the_policy_dropped_no_longer_signs_in() -> None:
    world, device = World(), Authenticator(-7)
    world.enrol(device)
    narrowed = World(credentials=world.credentials, policy=PasskeyPolicy(algorithms=(-8,)))
    assert refused(lambda: narrowed.sign_in(device)) == "verification_failed"


def test_imported_passkeys_without_backup_eligibility_sign_in() -> None:
    world, device = World(), Authenticator()
    stored = world.enrol(device).credential
    world.credentials._credentials[device.id] = replace(stored, backup_eligible=None)
    world.sign_in(device, flags=FLAG.UP | FLAG.BE)


# Whose passkey


def test_the_authenticator_must_name_the_right_user() -> None:
    world, device = World(), Authenticator()
    world.enrol(device)
    assert refused(lambda: world.sign_in(device, BOB.handle)) == "user_handle_mismatch"
    assert refused(lambda: world.sign_in(device, None)) == "user_handle_mismatch"
    assert refused(lambda: world.sign_in(device, "")) == "user_handle_mismatch"


def by_name(world: World, device: Authenticator, handle: str | None, claimed: str | None) -> Any:
    started = world.server.start_authentication_for(handle, session=SESSION)
    return world.server.finish_authentication(
        started.state, device.respond(started.public_key, claimed), session=SESSION
    )


def test_sign_in_by_username_accepts_only_that_users_passkey() -> None:
    world, alices, bobs = World(), Authenticator(), Authenticator(credential_id=b"bobs-credential-id-0001")
    world.enrol(alices)
    world.enrol(bobs, BOB)
    assert by_name(world, alices, ALICE.handle, None).user_handle == ALICE.handle
    assert by_name(world, alices, ALICE.handle, ALICE.handle).user_handle == ALICE.handle
    for claimed in (None, ALICE.handle, BOB.handle):
        assert refused(lambda c=claimed: by_name(world, bobs, ALICE.handle, c)) == "user_handle_mismatch"
    assert refused(lambda: by_name(world, alices, ALICE.handle, BOB.handle)) == "user_handle_mismatch"


def test_a_bad_signature_never_reaches_the_counter() -> None:
    world, device = World(), Authenticator()
    world.enrol(device, count=5)
    assert refused(lambda: world.sign_in(device, count=1, signature=b"forged")) == "verification_failed"
    assert world.credentials.find_by_id(device.id).cloned_at is None


# Copy detection


@pytest.mark.parametrize("count", [0, 4, 5])
def test_a_sign_count_that_does_not_advance_is_refused_and_recorded(count: int) -> None:
    world, device = World(), Authenticator()
    world.enrol(device, count=5)
    assert refused(lambda: world.sign_in(device, count=count)) == "counter_regressed"
    stored = world.credentials.find_by_id(device.id)
    assert (stored.sign_count, stored.last_used_at) == (5, None)
    assert stored.cloned_at == "2027-01-15T08:00:00.000Z"
    assert world.sign_in(device, count=6).credential.cloned_at == stored.cloned_at


@pytest.mark.parametrize(("policy", "flagged"), [("log-only", True), ("ignore", False)])
def test_a_softer_counter_policy_lets_it_in(policy: str, flagged: bool) -> None:
    world, device = World(policy=PasskeyPolicy(counter_policy=policy)), Authenticator()
    world.enrol(device, count=5)
    result = world.sign_in(device, count=2)
    assert (result.credential.cloned_at is not None) is flagged
    assert result.credential == world.credentials.find_by_id(device.id)
    assert result.credential.sign_count == 2


def test_passkeys_without_a_counter_always_send_zero() -> None:
    world, device = World(), Authenticator()
    world.enrol(device)
    for _ in range(3):
        assert world.sign_in(device, count=0).credential.cloned_at is None
    assert world.credentials.find_by_id(device.id).last_used_at is not None


def test_a_copy_that_signs_in_at_the_same_moment_is_caught() -> None:
    """Both read count 5; the other one's sign-in lands first."""
    world, device = World(), Authenticator()
    world.enrol(device, count=5)
    real = world.credentials.record_sign_in
    raced = []

    def race(credential_id: str, **values: Any) -> bool:
        if not raced:
            raced.append(True)
            assert real(credential_id, expected_count=5, sign_count=9, used_at="earlier")
        return real(credential_id, **values)

    world.credentials.record_sign_in = race
    assert refused(lambda: world.sign_in(device, count=6)) == "counter_regressed"
    assert world.credentials.find_by_id(device.id).sign_count == 9


def test_a_passkey_deleted_or_replaced_during_sign_in_does_not_sign_in() -> None:
    for successor in (None, BOB.handle):
        world, device = World(), Authenticator()
        stored = world.enrol(device).credential

        def vanish(*_: Any, world: World = world, stored: Any = stored, to: Any = successor, **__: Any) -> bool:
            del world.credentials._credentials[stored.id]
            if to:
                world.credentials.save(replace(stored, user_handle=to))
            return False

        world.credentials.record_sign_in = vanish
        assert refused(lambda w=world, d=device: w.sign_in(d)) == "unknown_credential"


def test_a_store_that_never_agrees_ends_in_a_refusal() -> None:
    world, device = World(), Authenticator()
    world.enrol(device)
    world.credentials.record_sign_in = lambda *_, **__: False
    assert refused(lambda: world.sign_in(device)) == "verification_failed"


# User enumeration


class Watched:
    """Records which store calls a request made, in order."""

    def __init__(self, inner: Any) -> None:
        self._inner, self.calls = inner, []

    def __getattr__(self, name: str) -> Any:
        def call(*args: Any, **values: Any) -> Any:
            self.calls.append(name)
            return getattr(self._inner, name)(*args, **values)

        return call


def crowd(**options: Any) -> tuple[World, dict[str, str | None], dict[str, list[tuple[Authenticator, list[str]]]]]:
    """Accounts with no, one and several passkeys, of different lengths and transports."""
    kinds: dict[str, list[tuple[int, list[str]]]] = {
        "none": [],
        "one-small": [(16, ["internal"])],
        "one-key": [(64, ["usb"])],
        "many": [(20, ["hybrid", "internal"]), (32, []), (64, ["usb", "nfc"]), (255, ["ble"])],
    }
    world = World(credentials=Watched(World().credentials), **options)
    handles: dict[str, str | None] = {"nobody": None}
    devices: dict[str, list[tuple[Authenticator, list[str]]]] = {"nobody": []}
    for name, keys in kinds.items():
        user = replace(ALICE, handle=to_base64url(name.encode().ljust(32, b"-")), name=name)
        handles[name], devices[name] = user.handle, []
        for index, (size, transports) in enumerate(keys):
            device = Authenticator(credential_id=f"{index}{name}".encode().ljust(size, b"x"))
            world.enrol(device, user, transports=tuple(transports))
            devices[name].append((device, transports))
    return world, handles, devices


def test_every_name_gets_the_same_bytes_in_every_process() -> None:
    expected = (
        '{"rpId": "example.com", "challenge": "<challenge>", "allowCredentials": [], '
        '"timeout": 60000, "userVerification": "preferred"}'
    )
    for world, handles, _ in (crowd(), crowd()):
        world.credentials.calls.clear()
        for name, handle in handles.items():
            options = world.server.start_authentication_for(handle, session=SESSION)
            assert len(options.state) == len(options.public_key["challenge"]) == 43
            seen = json.dumps(options.public_key).replace(options.public_key["challenge"], "<challenge>")
            assert seen == expected, name
        assert world.credentials.calls == []


def test_any_of_the_accounts_passkeys_still_signs_in() -> None:
    world, handles, devices = crowd()
    for name, keys in devices.items():
        for device, _ in keys:
            assert by_name(world, device, handles[name], handles[name]).user_handle == handles[name]


def test_passkeys_are_listed_for_a_name_only_on_request() -> None:
    world, handles, devices = crowd(list_credentials_for_username=True)
    for name, handle in handles.items():
        options = world.server.start_authentication_for(handle, session=SESSION).public_key
        assert options["allowCredentials"] == [
            {"id": device.id, "transports": transports, "type": "public-key"} for device, transports in devices[name]
        ], name
    # A key that needs the list does not report whose it is.
    [(device, _)] = devices["one-key"]
    assert by_name(world, device, handles["one-key"], None).user_handle == handles["one-key"]


def test_the_listing_setting_must_be_a_bool() -> None:
    for bad in ("false", 0, None):
        with pytest.raises(ConfigurationError):
            World(list_credentials_for_username=bad)


@pytest.mark.parametrize("listing", [False, True])
def test_finishing_for_an_unknown_name_fails_like_anothers_account(listing: bool) -> None:
    world, bobs = World(list_credentials_for_username=listing), Authenticator(credential_id=b"bobs-credential-id-0001")
    world.enrol(Authenticator())
    world.enrol(bobs, BOB)
    for handle in (ALICE.handle, None):
        assert refused(lambda h=handle: by_name(world, bobs, h, BOB.handle)) == "user_handle_mismatch"


def test_an_unknown_passkey_costs_the_same_work_as_a_known_one(monkeypatch: pytest.MonkeyPatch) -> None:
    from fido2.cose import ES256

    checks = []
    real = ES256.verify

    def verify(self: Any, message: bytes, signature: bytes) -> None:
        checks.append(len(message))
        real(self, message, signature)

    monkeypatch.setattr(ES256, "verify", verify)
    credentials = Watched(World().credentials)
    world, device = World(credentials=credentials), Authenticator()
    world.enrol(device)
    seen = []
    for who in (
        Authenticator(credential_id=device.credential_id),
        Authenticator(credential_id=b"never-seen-before-000001"),
    ):
        checks.clear()
        credentials.calls.clear()
        started = world.server.start_authentication(session=SESSION)
        response = who.respond(started.public_key)
        with pytest.raises(Exception) as caught:
            world.server.finish_authentication(started.state, response, session=SESSION)
        seen.append((len(checks), list(credentials.calls), caught.value.to_dict(), caught.value.http_status))
    assert seen[0] == seen[1]
    assert seen[0][0] == 1


def test_an_unknown_passkey_is_unknown_in_the_log() -> None:
    assert refused(lambda: World().sign_in(Authenticator())) == "unknown_credential"


# Management


def test_a_user_manages_only_their_own_passkeys() -> None:
    world, device = World(), Authenticator()
    stored = world.enrol(device).credential
    assert world.server.list_passkeys(ALICE.handle) == [stored]
    assert world.server.list_passkeys(BOB.handle) == []
    assert refused(lambda: world.server.rename_passkey(BOB.handle, device.id, "mine")) == "unknown_credential"
    assert refused(lambda: world.server.delete_passkey(BOB.handle, device.id, allow_last=True)) == "unknown_credential"
    assert world.server.rename_passkey(ALICE.handle, device.id, " Phone ").name == "Phone"
    assert world.credentials.find_by_id(device.id).name == "Phone"


def test_the_last_passkey_stays_unless_that_was_asked_for() -> None:
    world, one, two = World(), Authenticator(), Authenticator(credential_id=b"second-credential")
    world.enrol(one)
    world.enrol(two)
    world.server.delete_passkey(ALICE.handle, one.id)
    assert refused(lambda: world.server.delete_passkey(ALICE.handle, two.id)) == "not_supported"
    assert refused(lambda: world.server.delete_passkey(ALICE.handle, two.id, allow_last="yes")) == "not_supported"
    world.server.delete_passkey(ALICE.handle, two.id, allow_last=True)
    assert world.server.list_passkeys(ALICE.handle) == []
