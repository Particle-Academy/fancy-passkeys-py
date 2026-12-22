"""Adding a passkey: what is stored, and everything that is refused."""

from __future__ import annotations

from typing import Any

import pytest
from fido2.cose import ES256

from fancy_passkeys import SUPPORTED_ALGORITHMS, PasskeyPolicy, RelyingParty, to_base64url
from support import ALICE, BOB, FLAG, ORIGIN, RP_ID, SESSION, Authenticator, World, refused


@pytest.mark.parametrize("algorithm", SUPPORTED_ALGORITHMS)
def test_a_real_passkey_registers_and_signs_in(algorithm: int) -> None:
    world, device = World(policy=PasskeyPolicy(algorithms=(algorithm,))), Authenticator(algorithm)
    stored = world.enrol(device, flags=FLAG.UP | FLAG.UV | FLAG.BE | FLAG.BS).credential
    assert stored == world.credentials.find_by_id(device.id)
    assert (stored.user_handle, stored.sign_count, stored.transports) == (ALICE.handle, 0, ("internal",))
    assert (stored.backed_up, stored.backup_eligible, stored.uv_initialized) == (True, True, True)
    assert (stored.attestation_format, stored.created_at) == ("none", "2027-01-15T08:00:00.000Z")
    result = world.sign_in(device, flags=FLAG.UP | FLAG.UV | FLAG.BE | FLAG.BS)
    assert result.user_handle == ALICE.handle
    assert result.user_verified
    assert result.credential.sign_count == 1
    assert result.credential == world.credentials.find_by_id(device.id)


def test_flags_that_are_absent_are_stored_as_absent() -> None:
    stored = World().enrol(Authenticator(), flags=FLAG.UP).credential
    assert (stored.backed_up, stored.backup_eligible, stored.uv_initialized) == (False, False, False)


def test_the_browser_is_told_which_passkeys_exist() -> None:
    world, device = World(), Authenticator()
    world.enrol(device)
    world.enrol(Authenticator(credential_id=b"bobs-credential-id-0001"), BOB)
    options = world.server.start_registration(ALICE, session=SESSION).public_key
    assert options["excludeCredentials"] == [{"id": device.id, "transports": ["internal"], "type": "public-key"}]


@pytest.mark.parametrize("user", [ALICE, BOB])
def test_a_passkey_is_registered_once_across_all_users(user: Any) -> None:
    world, device = World(), Authenticator()
    first = world.enrol(device).credential
    assert refused(lambda: world.enrol(device, user)) == "credential_already_registered"
    assert world.credentials.find_by_id(device.id) == first


def test_the_store_refuses_a_duplicate_the_first_look_missed() -> None:
    world, device = World(), Authenticator()
    first = world.enrol(device).credential
    world.credentials.find_by_id = lambda _: None
    assert refused(lambda: world.enrol(device, BOB)) == "credential_already_registered"
    assert world.credentials.find_by_user_handle(ALICE.handle) == [first]
    assert world.credentials.find_by_user_handle(BOB.handle) == []


def test_a_store_that_forgets_to_refuse_duplicates_is_covered_for() -> None:
    world, device = World(), Authenticator()
    first = world.enrol(device).credential
    world.credentials.save = lambda credential: world.credentials._credentials.update({credential.id: credential})
    assert refused(lambda: world.enrol(device, BOB)) == "credential_already_registered"
    assert world.credentials.find_by_id(device.id) == first


def test_a_passkey_never_goes_to_another_account_than_the_one_that_started() -> None:
    world, device = World(), Authenticator()
    started = world.server.start_registration(ALICE, session=SESSION)
    response = device.register(started.public_key)

    def finish(user: Any) -> Any:
        return world.server.finish_registration(started.state, response, user_handle=user.handle, session=SESSION)

    assert refused(lambda: finish(BOB)) == "user_handle_mismatch"
    assert refused(lambda: finish(ALICE)) == "challenge_not_found"
    assert world.credentials.find_by_id(device.id) is None


SUBDOMAIN = "https://app.example.com"


@pytest.mark.parametrize(
    ("bend", "code"),
    [
        ({"origin": "https://evil.example"}, "origin_not_allowed"),
        ({"origin": SUBDOMAIN}, "origin_not_allowed"),
        ({"origin": ORIGIN + "/"}, "origin_not_allowed"),
        ({"origin": "http://example.com"}, "origin_not_allowed"),
        ({"origin": ORIGIN + ":8443"}, "origin_not_allowed"),
        ({"origin": "null"}, "origin_not_allowed"),
        ({"rp_id": "evil.example"}, "verification_failed"),
        ({"crossOrigin": True}, "verification_failed"),
        ({"crossOrigin": True, "topOrigin": "https://evil.example"}, "verification_failed"),
        ({"type": "webauthn.get"}, "verification_failed"),
        ({"challenge": to_base64url(bytes(32))}, "verification_failed"),
        ({"challenge": 5}, "verification_failed"),
        ({"flags": FLAG.UV}, "verification_failed"),
        ({"flags": FLAG.UP | FLAG.BS}, "verification_failed"),
        ({"attested_id": b"another-credential-id"}, "verification_failed"),
    ],
)
def test_a_bent_registration_is_refused(bend: dict[str, Any], code: str) -> None:
    world, device = World(), Authenticator()
    assert refused(lambda: world.enrol(device, **bend)) == code
    assert world.credentials.find_by_id(device.id) is None


def test_user_verification_is_enforced_when_the_policy_requires_it() -> None:
    world = World(policy=PasskeyPolicy(user_verification="required"))
    assert refused(lambda: world.enrol(Authenticator(), flags=FLAG.UP)) == "verification_failed"
    world.enrol(Authenticator())


def test_only_offered_algorithms_are_accepted() -> None:
    world = World(policy=PasskeyPolicy(algorithms=(-257,)))
    assert refused(lambda: world.enrol(Authenticator(-7))) == "verification_failed"
    world.enrol(Authenticator(-257))


def test_an_origin_function_is_asked_every_time() -> None:
    allowed = [ORIGIN]
    world = World(relying_party=RelyingParty(RP_ID, "Example App", lambda: allowed))
    world.enrol(Authenticator())
    allowed[:] = [SUBDOMAIN]
    assert refused(lambda: world.enrol(Authenticator(credential_id=b"second-credential"))) == "origin_not_allowed"


# Attestation


def self_attested(device: Authenticator, algorithm: int = -7, corrupt: bool = False) -> Any:
    def statement(auth_data: bytes, digest: bytes) -> tuple[str, dict[str, Any]]:
        return "packed", {"alg": algorithm, "sig": device.sign(auth_data + (bytes(32) if corrupt else digest))}

    return statement


def test_a_statement_nobody_asked_for_is_refused() -> None:
    world, device = World(), Authenticator()
    assert refused(lambda: world.enrol(device, statement=self_attested(device))) == "verification_failed"
    empty = lambda *_: ("packed", {})  # noqa: E731
    assert refused(lambda: world.enrol(device, statement=empty)) == "verification_failed"
    filled = lambda *_: ("none", {"extra": 1})  # noqa: E731
    assert refused(lambda: world.enrol(device, statement=filled)) == "verification_failed"


def test_direct_attestation_must_hold_together() -> None:
    world, device = World(policy=PasskeyPolicy(attestation="direct")), Authenticator()
    bad = self_attested(device, corrupt=True)
    assert refused(lambda: world.enrol(device, statement=bad)) == "verification_failed"
    unknown = lambda *_: ("made-up", {})  # noqa: E731
    assert refused(lambda: world.enrol(device, statement=unknown)) == "verification_failed"
    assert world.enrol(device, statement=self_attested(device)).credential.attestation_format == "packed"
    other = Authenticator(credential_id=b"second-credential")
    assert world.enrol(other).credential.attestation_format == "none"


def test_a_public_key_that_is_no_point_on_the_curve_never_signs_in() -> None:
    world, device = World(), Authenticator()
    world.enrol(device, cose=ES256({**device.cose, -3: bytes(32)}))
    assert refused(lambda: world.sign_in(device)) == "verification_failed"


# Names


@pytest.mark.parametrize(("name", "kept"), [(None, None), ("  ", None), (" Work laptop ", "Work laptop")])
def test_a_name_is_trimmed(name: str | None, kept: str | None) -> None:
    world = World()
    started = world.server.start_registration(ALICE, session=SESSION)
    result = world.server.finish_registration(
        started.state,
        Authenticator().register(started.public_key),
        user_handle=ALICE.handle,
        session=SESSION,
        name=name,
    )
    assert result.credential.name == kept
