"""A mistake in the setup raises when the app starts. It never weakens a check."""

from __future__ import annotations

from typing import Any

import pytest

from fancy_passkeys import (
    ConfigurationError,
    LoginCertificates,
    MemoryChallengeStore,
    PasskeyPolicy,
    PasskeyUser,
    RelyingParty,
    from_base64url,
    to_base64url,
)
from support import ALICE, ORIGIN, RP_ID, SESSION, World, fixture


@pytest.mark.parametrize(
    "values",
    [
        {"user_verification": "require"},
        {"user_verification": None},
        {"resident_key": "yes"},
        {"attestation": "enterprise"},
        {"attestation": "indirect"},
        {"counter_policy": "off"},
        {"timeout_ms": 0},
        {"timeout_ms": 1.5},
        {"challenge_ttl_seconds": 0},
        {"challenge_ttl_seconds": -5},
        {"challenge_ttl_seconds": True},
        {"challenge_ttl_seconds": "300"},
        {"algorithms": ()},
        {"algorithms": "ES256"},
        {"algorithms": ("ES256",)},
        {"algorithms": (-65535,)},
        {"algorithms": (-7, -7)},
        {"algorithms": (-7.0,)},
    ],
)
def test_a_bad_policy_raises(values: dict[str, Any]) -> None:
    with pytest.raises(ConfigurationError):
        PasskeyPolicy(**values)


ORIGINS = fixture("relying-party/origins.json")


@pytest.mark.parametrize("case", ORIGINS["accept"], ids=lambda case: case["why"])
def test_origins_the_kit_accepts(case: dict[str, str]) -> None:
    assert RelyingParty(case["rpId"], "App", [case["origin"]]).origins() == (case["origin"],)


@pytest.mark.parametrize("case", ORIGINS["reject"], ids=lambda case: case["why"])
def test_origins_the_kit_refuses(case: dict[str, str]) -> None:
    with pytest.raises(ConfigurationError):
        RelyingParty(case["rpId"], "App", [case["origin"]])


@pytest.mark.parametrize(
    "origins",
    [
        [],
        ORIGIN,
        None,
        [None],
        [ORIGIN, "https://evil.example"],
        ["https://example.com/"],
        ["https://example.com/login"],
        ["https://Example.com"],
        ["https://example.com:443"],
        ["https://example.com:0"],
        ["https://example.com:70000"],
        ["https://user@example.com"],
        ["https://*.example.com"],
        ["https://example.com\n"],
        ["https://example.com."],
        ["https://-example.com"],
        ["example.com"],
        ["*"],
        ["null"],
    ],
)
def test_origins_a_browser_would_never_send_are_refused(origins: Any) -> None:
    with pytest.raises(ConfigurationError):
        RelyingParty(RP_ID, "App", origins)
    later = RelyingParty(RP_ID, "App", lambda: origins)
    with pytest.raises(ConfigurationError):
        later.origins()


@pytest.mark.parametrize("rp_id", ["", "https://example.com", "example.com:443", "exa mple.com", "10.0.0.1", None, 5])
def test_an_rp_id_is_a_bare_domain(rp_id: Any) -> None:
    with pytest.raises(ConfigurationError):
        RelyingParty(rp_id, "App", lambda: [ORIGIN])


def test_plain_http_is_named_as_the_problem() -> None:
    for host in ("example.com", "evilocalhost", "localhost.example.com"):
        with pytest.raises(ConfigurationError, match="must use https"):
            RelyingParty(host, "App", [f"http://{host}"])


def test_a_public_suffix_is_nobodys_rp_id() -> None:
    for rp_id, origin in (("com", ORIGIN), ("co.uk", "https://example.co.uk")):
        with pytest.raises(ConfigurationError):
            RelyingParty(rp_id, "App", [origin])


@pytest.mark.parametrize("name", ["", "  ", None, "\ud800"])
def test_a_relying_party_has_a_name(name: Any) -> None:
    with pytest.raises(ConfigurationError):
        RelyingParty(RP_ID, name, [ORIGIN])


def test_replacing_origins_is_checked_and_a_bad_list_changes_nothing() -> None:
    party = RelyingParty(" Example.COM ", " App ", [ORIGIN])
    assert (party.id, party.name) == (RP_ID, "App")
    with pytest.raises(ConfigurationError):
        party.set_origins(["https://evil.example"])
    assert party.origins() == (ORIGIN,)
    party.set_origins(["https://app.example.com"])
    assert party.origins() == ("https://app.example.com",)


def test_a_bad_origin_function_is_the_apps_error_and_not_a_refusal() -> None:
    party = RelyingParty(RP_ID, "App", lambda: [])
    world = World(relying_party=party)
    from support import Authenticator

    with pytest.raises(ConfigurationError):
        world.enrol(Authenticator())


@pytest.mark.parametrize("handle", ["", "1 2", "AAAA=", "AB", 42, None, to_base64url(bytes(65))])
def test_user_handles_are_checked(handle: Any) -> None:
    with pytest.raises(ConfigurationError):
        PasskeyUser(handle, "alice")
    with pytest.raises(ConfigurationError):
        World().server.list_passkeys(handle)


@pytest.mark.parametrize("names", [("", "x"), (" ", "x"), (None, "x"), ("a", None), ("\ud800", "x")])
def test_user_names_are_checked(names: Any) -> None:
    with pytest.raises(ConfigurationError):
        PasskeyUser(ALICE.handle, *names)


def test_a_display_name_falls_back_to_the_name() -> None:
    options = World().server.start_registration(PasskeyUser(ALICE.handle, "alice"), session=SESSION)
    assert options.public_key["user"]["displayName"] == "alice"


@pytest.mark.parametrize("weak", [lambda size: b"", lambda size: bytes(size - 1), lambda size: "x" * size])
def test_a_random_source_that_falls_short_raises(weak: Any) -> None:
    with pytest.raises(ConfigurationError):
        World(random_bytes=weak).server.start_authentication(session=SESSION)


def test_an_async_store_raises_instead_of_letting_anyone_in() -> None:
    class Async(MemoryChallengeStore):
        def pull(self, handle: str) -> Any:
            return object()

    with pytest.raises(TypeError):
        World(challenges=Async()).server.finish_authentication("x", {}, session=SESSION)


def test_other_settings_are_checked() -> None:
    for bad in (0, -1, 1.5):
        with pytest.raises(ConfigurationError):
            MemoryChallengeStore(max_records=bad)
    with pytest.raises(ConfigurationError):
        LoginCertificates(ceremonies=["login"])


def test_base64url_has_one_spelling() -> None:
    assert from_base64url("AA") == b"\0"
    for bad in ("AB", "AA==", "A", "A+", "A/", "AA\n", "", None):
        with pytest.raises(ValueError):
            from_base64url(bad)
