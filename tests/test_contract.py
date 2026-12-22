"""What this package shares with the PHP and Node ones, from the same fixture files."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from fancy_passkeys import (
    CeremonyType,
    LoginCertificates,
    MemoryCredentialStore,
    PasskeyError,
    PasskeyErrorCode,
    PasskeyPolicy,
    PasskeyServer,
    PasskeyUser,
    RelyingParty,
    StoredCredential,
    from_base64url,
    issue_login_certificate,
    login_certificate_token,
    verify_login_certificate,
)
from support import ALICE, FIXTURES, SESSION, Authenticator, World, fixture, refused

# The files are copies. If one changes here alone, the packages have parted ways.
SHARED = {
    "errors/codes.json": "85d4792eda27f41b34b3f9893cbef9a4efd1afc80ceee56a057fdb4298ade62a",
    "login-certificate/vectors.json": "e4c690371428ba85a5a32f47461af2e36ca0b5224fd0f9f8b316ff342be0476c",
    "relying-party/origins.json": "2e0d5aa2c5417c1c625ea91d3a3aa22683db226cc7504fdb58b9e1a514b42619",
    "wire/authentication-options.json": "ab51dc58c2827d8f77364f6ef41fc6eb82c6e037b859a83f6173f7bf9f93122e",
    "wire/inputs.json": "df0105c85174e525ec2cb2d1cb09d77b892092e8815f50e141cc9806662bc011",
    "wire/registration-options.json": "f0895afee16396aa1e03e1d766025a403b2b998a1a464d66e1ed2836db508f58",
}


@pytest.mark.parametrize("name", SHARED)
def test_the_shared_fixtures_are_unchanged(name: str) -> None:
    assert hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest() == SHARED[name]


def test_both_options_are_the_same_json_to_the_byte() -> None:
    inputs = fixture("wire/inputs.json")
    user, party, policy = inputs["user"], inputs["relyingParty"], inputs["policy"]
    server = PasskeyServer(
        RelyingParty(party["id"], party["name"], party["origins"]),
        challenges=World().challenges,
        credentials=MemoryCredentialStore(
            StoredCredential(item["id"], "a2V5", user["handle"], transports=tuple(item["transports"]))
            for item in inputs["existingCredentials"]
        ),
        policy=PasskeyPolicy(
            user_verification=policy["userVerification"],
            resident_key=policy["residentKey"],
            attestation=policy["attestation"],
            timeout_ms=policy["timeoutMs"],
            algorithms=policy["algorithms"],
        ),
        list_credentials_for_username=True,
    )
    # The shared challenge is 31 bytes, and `random_bytes` may not return fewer than 32.
    server._random = lambda size=32: inputs["challenge"]  # type: ignore[method-assign]
    registration = server.start_registration(
        PasskeyUser(user["handle"], user["name"], user["displayName"]), session=SESSION
    )
    login = server.start_authentication_for(user["handle"], session=SESSION)
    # Compared as text, so the order of keys counts too.
    assert json.dumps(registration.public_key) == json.dumps(fixture("wire/registration-options.json"))
    assert json.dumps(login.public_key) == json.dumps(fixture("wire/authentication-options.json"))


CODES = fixture("errors/codes.json")


def test_the_codes_are_the_closed_set() -> None:
    assert {code.value for code in PasskeyErrorCode} == set(CODES["codes"])


@pytest.mark.parametrize("code", CODES["codes"])
def test_each_code_answers_as_agreed(code: str) -> None:
    error = PasskeyError(code, "detail for the log")
    wire = CODES["codes"][code]["wire"]
    assert (error.code, error.http_status) == (code, CODES["codes"][code]["status"])
    body = error.to_dict()["error"]
    assert body["code"] == wire
    # A redacted code takes its message with it.
    assert (body["message"] == "detail for the log") is (wire == code)
    assert PasskeyError(code).to_dict()["error"]["message"]


@pytest.mark.parametrize("case", CODES["ceremonies"], ids=lambda case: case["name"])
def test_each_agreed_ceremony_failure(case: dict[str, Any]) -> None:
    world, device = World(), Authenticator()
    if case["credential"] == "registered":
        world.enrol(device)
    act = world.enrol if case["ceremony"] == "registration" else world.sign_in
    code = refused(lambda: act(device, origin=case["clientDataOrigin"]))
    assert (code, PasskeyError(code).http_status) == (case["code"], case["status"])


VECTORS = fixture("login-certificate/vectors.json")


def issue(values: dict[str, Any], **more: Any) -> Any:
    names = {
        "issuedAt": "issued_at",
        "rpId": "rp_id",
        "credentialId": "credential_id",
        "userHandle": "user_handle",
    }
    return issue_login_certificate(**{names.get(key, key): value for key, value in {**values, **more}.items()})


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda vector: vector["name"])
def test_login_certificates_are_the_same_to_the_byte(vector: dict[str, Any]) -> None:
    issued = issue(vector["input"])
    assert issued.certificate == vector["certificate"]
    assert issued.canonical == vector["canonical"]
    assert issued.token == vector["token"]
    assert issued.stripped == vector["stripped"]
    for form in (issued.certificate, issued.canonical):
        assert login_certificate_token(form) == vector["token"]
        assert verify_login_certificate(form, vector["token"])


@pytest.mark.parametrize("case", VECTORS["refuse"], ids=lambda case: case["name"])
def test_claims_without_an_agreed_form_are_refused(case: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        issue(VECTORS["vectors"][0]["input"], claims=case["claims"])


@pytest.mark.parametrize("case", VECTORS["mismatch"], ids=lambda case: case["name"])
def test_tokens_that_do_not_belong(case: dict[str, Any]) -> None:
    assert not verify_login_certificate(case["certificate"], case["token"])


def test_verifying_a_certificate_never_raises() -> None:
    vector = VECTORS["vectors"][0]
    good, token = vector["certificate"], vector["token"]
    for bad in (None, 5, [], "", "{", "[]", "[" * 100_000, {**good, "x": 1.5}, {**good, "version": True}):
        assert verify_login_certificate(bad, token) is False
    for other in (None, 5, "", token + "\n", token[:-1]):
        assert verify_login_certificate(good, other) is False
    for changed in ({**good, "version": 2}, {**good, "version": True}, {**good, "type": "other"}):
        assert verify_login_certificate(changed, login_certificate_token(changed)) is False


@pytest.mark.parametrize("field", ["issuedAt", "nonce", "rpId", "credentialId", "userHandle"])
def test_a_certificate_needs_every_fact(field: str) -> None:
    with pytest.raises(ValueError):
        issue(VECTORS["vectors"][0]["input"], **{field: ""})


def test_text_that_is_no_unicode_is_refused() -> None:
    with pytest.raises(ValueError, match=r"claims\.a"):
        issue(VECTORS["vectors"][0]["input"], claims={"a": "\ud800"})


def test_certificates_are_off_until_asked_for() -> None:
    world, device = World(), Authenticator()
    assert world.enrol(device).certificate is None
    assert world.sign_in(device).certificate is None


def test_a_certificate_is_issued_after_success_only() -> None:
    delivered: list[Any] = []
    options = LoginCertificates(
        ceremonies=["authentication"],
        claims=lambda subject: {"app": subject["rpId"], "ip": "default"},
        deliver=delivered.append,
    )
    world, device = World(certificates=options), Authenticator()
    assert world.enrol(device).certificate is None
    assert refused(lambda: world.sign_in(device, rp_id="evil.example")) == "verification_failed"
    assert delivered == []
    started = world.server.start_authentication(session=SESSION)
    result = world.server.finish_authentication(
        started.state,
        device.respond(started.public_key),
        session=SESSION,
        certificate_claims={"ip": "203.0.113.7", "password": "x"},
    )
    assert delivered == [result.certificate]
    issued = delivered[0]
    assert issued.certificate["claims"] == {"app": "example.com", "ip": "203.0.113.7"}
    assert issued.stripped == ["claims.password"]
    assert issued.certificate["userHandle"] == ALICE.handle
    assert issued.certificate["ceremony"] == CeremonyType.AUTHENTICATION
    assert len(from_base64url(issued.certificate["nonce"])) == 16


def test_a_certificate_that_cannot_be_delivered_fails_the_sign_in() -> None:
    def broken(_: Any) -> None:
        raise OSError("disk full")

    world, device = World(certificates=LoginCertificates(["authentication"], deliver=broken)), Authenticator()
    world.enrol(device)
    with pytest.raises(OSError):
        world.sign_in(device)
