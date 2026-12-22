"""Run one recorded ceremony and describe the outcome as the PHP and Node runners do."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from fancy_passkeys import CeremonyType, ChallengeRecord, PasskeyError, PasskeyPolicy, StoredCredential
from fancy_passkeys.server import _session_digest
from support import ALICE, SESSION, World

NAMES = {
    "id": "id",
    "publicKey": "public_key",
    "userHandle": "user_handle",
    "signCount": "sign_count",
    "transports": "transports",
    "aaguid": "aaguid",
    "backedUp": "backed_up",
    "backupEligible": "backup_eligible",
    "uvInitialized": "uv_initialized",
    "attestationFormat": "attestation_format",
    "createdAt": "created_at",
    "lastUsedAt": "last_used_at",
    "clonedAt": "cloned_at",
}


def run(case: dict[str, Any]) -> dict[str, Any]:
    policy = case["policy"]
    world = World(
        policy=PasskeyPolicy(
            user_verification=policy["userVerification"],
            counter_policy=policy["counterPolicy"],
            algorithms=policy["algorithms"],
        )
    )
    if case["stored"]:
        stored = StoredCredential(**{NAMES[key]: value for key, value in case["stored"].items()})
        world.credentials.save(replace(stored, transports=tuple(stored.transports)))
    ceremony = CeremonyType(case["ceremony"])
    record = ChallengeRecord(
        case["challenge"], ceremony, case["userHandle"], _session_digest(SESSION), world.clock.at + 1000
    )
    world.challenges.put("state", record)
    try:
        if ceremony is CeremonyType.REGISTRATION:
            world.server.finish_registration("state", case["response"], user_handle=ALICE.handle, session=SESSION)
        else:
            world.server.finish_authentication("state", case["response"], session=SESSION)
        outcome: dict[str, Any] = {"accepted": True}
    except PasskeyError as error:
        outcome = {"accepted": False, "error": error.wire_code.value, "status": error.http_status}
    # What the store holds afterwards, whichever way it went.
    after = world.credentials.find_by_id(case["response"]["id"])
    outcome["stored"] = None if after is None else {key: _plain(getattr(after, name)) for key, name in NAMES.items()}
    return outcome


def _plain(value: Any) -> Any:
    return list(value) if isinstance(value, tuple) else value
