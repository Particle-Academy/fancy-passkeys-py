"""Record ceremonies by a software authenticator, with the outcome all three packages owe.

    python scripts/record_ceremonies.py [output.json]

Keys are made fresh each time, so the file changes on every run. After recording, run
`verify_ceremonies.php` and `verify_ceremonies.mjs` on it: see CONTRIBUTING.md.
"""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from ceremonies import run  # noqa: E402
from fancy_passkeys import SUPPORTED_ALGORITHMS, StoredCredential, to_base64url  # noqa: E402
from support import ALICE, BOB, FLAG, Authenticator, World  # noqa: E402

UP, UV, BE, BS = FLAG.UP, FLAG.UV, FLAG.BE, FLAG.BS
cases: list[dict[str, Any]] = []


def policy(**values: Any) -> dict[str, Any]:
    return {"userVerification": "preferred", "counterPolicy": "reject", "algorithms": [-8, -7, -257], **values}


def challenge() -> str:
    return to_base64url(f"recorded challenge number {len(cases):07}".encode()[:32])


def add(name: str, ceremony: str, response: Any, stored: StoredCredential | None, **more: Any) -> None:
    case = {
        "name": name,
        "ceremony": ceremony,
        "policy": policy(),
        "challenge": challenge(),
        "userHandle": ALICE.handle if ceremony == "registration" else None,
        "stored": None if stored is None else stored_fields(stored),
        "response": response,
        **more,
    }
    case["expected"] = run(case)
    cases.append(case)


def stored_fields(stored: StoredCredential) -> dict[str, Any]:
    return {
        "id": stored.id,
        "publicKey": stored.public_key,
        "userHandle": stored.user_handle,
        "signCount": stored.sign_count,
        "transports": list(stored.transports),
        "aaguid": stored.aaguid,
        "backedUp": stored.backed_up,
        "backupEligible": stored.backup_eligible,
        "uvInitialized": stored.uv_initialized,
        "attestationFormat": stored.attestation_format,
        "createdAt": stored.created_at,
    }


def registration(name: str, device: Authenticator, stored: Any = None, more: Any = None, **bend: Any) -> None:
    response = device.register({"challenge": challenge()}, **bend)
    add(name, "registration", response, stored, **(more or {}))


def sign_in(
    name: str, device: Authenticator, stored: Any, more: Any = None, handle: Any = ALICE.handle, **bend: Any
) -> None:
    response = device.respond({"challenge": challenge()}, handle, **{"count": 9, **bend})
    add(name, "authentication", response, stored, **(more or {}))


def main() -> None:
    devices = {}
    for algorithm, label in SUPPORTED_ALGORITHMS.items():
        device = Authenticator(algorithm, credential_id=f"recorded {label} passkey".encode())
        only = {"policy": policy(algorithms=[algorithm])}
        registration(f"{label}: register", device, more=only)
        devices[algorithm] = (device, enrolled(device, algorithm))
        sign_in(f"{label}: sign in", *devices[algorithm], more=only)
        sign_in(
            f"{label}: signature by another key",
            Authenticator(algorithm, device.credential_id),
            devices[algorithm][1],
            more=only,
        )

    device, stored = devices[-7]
    registration("register a synced passkey", device, flags=UP | UV | BE | BS, transports=("hybrid", "internal"))
    registration("register without user verification", device, flags=UP, count=3)
    registration("register a passkey that is taken", device, replace(stored, user_handle=BOB.handle))
    registration("register from another origin", device, origin="https://evil.example")
    registration("register without user presence", device, flags=UV)

    synced = replace(stored, backup_eligible=True, sign_count=0)
    sign_in("sign in with a synced passkey, no counter", device, synced, flags=UP | UV | BE | BS, count=0)
    sign_in("sign in without user verification", device, stored, flags=UP)
    sign_in("sign in for the expected account", device, stored, more={"userHandle": ALICE.handle}, handle=None)
    sign_in("sign in for another account", device, stored, more={"userHandle": BOB.handle}, handle=None)
    sign_in("sign in naming another account", device, stored, handle=BOB.handle)
    sign_in("sign in with a passkey nobody stored", device, None)
    sign_in("sign in from another origin", device, stored, origin="https://evil.example")
    sign_in("sign in from another origin, passkey nobody stored", device, None, origin="https://evil.example")
    counted = replace(stored, sign_count=9)
    sign_in("sign count that stands still", device, counted)
    sign_in("sign count that goes back", device, counted, count=4)
    for counter_policy in ("log-only", "ignore"):
        more = {"policy": policy(counterPolicy=counter_policy)}
        sign_in(f"sign count that goes back, {counter_policy}", device, counted, more=more, count=4)

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests/fixtures/ceremonies/recorded.json"
    about = "Ceremonies by a software authenticator. The PHP, Node and Python packages owe each the same outcome."
    text = json.dumps({"about": about, "cases": cases}, indent=2)
    target.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(f"{len(cases)} ceremonies written")


def enrolled(device: Authenticator, algorithm: int) -> StoredCredential:
    from fancy_passkeys import PasskeyPolicy

    credential: StoredCredential = World(policy=PasskeyPolicy(algorithms=(algorithm,))).enrol(device).credential
    return credential


if __name__ == "__main__":
    main()
