"""The choices a passkey integration stands on, with safe defaults."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import ConfigurationError

# What both python-fido2 and the other Fancy backends verify. RS1 (SHA-1) and the
# experimental algorithms python-fido2 also knows are left out on purpose.
SUPPORTED_ALGORITHMS = {
    -8: "EdDSA",
    -7: "ES256",
    -35: "ES384",
    -36: "ES512",
    -37: "PS256",
    -257: "RS256",
}

_REQUIREMENTS = ("required", "preferred", "discouraged")


@dataclass(frozen=True, slots=True)
class PasskeyPolicy:
    """Anything misspelt or out of range raises here, not at somebody's sign-in."""

    # "required" also refuses a response without the user-verified flag.
    user_verification: str = "preferred"
    resident_key: str = "preferred"
    # "none" or "direct". With "direct" the statement must verify, and its format is
    # stored, but nothing decides whether to trust the device.
    attestation: str = "none"
    timeout_ms: int = 60_000
    challenge_ttl_seconds: int = 300
    # COSE identifiers, preferred first.
    algorithms: tuple[int, ...] = (-8, -7, -257)
    # When a sign count goes backwards: "reject" refuses and flags the passkey,
    # "log-only" flags it, "ignore" turns copy detection off.
    counter_policy: str = "reject"

    def __post_init__(self) -> None:
        _one_of("user_verification", self.user_verification, _REQUIREMENTS)
        _one_of("resident_key", self.resident_key, _REQUIREMENTS)
        _one_of("attestation", self.attestation, ("none", "direct"))
        _one_of("counter_policy", self.counter_policy, ("reject", "log-only", "ignore"))
        _positive("timeout_ms", self.timeout_ms)
        _positive("challenge_ttl_seconds", self.challenge_ttl_seconds)
        if not isinstance(self.algorithms, (list, tuple)) or not self.algorithms:
            raise ConfigurationError("algorithms must list at least one COSE identifier.")
        object.__setattr__(self, "algorithms", tuple(self.algorithms))
        for algorithm in self.algorithms:
            if type(algorithm) is not int or algorithm not in SUPPORTED_ALGORITHMS:
                known = ", ".join(f"{alg} ({name})" for alg, name in SUPPORTED_ALGORITHMS.items())
                raise ConfigurationError(f"Unsupported COSE algorithm {algorithm!r}. Supported: {known}.")
        if len(set(self.algorithms)) != len(self.algorithms):
            raise ConfigurationError("algorithms lists the same COSE identifier twice.")


def _one_of(field: str, value: object, allowed: tuple[str, ...]) -> None:
    if value not in allowed:
        raise ConfigurationError(f"{field} must be one of {', '.join(allowed)}, not {value!r}.")


def _positive(field: str, value: object) -> None:
    if type(value) is not int or value <= 0:
        raise ConfigurationError(f"{field} must be a whole number above 0, not {value!r}.")


def counter_regressed(stored: int, new: int) -> bool:
    """Whether a sign count failed to advance. Both zero is fine: most synced passkeys
    have no counter and always send 0. Equal counts as a regression.
    """
    return (stored > 0 or new > 0) and new <= stored
