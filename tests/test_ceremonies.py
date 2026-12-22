"""Ceremonies recorded once and run through all three packages. The PHP and Node runs are
`scripts/verify_ceremonies.php` and `.mjs`; this is the Python one.
"""

from __future__ import annotations

from typing import Any

import pytest

from ceremonies import run
from fancy_passkeys import SUPPORTED_ALGORITHMS
from support import fixture

CASES = fixture("ceremonies/recorded.json")["cases"]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_a_recorded_ceremony_ends_as_recorded(case: dict[str, Any]) -> None:
    assert run(case) == case["expected"]


def test_the_recording_covers_every_algorithm_and_both_outcomes() -> None:
    accepted = {case["name"] for case in CASES if case["expected"]["accepted"]}
    for name in SUPPORTED_ALGORITHMS.values():
        assert {f"{name}: register", f"{name}: sign in"} <= accepted
    assert len(CASES) - len(accepted) >= 15
