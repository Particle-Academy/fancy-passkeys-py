"""Both credential stores keep the same promises; SQLite also across processes."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from fancy_passkeys import (
    CeremonyType,
    ChallengeRecord,
    ConfigurationError,
    CredentialStore,
    DeleteOutcome,
    MemoryChallengeStore,
    MemoryCredentialStore,
    SqliteChallengeStore,
    SqliteCredentialStore,
    StoredCredential,
)
from support import ALICE, BOB, FakeClock, refused

ONE = StoredCredential(
    id="b25l",
    public_key="a2V5",
    user_handle=ALICE.handle,
    sign_count=3,
    transports=("usb", "nfc"),
    aaguid="ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
    backed_up=True,
    backup_eligible=True,
    uv_initialized=True,
    attestation_format="packed",
    name="Caf\u00e9 key",
    created_at="2027-01-15T08:00:00.000Z",
    last_used_at="2027-01-16T08:00:00.000Z",
    cloned_at="2027-01-17T08:00:00.000Z",
)
TWO = StoredCredential(id="dHdv", public_key="a2V5", user_handle=ALICE.handle)
BOBS = StoredCredential(id="Ym9i", public_key="a2V5", user_handle=BOB.handle, backup_eligible=False)


@pytest.fixture(params=["memory", "sqlite"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Any:
    made: CredentialStore
    made = MemoryCredentialStore() if request.param == "memory" else SqliteCredentialStore(tmp_path / "p.sqlite")
    for credential in (ONE, TWO, BOBS):
        made.save(credential)
    return made


def test_everything_comes_back_as_it_was_saved(store: Any) -> None:
    assert [store.find_by_id(c.id) for c in (ONE, TWO, BOBS)] == [ONE, TWO, BOBS]
    assert store.find_by_id("bm9uZQ") is None
    assert list(store.find_by_user_handle(ALICE.handle)) == [ONE, TWO]


def test_a_taken_id_is_refused_and_the_first_owner_keeps_it(store: Any) -> None:
    assert refused(lambda: store.save(replace(ONE, user_handle=BOB.handle))) == "credential_already_registered"
    assert store.find_by_id(ONE.id) == ONE


def test_a_sign_in_is_recorded_only_over_the_count_it_saw(store: Any) -> None:
    assert not store.record_sign_in(ONE.id, expected_count=2, sign_count=9, used_at="t")
    assert not store.record_sign_in("bm9uZQ", expected_count=0, sign_count=9, used_at="t")
    assert store.find_by_id(ONE.id) == ONE
    assert store.record_sign_in(ONE.id, expected_count=3, sign_count=9, used_at="t")
    assert store.find_by_id(ONE.id) == replace(ONE, sign_count=9, last_used_at="t")
    assert store.find_by_id(TWO.id) == TWO


def test_a_clone_flag_lands_on_one_passkey(store: Any) -> None:
    store.flag_cloned(TWO.id, "t")
    store.flag_cloned("bm9uZQ", "t")
    assert store.find_by_id(TWO.id) == replace(TWO, cloned_at="t")
    assert store.find_by_id(BOBS.id) == BOBS


def test_rename_and_delete_check_the_owner(store: Any) -> None:
    assert not store.rename(ONE.id, BOB.handle, "x")
    assert store.delete(ONE.id, BOB.handle, keep_last=False) is DeleteOutcome.MISSING
    assert store.find_by_id(ONE.id) == ONE
    assert store.rename(ONE.id, ALICE.handle, None)
    assert store.find_by_id(ONE.id).name is None


def test_delete_keeps_the_last_when_asked(store: Any) -> None:
    assert store.delete(BOBS.id, BOB.handle, keep_last=True) is DeleteOutcome.LAST
    assert store.find_by_id(BOBS.id) == BOBS
    assert store.delete(ONE.id, ALICE.handle, keep_last=True) is DeleteOutcome.DELETED
    assert store.find_by_id(ONE.id) is None
    assert store.delete(TWO.id, ALICE.handle, keep_last=True) is DeleteOutcome.LAST
    assert store.delete(TWO.id, ALICE.handle, keep_last=False) is DeleteOutcome.DELETED


def test_sqlite_keeps_passkeys_for_the_next_start(tmp_path: Path) -> None:
    SqliteCredentialStore(tmp_path / "p.sqlite").save(ONE)
    assert SqliteCredentialStore(tmp_path / "p.sqlite").find_by_id(ONE.id) == ONE


@pytest.mark.parametrize("path", ["", ":memory:"])
def test_sqlite_refuses_a_database_every_connection_would_see_empty(path: str) -> None:
    for store in (SqliteChallengeStore, SqliteCredentialStore):
        with pytest.raises(ConfigurationError):
            store(path)


def test_a_locked_database_raises_rather_than_guessing(tmp_path: Path) -> None:
    store = SqliteChallengeStore(tmp_path / "p.sqlite", timeout=0.01)
    blocker = sqlite3.connect(tmp_path / "p.sqlite", isolation_level=None)
    try:
        blocker.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError):
            store.pull("x")
    finally:
        blocker.close()


@pytest.mark.parametrize("user", [ALICE.handle, None])
def test_challenges_come_back_once_and_expired_ones_are_swept(user: str | None, tmp_path: Path) -> None:
    clock = FakeClock(1000)
    for store in (MemoryChallengeStore(now=clock), SqliteChallengeStore(tmp_path / "p.sqlite", now=clock)):
        clock.at = 1000
        record = ChallengeRecord("Y2hhbA", CeremonyType.AUTHENTICATION, user, "digest", 2000)
        store.put("one", record)
        store.put("two", record)
        assert store.pull("one") == record
        assert store.pull("one") is None
        clock.at = 2000
        store.put("three", replace(record, expires_at=3000))
        assert store.pull("two") is None
        assert store.pull("three") is not None


PULL = """
import sys, time
from fancy_passkeys import SqliteChallengeStore
store = SqliteChallengeStore(sys.argv[1], now=lambda: 0, timeout=30)
print("ready", flush=True)
sys.stdin.readline()
print(sum(store.pull(f"h{n}") is not None for n in range(40)))
"""


def test_processes_racing_for_the_same_challenges_never_share_one(tmp_path: Path) -> None:
    path = tmp_path / "p.sqlite"
    store = SqliteChallengeStore(path, now=lambda: 0)
    for n in range(40):
        store.put(f"h{n}", ChallengeRecord("Y2hhbA", CeremonyType.REGISTRATION, None, "digest", 1000))
    racers = [
        subprocess.Popen(
            [sys.executable, "-c", PULL, str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        for _ in range(3)
    ]
    for racer in racers:
        assert racer.stdout is not None
        assert racer.stdout.readline() == "ready\n"
    for racer in racers:
        assert racer.stdin is not None
        racer.stdin.write("go\n")
        racer.stdin.flush()
    won = [int(racer.communicate()[0]) for racer in racers]
    assert sum(won) == 40
