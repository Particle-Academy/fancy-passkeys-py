"""Both stores on SQLite, from the standard library. Safe across threads and across the
processes of one machine: every write holds SQLite's write lock from its first read.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from .errors import ConfigurationError, PasskeyError, PasskeyErrorCode
from .stores import Clock, DeleteOutcome, system_clock
from .types import CeremonyType, ChallengeRecord, StoredCredential

_CHALLENGES = """
CREATE TABLE IF NOT EXISTS passkey_challenges (
    handle TEXT PRIMARY KEY,
    challenge TEXT NOT NULL,
    type TEXT NOT NULL,
    user_handle TEXT,
    session TEXT NOT NULL,
    expires_at INTEGER NOT NULL
)
"""

_CREDENTIALS = """
CREATE TABLE IF NOT EXISTS passkey_credentials (
    id INTEGER PRIMARY KEY,
    credential_id TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    user_handle TEXT NOT NULL,
    sign_count INTEGER NOT NULL,
    transports TEXT NOT NULL,
    aaguid TEXT NOT NULL,
    backed_up INTEGER NOT NULL,
    backup_eligible INTEGER,
    uv_initialized INTEGER NOT NULL,
    attestation_format TEXT NOT NULL,
    name TEXT,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    cloned_at TEXT
)
"""

_COLUMNS = (
    "credential_id, public_key, user_handle, sign_count, transports, aaguid, backed_up, "
    "backup_eligible, uv_initialized, attestation_format, name, created_at, last_used_at, cloned_at"
)


class _Database:
    def __init__(self, path: str | os.PathLike[str], *schema: str, timeout: float = 5.0) -> None:
        self._path = os.fspath(path)
        self._timeout = timeout
        # Each operation opens its own connection, and each would see its own empty
        # database: every challenge would be "not found".
        if self._path in ("", ":memory:"):
            raise ConfigurationError("The SQLite stores need a file. In memory, use the Memory stores.")
        with self._transaction() as connection:
            for statement in schema:
                connection.execute(statement)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._path, timeout=self._timeout, isolation_level=None)
        try:
            # IMMEDIATE takes the write lock now, so nobody writes between our read and
            # our write.
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        finally:
            connection.close()


class SqliteChallengeStore(_Database):
    def __init__(self, path: str | os.PathLike[str], *, now: Clock = system_clock, timeout: float = 5.0) -> None:
        self._now = now
        index = "CREATE INDEX IF NOT EXISTS passkey_challenges_expires_at ON passkey_challenges (expires_at)"
        super().__init__(path, _CHALLENGES, index, timeout=timeout)

    def put(self, handle: str, record: ChallengeRecord) -> None:
        with self._transaction() as connection:
            connection.execute("DELETE FROM passkey_challenges WHERE expires_at <= ?", (self._now(),))
            connection.execute(
                "INSERT INTO passkey_challenges VALUES (?, ?, ?, ?, ?, ?)",
                (
                    handle,
                    record.challenge,
                    record.type.value,
                    record.user_handle,
                    record.session,
                    record.expires_at,
                ),
            )

    def pull(self, handle: str) -> ChallengeRecord | None:
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT challenge, type, user_handle, session, expires_at FROM passkey_challenges WHERE handle = ?",
                (handle,),
            ).fetchone()
            connection.execute("DELETE FROM passkey_challenges WHERE handle = ?", (handle,))
        if row is None:
            return None
        return ChallengeRecord(row[0], CeremonyType(row[1]), row[2], row[3], row[4])


class SqliteCredentialStore(_Database):
    def __init__(self, path: str | os.PathLike[str], *, timeout: float = 5.0) -> None:
        index = "CREATE INDEX IF NOT EXISTS passkey_credentials_user_handle ON passkey_credentials (user_handle)"
        super().__init__(path, _CREDENTIALS, index, timeout=timeout)

    def find_by_id(self, credential_id: str) -> StoredCredential | None:
        with self._transaction() as connection:
            row = connection.execute(
                f"SELECT {_COLUMNS} FROM passkey_credentials WHERE credential_id = ?", (credential_id,)
            ).fetchone()
        return None if row is None else _credential(row)

    def find_by_user_handle(self, user_handle: str) -> list[StoredCredential]:
        with self._transaction() as connection:
            rows = connection.execute(
                f"SELECT {_COLUMNS} FROM passkey_credentials WHERE user_handle = ? ORDER BY id", (user_handle,)
            ).fetchall()
        return [_credential(row) for row in rows]

    def save(self, credential: StoredCredential) -> None:
        eligible = credential.backup_eligible
        values = (
            credential.id,
            credential.public_key,
            credential.user_handle,
            credential.sign_count,
            json.dumps(list(credential.transports)),
            credential.aaguid,
            int(credential.backed_up),
            None if eligible is None else int(eligible),
            int(credential.uv_initialized),
            credential.attestation_format,
            credential.name,
            credential.created_at,
            credential.last_used_at,
            credential.cloned_at,
        )
        with self._transaction() as connection:
            # Only a taken id is skipped. Any other constraint still raises.
            added = connection.execute(
                f"INSERT INTO passkey_credentials ({_COLUMNS}) VALUES ({', '.join('?' * len(values))}) "
                "ON CONFLICT (credential_id) DO NOTHING",
                values,
            ).rowcount
        if added != 1:
            raise PasskeyError(PasskeyErrorCode.CREDENTIAL_ALREADY_REGISTERED)

    def record_sign_in(self, credential_id: str, *, expected_count: int, sign_count: int, used_at: str) -> bool:
        with self._transaction() as connection:
            changed = connection.execute(
                "UPDATE passkey_credentials SET sign_count = ?, last_used_at = ? "
                "WHERE credential_id = ? AND sign_count = ?",
                (sign_count, used_at, credential_id, expected_count),
            ).rowcount
        return changed == 1

    def flag_cloned(self, credential_id: str, at: str) -> None:
        with self._transaction() as connection:
            connection.execute(
                "UPDATE passkey_credentials SET cloned_at = ? WHERE credential_id = ?", (at, credential_id)
            )

    def rename(self, credential_id: str, user_handle: str, name: str | None) -> bool:
        with self._transaction() as connection:
            changed = connection.execute(
                "UPDATE passkey_credentials SET name = ? WHERE credential_id = ? AND user_handle = ?",
                (name, credential_id, user_handle),
            ).rowcount
        return changed == 1

    def delete(self, credential_id: str, user_handle: str, *, keep_last: bool) -> DeleteOutcome:
        with self._transaction() as connection:
            owned = [
                row[0]
                for row in connection.execute(
                    "SELECT credential_id FROM passkey_credentials WHERE user_handle = ?", (user_handle,)
                )
            ]
            if credential_id not in owned:
                return DeleteOutcome.MISSING
            if keep_last and len(owned) == 1:
                return DeleteOutcome.LAST
            connection.execute("DELETE FROM passkey_credentials WHERE credential_id = ?", (credential_id,))
        return DeleteOutcome.DELETED


def _credential(row: tuple[object, ...]) -> StoredCredential:
    values = dict(zip(_COLUMNS.split(", "), row, strict=True))
    eligible = values["backup_eligible"]
    return StoredCredential(
        id=str(values["credential_id"]),
        public_key=str(values["public_key"]),
        user_handle=str(values["user_handle"]),
        sign_count=int(str(values["sign_count"])),
        transports=tuple(json.loads(str(values["transports"]))),
        aaguid=str(values["aaguid"]),
        backed_up=bool(values["backed_up"]),
        backup_eligible=None if eligible is None else bool(eligible),
        uv_initialized=bool(values["uv_initialized"]),
        attestation_format=str(values["attestation_format"]),
        name=_optional(values["name"]),
        created_at=str(values["created_at"]),
        last_used_at=_optional(values["last_used_at"]),
        cloned_at=_optional(values["cloned_at"]),
    )


def _optional(value: object) -> str | None:
    return None if value is None else str(value)
