"""Where challenges and passkeys live. Implement the two protocols on your own database,
or use `sqlite.py`.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import replace
from enum import StrEnum
from typing import Protocol

from .errors import ConfigurationError, PasskeyError, PasskeyErrorCode
from .types import ChallengeRecord, StoredCredential

Clock = Callable[[], int]


def system_clock() -> int:
    """Epoch milliseconds."""
    return time.time_ns() // 1_000_000


class DeleteOutcome(StrEnum):
    DELETED = "deleted"
    # No such passkey on this account, whoever else may have it.
    MISSING = "missing"
    # It is the account's only one and `keep_last` was asked for.
    LAST = "last"


class ChallengeStore(Protocol):
    def put(self, handle: str, record: ChallengeRecord) -> None: ...

    def pull(self, handle: str) -> ChallengeRecord | None:
        """Read AND delete, as one atomic step across every process.

        When two requests pull the same handle, exactly one may get the record. This is
        what stops a captured response from being used twice. Redis has GETDEL; in SQL
        use DELETE ... RETURNING, or a transaction that locks the row.
        """


class CredentialStore(Protocol):
    def find_by_id(self, credential_id: str) -> StoredCredential | None:
        """Across all users."""

    def find_by_user_handle(self, user_handle: str) -> Iterable[StoredCredential]:
        """Oldest first."""

    def save(self, credential: StoredCredential) -> None:
        """Insert, or raise `PasskeyError("credential_already_registered")` when any user
        has that id. Put a UNIQUE index on the id: a check before an insert can race.
        """

    def record_sign_in(self, credential_id: str, *, expected_count: int, sign_count: int, used_at: str) -> bool:
        """Set the sign count and last use, only if the stored count is still
        `expected_count`. One atomic step (UPDATE ... WHERE sign_count = ?). False when
        nothing was updated.
        """

    def flag_cloned(self, credential_id: str, at: str) -> None: ...

    def rename(self, credential_id: str, user_handle: str, name: str | None) -> bool:
        """False when this account has no such passkey."""

    def delete(self, credential_id: str, user_handle: str, *, keep_last: bool) -> DeleteOutcome:
        """Delete it if this account has it. With `keep_last`, count and delete in one
        atomic step, or two requests can remove the last two passkeys together.
        """


class MemoryChallengeStore:
    """For tests and an app that runs as ONE process. Safe across threads."""

    def __init__(self, *, now: Clock = system_clock, max_records: int = 100_000) -> None:
        if type(max_records) is not int or max_records <= 0:
            raise ConfigurationError("max_records must be a whole number above 0.")
        self._now = now
        self._max = max_records
        self._guard = threading.Lock()
        self._records: dict[str, ChallengeRecord] = {}

    def put(self, handle: str, record: ChallengeRecord) -> None:
        with self._guard:
            now = self._now()
            # Oldest first, so this stops at the first one still alive.
            while self._records:
                oldest = next(iter(self._records))
                if len(self._records) < self._max and self._records[oldest].expires_at > now:
                    break
                del self._records[oldest]
            self._records[handle] = record

    def pull(self, handle: str) -> ChallengeRecord | None:
        with self._guard:
            return self._records.pop(handle, None)

    def __len__(self) -> int:
        return len(self._records)


class MemoryCredentialStore:
    """For tests and demos: everything is gone after a restart. Safe across threads."""

    def __init__(self, seed: Iterable[StoredCredential] = ()) -> None:
        self._guard = threading.Lock()
        self._credentials = {credential.id: credential for credential in seed}

    def find_by_id(self, credential_id: str) -> StoredCredential | None:
        with self._guard:
            return self._credentials.get(credential_id)

    def find_by_user_handle(self, user_handle: str) -> list[StoredCredential]:
        with self._guard:
            return self._owned(user_handle)

    def save(self, credential: StoredCredential) -> None:
        with self._guard:
            if credential.id in self._credentials:
                raise PasskeyError(PasskeyErrorCode.CREDENTIAL_ALREADY_REGISTERED)
            self._credentials[credential.id] = credential

    def record_sign_in(self, credential_id: str, *, expected_count: int, sign_count: int, used_at: str) -> bool:
        with self._guard:
            found = self._credentials.get(credential_id)
            if found is None or found.sign_count != expected_count:
                return False
            self._credentials[credential_id] = replace(found, sign_count=sign_count, last_used_at=used_at)
            return True

    def flag_cloned(self, credential_id: str, at: str) -> None:
        with self._guard:
            found = self._credentials.get(credential_id)
            if found is not None:
                self._credentials[credential_id] = replace(found, cloned_at=at)

    def rename(self, credential_id: str, user_handle: str, name: str | None) -> bool:
        with self._guard:
            found = self._credentials.get(credential_id)
            if found is None or found.user_handle != user_handle:
                return False
            self._credentials[credential_id] = replace(found, name=name)
            return True

    def delete(self, credential_id: str, user_handle: str, *, keep_last: bool) -> DeleteOutcome:
        with self._guard:
            owned = self._owned(user_handle)
            if credential_id not in (credential.id for credential in owned):
                return DeleteOutcome.MISSING
            if keep_last and len(owned) == 1:
                return DeleteOutcome.LAST
            del self._credentials[credential_id]
            return DeleteOutcome.DELETED

    def _owned(self, user_handle: str) -> list[StoredCredential]:
        return [credential for credential in self._credentials.values() if credential.user_handle == user_handle]
