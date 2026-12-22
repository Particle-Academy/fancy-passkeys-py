"""Unpadded base64url, read strictly, and the canonical JSON a login certificate hashes."""

from __future__ import annotations

import json
import re
from base64 import urlsafe_b64decode, urlsafe_b64encode
from typing import Any

_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


def to_base64url(raw: bytes) -> str:
    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def from_base64url(value: object) -> bytes:
    """Decode, or raise ValueError. One value has exactly one spelling: padding, other
    characters and spare bits are refused, so two different strings are never the same id.
    """
    if not isinstance(value, str) or _BASE64URL.fullmatch(value) is None:
        raise ValueError("Not a non-empty, unpadded base64url string.")
    raw = urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if to_base64url(raw) != value:
        raise ValueError("Not a canonical base64url string.")
    return raw


def is_text(value: object) -> bool:
    """A str that can be written as UTF-8. JSON can carry half a surrogate pair, which
    a database driver would raise on.
    """
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def canonical_json(value: Any) -> str:
    """The kit's canonical JSON: keys sorted, no spaces, nothing escaped that need not be.
    Restrict keys to ASCII and refuse floats first, as `certificates.py` does.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
