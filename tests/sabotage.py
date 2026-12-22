"""Mutation sweep: remove one guard at a time and require the suite to notice.

A mutation that SURVIVES (the suite still passes) is a gap in the suite.

    python tests/sabotage.py

Each file is restored in a `finally`. The suite's output goes to a file and the
verdict is read from the exit code, never through a pipe.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "fancy_passkeys"

# (name, file, find, replace). `find` must occur exactly once.
MUTATIONS = [
    # Challenges
    (
        "a challenge from another session",
        "server.py",
        "if not hmac.compare_digest(record.session, digest):",
        "if False:",
    ),
    ("an expired challenge", "server.py", "if self._now() >= record.expires_at:", "if False:"),
    (
        "a challenge alive at its last millisecond",
        "server.py",
        "self._now() >= record.expires_at",
        "self._now() > record.expires_at",
    ),
    ("the time to live", "server.py", "challenge_ttl_seconds * 1000", "challenge_ttl_seconds * 2000"),
    ("a challenge for the other purpose", "server.py", "if record.type is not ceremony:", "if False:"),
    ("a state of any length", "server.py", "or not 0 < len(state) <= 128", ""),
    ("a store that answers something else", "server.py", "if not isinstance(record, ChallengeRecord):", "if False:"),
    (
        "an empty session",
        "server.py",
        "if not isinstance(session, str) or not session:",
        "if not isinstance(session, str):",
    ),
    (
        "the session stored openly",
        "server.py",
        'return hashlib.sha256(b"fancy-passkeys session\\0" + session.encode("utf-8", "surrogatepass")).hexdigest()',
        "return session",
    ),
    ("the state is the challenge", "server.py", "        state = self._random()\n", "        state = challenge\n"),
    ("a weak random source", "server.py", "if not isinstance(raw, bytes) or len(raw) != size:", "if False:"),
    (
        "memory: a challenge read twice",
        "stores.py",
        "return self._records.pop(handle, None)",
        "return self._records.get(handle)",
    ),
    (
        "memory: no bound",
        "stores.py",
        "if len(self._records) < self._max and self._records[oldest].expires_at > now:",
        "if self._records[oldest].expires_at > now:",
    ),
    (
        "memory: expired challenges stay",
        "stores.py",
        "if len(self._records) < self._max and self._records[oldest].expires_at > now:",
        "if len(self._records) < self._max:",
    ),
    ("memory: a bound of nothing", "stores.py", "if type(max_records) is not int or max_records <= 0:", "if False:"),
    (
        "sqlite: a challenge read twice",
        "sqlite.py",
        'connection.execute("DELETE FROM passkey_challenges WHERE handle = ?", (handle,))',
        "pass",
    ),
    (
        "sqlite: expired challenges stay",
        "sqlite.py",
        'connection.execute("DELETE FROM passkey_challenges WHERE expires_at <= ?", (self._now(),))',
        "pass",
    ),
    ("sqlite: no lock before reading", "sqlite.py", '"BEGIN IMMEDIATE"', '"BEGIN"'),
    ("sqlite: a private database per call", "sqlite.py", 'if self._path in ("", ":memory:"):', "if False:"),
    # Origins and the relying party
    ("any origin, before the lookup", "server.py", "if origin not in origins:", "if False:"),
    ("the origin checked by prefix", "server.py", "if origin not in origins:", "if not origin.startswith(origins):"),
    (
        "cross-origin frames",
        "ceremony.py",
        "verify_top_origin=reject_cross_origin",
        "verify_top_origin=lambda *_: True",
    ),
    (
        "a changed origin list is not read",
        "relying_party.py",
        "return source if isinstance(source, tuple) else self._validate(source())",
        "return source if isinstance(source, tuple) else tuple(source())",
    ),
    ("no origins", "relying_party.py", "or not origins:", "or False:"),
    ("an origin with a path", "relying_party.py", "_ORIGIN.fullmatch(origin)", "_ORIGIN.match(origin)"),
    ("a default port", "relying_party.py", "port == _DEFAULT_PORT[scheme] or ", ""),
    ("a port that does not exist", "relying_party.py", " or int(port) > 65535", ""),
    (
        "http on a public host",
        "relying_party.py",
        'if scheme != "https" and host != "localhost" and not host.endswith(".localhost"):',
        "if False:",
    ),
    (
        "a host that only ends in localhost",
        "relying_party.py",
        'host.endswith(".localhost")',
        'host.endswith("localhost")',
    ),
    (
        "an RP ID of another site",
        "relying_party.py",
        'if not verify_rp_id(self.id, f"{scheme}://{host}"):',
        "if False:",
    ),
    (
        "a public suffix as RP ID",
        "relying_party.py",
        'if not verify_rp_id(self.id, f"{scheme}://{host}"):',
        'if not ("." + host).endswith("." + self.id):',
    ),
    ("an IP address", "relying_party.py", 'if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1]):', "if False:"),
    (
        "a host that is no domain",
        "relying_party.py",
        "if not all(_LABEL.fullmatch(label) for label in labels):",
        "if False:",
    ),
    ("a nameless site", "relying_party.py", "if not is_text(name) or not name.strip():", "if False:"),
    # Verification
    ("any algorithm at registration", "ceremony.py", '"allowed_algorithms": list(self._policy.algorithms),', ""),
    (
        "a dropped algorithm at sign-in",
        "ceremony.py",
        "if stored is not None and key[3] not in self._policy.algorithms:",
        "if False:",
    ),
    (
        "user verification",
        "ceremony.py",
        "UserVerificationRequirement(self._policy.user_verification)",
        'UserVerificationRequirement("preferred")',
    ),
    (
        "backup flags at both ends",
        "ceremony.py",
        "if auth_data.is_backed_up() and not auth_data.is_backup_eligible():",
        "if False:",
    ),
    ("backup flags at registration", "ceremony.py", "            _check_backup_flags(auth_data)\n", ""),
    ("backup flags at sign-in", "ceremony.py", "            _check_backup_flags(parsed.auth_data)\n", ""),
    (
        "backup eligibility that changes",
        "ceremony.py",
        "if eligible is not None and eligible != parsed.auth_data.is_backup_eligible():",
        "if False:",
    ),
    (
        "unknown eligibility counts as none",
        "ceremony.py",
        "if eligible is not None and eligible !=",
        "if stored is not None and bool(eligible) !=",
    ),
    (
        "a vouched ID that differs",
        "ceremony.py",
        "if to_base64url(credential.credential_id) != parsed.credential_id:",
        "if False:",
    ),
    ("a statement nobody asked for", "ceremony.py", 'if self._policy.attestation == "none":', "if False:"),
    ("a statement of another format", "ceremony.py", "    if statement.fmt != fmt:", "    if False:"),
    (
        "a statement that does not verify",
        "ceremony.py",
        "    Attestation.for_type(fmt)().verify(statement.att_stmt, statement.auth_data, client_data_hash)\n",
        "",
    ),
    (
        "the policy's attestation",
        "ceremony.py",
        "attestation=AttestationConveyancePreference(self._policy.attestation),",
        "",
    ),
    (
        "no check for an unknown passkey",
        "ceremony.py",
        "            candidate = AttestedCredentialData.create",
        "            if stored is None:\n                return\n            candidate = AttestedCredentialData.create",
    ),
    # Reading what the browser sent
    ("base64url with junk", "encoding.py", "_BASE64URL.fullmatch(value) is None", "False"),
    ("base64url with spare bits", "encoding.py", "if to_base64url(raw) != value:", "if False:"),
    (
        "half a surrogate pair",
        "encoding.py",
        "    except UnicodeEncodeError:\n        return False",
        "    except UnicodeEncodeError:\n        return True",
    ),
    ("rawId that differs", "ceremony.py", 'if raw.get("rawId") != credential_id:', "if False:"),
    ("another credential type", "ceremony.py", 'if raw.get("type") != "public-key":', "if False:"),
    ("an origin that is no text", "ceremony.py", "if not isinstance(client_data.origin, str):", "if False:"),
    (
        "oversized fields",
        "ceremony.py",
        "if not isinstance(value, str) or len(value) > limit:",
        "if not isinstance(value, str):",
    ),
    ("a format that is no text", "ceremony.py", "if not isinstance(attestation.fmt, str):", "if False:"),
    ("too many transports", "ceremony.py", " or len(value) > MAX_TRANSPORTS:", ":"),
    ("long transports", "ceremony.py", "is_text(item) and 0 < len(item) <= MAX_TRANSPORT for", "is_text(item) for"),
    ("transports that are no text", "ceremony.py", "all(is_text(item) and 0 <", "all(0 <"),
    (
        "a hostile registration as a crash",
        "ceremony.py",
        "    except Exception as error:\n        # Hostile",
        "    except ValueError as error:\n        # Hostile",
    ),
    ("bodies over the limit", "http.py", "if len(body) > MAX_BODY:", "if False:"),
    (
        "a body nested too deep",
        "http.py",
        "except (ValueError, RecursionError) as error:",
        "except ValueError as error:",
    ),
    ("a body that is no object", "http.py", "    if not isinstance(body, Mapping):", "    if False:"),
    ("a long passkey name", "server.py", " or len(name) > MAX_NAME:", ":"),
    ("a passkey name that is no text", "server.py", "if not isinstance(name, str) or not is_text(name) or", "if"),
    ("a long email", "http.py", " or len(email) > MAX_EMAIL)", ")"),
    ("an email that is no text", "http.py", "not isinstance(email, str) or not is_text(email) or", ""),
    # Whose passkey
    ("registration for another account", "server.py", "if record.user_handle != user_handle:", "if False:"),
    (
        "a passkey registered twice",
        "server.py",
        "if self._credentials.find_by_id(parsed.credential_id) is not None:",
        "if False:",
    ),
    ("memory: a taken id is overwritten", "stores.py", "if credential.id in self._credentials:", "if False:"),
    ("sqlite: a taken id is reported saved", "sqlite.py", "if added != 1:", "if False:"),
    (
        "sign-in for another account",
        "server.py",
        "if claimed != stored.user_handle or parsed.user_handle not in (None, stored.user_handle):",
        "if False:",
    ),
    ("a missing user handle", "server.py", "if claimed != stored.user_handle or parsed", "if parsed"),
    ("a wrong handle beside a username", "server.py", " or parsed.user_handle not in (None, stored.user_handle):", ":"),
    ("an unverified assertion", "server.py", "        if failure is not None:\n            raise failure\n", ""),
    (
        "user verification reported from the past",
        "server.py",
        "parsed.auth_data.is_user_verified()",
        "credential.uv_initialized",
    ),
    # Copy detection
    ("a copied passkey", "server.py", 'if self.policy.counter_policy == "reject":', "if False:"),
    ("a copy that leaves no trace", "server.py", "                self._credentials.flag_cloned(stored.id, at)\n", ""),
    ("ignore still flags", "server.py", ' and self.policy.counter_policy != "ignore":', ":"),
    ("an equal count", "policy.py", "and new <= stored", "and new < stored"),
    ("a count that falls to zero", "policy.py", "(stored > 0 or new > 0)", "new > 0"),
    ("passkeys that never count", "policy.py", "(stored > 0 or new > 0) and ", ""),
    (
        "memory: the count moved meanwhile",
        "stores.py",
        "if found is None or found.sign_count != expected_count:",
        "if found is None:",
    ),
    (
        "sqlite: the count moved meanwhile",
        "sqlite.py",
        '"WHERE credential_id = ? AND sign_count = ?",\n                (sign_count, used_at, credential_id, expected_count),',
        '"WHERE credential_id = ?",\n                (sign_count, used_at, credential_id),',
    ),
    (
        "a lost race counts as recorded",
        "server.py",
        "            # Somebody else signed in with it",
        "            return stored\n            # Somebody else signed in with it",
    ),
    (
        "a passkey deleted meanwhile",
        "server.py",
        "if fresh is None or (fresh.user_handle, fresh.public_key) != (stored.user_handle, stored.public_key):",
        "if fresh is None:\n                return stored\n            if False:",
    ),
    (
        "a passkey replaced meanwhile",
        "server.py",
        "if fresh is None or (fresh.user_handle, fresh.public_key) != (stored.user_handle, stored.public_key):",
        "if fresh is None:",
    ),
    # Enumeration
    (
        "codes that say too much",
        "errors.py",
        "return PasskeyErrorCode.VERIFICATION_FAILED if self.code in _REDACTED else self.code",
        "return self.code",
    ),
    (
        "messages that say too much",
        "errors.py",
        "self._message is not None and wire is self.code",
        "self._message is not None",
    ),
    (
        "passkeys listed for a typed name",
        "server.py",
        "user_handle is not None and self._list_for_username",
        "user_handle is not None",
    ),
    ("the listing setting ignored", "server.py", "user_handle is not None and self._list_for_username", "False"),
    (
        "listing on by default",
        "server.py",
        "list_credentials_for_username: bool = False",
        "list_credentials_for_username: bool = True",
    ),
    (
        "a listing setting of any type",
        "server.py",
        "if not isinstance(list_credentials_for_username, bool):",
        "if False:",
    ),
    (
        "an unknown name is not bound",
        "server.py",
        "return self._start_authentication(bound, allowed, session)",
        "return self._start_authentication(bound if user_handle else None, allowed, session)",
    ),
    (
        "more work for a known name",
        "server.py",
        "        listed = user_handle is not None and",
        "        if user_handle:\n            self._credentials.find_by_user_handle(bound)\n        listed = user_handle is not None and",
    ),
    (
        "less work for an unknown passkey",
        "server.py",
        "        failure: PasskeyError | None = None\n",
        "        if stored is None:\n            raise PasskeyError(PasskeyErrorCode.UNKNOWN_CREDENTIAL)\n        failure: PasskeyError | None = None\n",
    ),
    # Management
    ("the last passkey", "server.py", "keep_last=allow_last is not True", "keep_last=False"),
    ("a truthy allow_last", "server.py", "keep_last=allow_last is not True", "keep_last=not allow_last"),
    ("a truthy allowLast in a body", "http.py", 'data.get("allowLast") is True', 'bool(data.get("allowLast"))'),
    ("a failed delete reads as done", "server.py", "if outcome is not DeleteOutcome.DELETED:", "if False:"),
    ("memory: the last passkey", "stores.py", "if keep_last and len(owned) == 1:", "if False:"),
    ("sqlite: the last passkey", "sqlite.py", "if keep_last and len(owned) == 1:", "if False:"),
    (
        "memory: anyone deletes",
        "stores.py",
        "if credential_id not in (credential.id for credential in owned):",
        "if credential_id not in self._credentials:",
    ),
    (
        "sqlite: anyone deletes",
        "sqlite.py",
        "            if credential_id not in owned:\n                return DeleteOutcome.MISSING\n",
        "",
    ),
    (
        "memory: anyone renames",
        "stores.py",
        "if found is None or found.user_handle != user_handle:",
        "if found is None:",
    ),
    (
        "sqlite: anyone renames",
        "sqlite.py",
        '"UPDATE passkey_credentials SET name = ? WHERE credential_id = ? AND user_handle = ?",\n                (name, credential_id, user_handle),',
        '"UPDATE passkey_credentials SET name = ? WHERE credential_id = ?",\n                (name, credential_id),',
    ),
    # Host hooks
    (
        "no current_user hook",
        "http.py",
        '            _unbound("current_user")\n',
        "            raise _UnauthenticatedError\n",
    ),
    (
        "nobody signed in",
        "http.py",
        "        if user is None:\n            raise _UnauthenticatedError\n",
        "        if user is None:\n            _unbound('current_user')\n",
    ),
    ("no session hook", "http.py", '            _unbound("session")\n', '            return "shared"\n'),
    ("an empty session from the hook", "http.py", 'if session is None or session == "":', "if session is None:"),
    (
        "options without on_authenticated",
        "http.py",
        '            if self._on_authenticated is None:\n                _unbound("on_authenticated")\n            session = self._session_of(request)\n            email',
        "            session = self._session_of(request)\n            email",
    ),
    (
        "on_authenticated says no",
        "http.py",
        "            if user is None:\n                raise PasskeyError(PasskeyErrorCode.UNKNOWN_CREDENTIAL)\n",
        "            if user is None:\n                user = {}\n",
    ),
    (
        "on_authenticated returns anything",
        "http.py",
        "            if not isinstance(user, Mapping):\n                raise TypeError(",
        "            if not isinstance(user, Mapping):\n                user = {}\n            if False:\n                raise TypeError(",
    ),
    (
        "current_user returns anything",
        "http.py",
        "if user is not None and not isinstance(user, PasskeyUser):",
        "if False:",
    ),
    ("async hooks", "http.py", "if inspect.iscoroutinefunction(hook):", "if False:"),
    ("hooks that are no function", "http.py", "if not callable(hook):", "if False:"),
    (
        "silent refusals",
        "http.py",
        '    logger.warning("fancy-passkeys: `%s` is not set, so the request was refused.", hook)\n',
        "",
    ),
    ("responses a cache may keep", "http.py", '{"Cache-Control": "no-store"}', "{}"),
    (
        "the public key in a summary",
        "types.py",
        '            "name": self.name,\n',
        '            "name": self.name,\n            "publicKey": self.public_key,\n',
    ),
    # Configuration
    ("a misspelt policy", "policy.py", "    if value not in allowed:", "    if False:"),
    ("a time of zero", "policy.py", "if type(value) is not int or value <= 0:", "if type(value) is not int:"),
    ("a time that is no number", "policy.py", "if type(value) is not int or value <= 0:", "if value <= 0:"),
    ("no algorithms", "policy.py", " or not self.algorithms:", ":"),
    ("an algorithm nobody verifies", "policy.py", "or algorithm not in SUPPORTED_ALGORITHMS:", "or False:"),
    ("an algorithm twice", "policy.py", "if len(set(self.algorithms)) != len(self.algorithms):", "if False:"),
    ("long user handles", "types.py", "if len(raw) > MAX_USER_HANDLE_BYTES:", "if False:"),
    ("nameless users", "types.py", "if not is_text(self.name) or not self.name.strip():", "if False:"),
    ("display names that are no text", "types.py", "if not is_text(self.display_name):", "if False:"),
    # Login certificates
    (
        "credentials in claims",
        "certificates.py",
        "if stripped is not None and is_sensitive_claim_key(key):",
        "if False:",
    ),
    (
        "floats in claims",
        "certificates.py",
        '    raise ValueError(f"The value at {path} has no agreed',
        '    return value\n    raise ValueError(f"The value at {path} has no agreed',
    ),
    ("integers past 2^53", "certificates.py", "if abs(value) > _MAX_SAFE_INTEGER:", "if False:"),
    ("digit keys", "certificates.py", "(?!-?[0-9]+\\Z)", ""),
    ("claim text that is no Unicode", "certificates.py", "        if not is_text(value):", "        if False:"),
    (
        "a certificate missing a fact",
        "certificates.py",
        "if not all((issued_at, rp_id, credential_id, user_handle)):",
        "if False:",
    ),
    ("a certificate without a nonce", "certificates.py", "if _NONCE.fullmatch(nonce) is None:", "if False:"),
    (
        "a token that does not match",
        "certificates.py",
        "return hmac.compare_digest(login_certificate_token(value), token)",
        "return True",
    ),
    ("a certificate of another type", "certificates.py", 'value.get("type") != LOGIN_CERTIFICATE_TYPE or ', ""),
    ("a certificate of another version", "certificates.py", "if version != LOGIN_CERTIFICATE_VERSION:", "if False:"),
    ("a version that is True", "certificates.py", " or type(version) is not int:", ":"),
    ("ceremonies nobody runs", "certificates.py", "except ValueError as error:", "except KeyError as error:"),
    (
        "certificates for every ceremony",
        "server.py",
        "if options is None or ceremony not in options.ceremonies:",
        "if options is None:",
    ),
]


def run_suite() -> int:
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as log:
        path = log.name
    with open(path, "w", encoding="utf-8") as out:
        code = subprocess.call(
            [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"],
            cwd=ROOT,
            stdout=out,
            stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"},
        )
    os.unlink(path)
    return code


def main() -> int:
    if run_suite() != 0:
        print("The unmutated suite fails; fix that before reading any mutation result.")
        return 1
    survived = []
    for name, file, find, replace in MUTATIONS:
        target = SRC / file
        original = target.read_bytes()
        source = original.decode("utf-8")
        if source.count(find) != 1:
            print(f"STALE  {name}: the text to mutate occurs {source.count(find)} times in {file}")
            survived.append(name)
            continue
        try:
            target.write_bytes(source.replace(find, replace).encode("utf-8"))
            code = run_suite()
        finally:
            target.write_bytes(original)
        # 1 is "tests failed". Anything else (a collection error) proves nothing.
        caught = code == 1
        print(f"{'caught' if caught else f'SURVIVED ({code})':8} {name}")
        if not caught:
            survived.append(name)
    print(f"\n{len(MUTATIONS) - len(survived)} of {len(MUTATIONS)} mutations caught")
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
