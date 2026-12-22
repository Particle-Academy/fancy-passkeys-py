# fancy-passkeys

**Passkey sign-in for any Python web app**: registration, sign-in and management, with
one call per route. It issues the challenges, uses each one once, stores the passkeys,
notices copied ones, and answers a stranger without saying who has an account.

Python twin of `particle-academy/fancy-passkeys` (PHP) and
`@particle-academy/fancy-passkeys` (Node), with the same JSON. The browser side is
`@particle-academy/fancy-passkeys-ui`. All WebAuthn verification is done by
[python-fido2](https://github.com/Yubico/python-fido2); there is no cryptography here.

```python
from fancy_passkeys import (
    PasskeyHandlers,
    PasskeyServer,
    PasskeyUser,
    RelyingParty,
    SqliteChallengeStore,
    SqliteCredentialStore,
)

USERS = {"dXNlci1oYW5kbGUtb2YtMzItcmFuZG9tLWJ5dGVzISE": {"name": "Ada"}}

server = PasskeyServer(
    RelyingParty("example.com", "Example App", ["https://example.com"]),
    challenges=SqliteChallengeStore("passkeys.sqlite"),
    credentials=SqliteCredentialStore("passkeys.sqlite"),
)


def current_user(request):
    handle = request["user"]
    return PasskeyUser(handle, USERS[handle]["name"]) if handle else None


def on_authenticated(result, request):
    request["user"] = result.user_handle  # sign them in, and give them a new session id
    return USERS.get(result.user_handle)


passkeys = PasskeyHandlers(
    server,
    session=lambda request: request["session"],
    current_user=current_user,
    on_authenticated=on_authenticated,
)

request = {"session": "a-random-session-id", "user": None}
answer = passkeys.login_options(request, b"{}")
print(answer.status)  # 200
print(answer.body["publicKey"]["rpId"])  # example.com
print(passkeys.register_options(request).status)  # 401
```

<!-- fancy-agents-note:start -->
> **For agents.** This package is not listed on the Fancy MCP catalog server
> yet. The server, `https://ui.particle.academy/mcp` (streamable HTTP, no API key; MCP id
> `fancy-ui`), lists the released Fancy packages with install commands and
> docs. How an agent installs and uses this package is in [AGENTS.md](https://github.com/Particle-Academy/fancy-passkeys-py/blob/main/AGENTS.md).
<!-- fancy-agents-note:end -->

## Install

```bash
pip install fancy-passkeys
```

Python 3.11 or newer. One dependency, listed [below](#dependency).

## What your app provides

| You provide | Why |
|---|---|
| **Your site**: `RelyingParty` | The domain passkeys belong to, and the exact origins that may use them. Never take these from a request. |
| **A session**: `session(request)` | Text that identifies the browser session, before sign-in too. A challenge only works in the session it was made for. |
| **Users**: `current_user`, `on_authenticated` | The package has no users. Each has a `handle`: 32 random bytes as base64url, made once and kept. |
| **Storage** | SQLite for one machine, memory for tests, or your own database behind two small protocols. |
| **Routes** | Call a handler, send back its `status`, `body` and `headers`. Examples for FastAPI, Flask and Django are in [AGENTS.md](https://github.com/Particle-Academy/fancy-passkeys-py/blob/main/AGENTS.md). |
| **CSRF protection and rate limits** | As for any other sign-in route. |

A hook you leave out refuses what needs it.

## Safety

- **Challenges** are 32 random bytes, work once, expire after 5 minutes, and belong to
  one browser session and one purpose. Two requests racing for one have one winner.
- **Origins** must match exactly. The domain must be yours: `com` is refused, and so is
  plain http outside localhost. A page that shows yours in a frame from another site
  cannot use passkeys.
- **A passkey** goes only to the account that started, is registered once across all
  users, and signs in only its owner.
- **A sign count that goes backwards** refuses the sign-in and marks the passkey, because
  it may have been copied. Most synced passkeys have no count, and then there is nothing
  to compare.
- **Refusals look the same.** An unknown passkey, a wrong owner, a bad signature and a
  copy all answer `verification_failed`, after the same steps. Your log has the exact code.
- **Sign-in by email** answers every email with the same bytes apart from `state` and
  `challenge`, and lists no passkeys. Only that account can finish. How long your own lookup
  takes is not covered.
- **The last passkey** on an account is not deleted unless you ask for that.
- **Bad configuration raises** when the app starts, instead of weakening a check.

What it cannot do for you: decide who may add a passkey (ask for a fresh sign-in first),
offer another way in when a device is lost, or say which device made a passkey. It
checks an attestation statement when you ask for one, but not whether to trust its maker.

## Dependency

| Package | Version, released | Licence | Needed by |
|---|---|---|---|
| [fido2](https://pypi.org/project/fido2/) (Yubico) | 2.3.0, 2026-12-08 | BSD-2-Clause | this package, `>=2.3,<3` |
| cryptography | 51.0.1, 2026-12-04 | Apache-2.0 or BSD-3-Clause | fido2 |
| cffi | 2.1.1, 2026-08-03 | MIT-0 | cryptography |
| pycparser | 3.12, 2026-10-22 | BSD-3-Clause | cffi |

As of 2026-12-22. Details are in [NOTICE](https://github.com/Particle-Academy/fancy-passkeys-py/blob/main/NOTICE).

## Parity

The options sent to the browser, the error codes and the login certificates are checked
against the fixture files the PHP and Node packages use, byte for byte. 35 recorded
ceremonies, with six signature algorithms, end the same in all three packages: the same
answer, and the same passkey stored. How to repeat that is in
[CONTRIBUTING.md](https://github.com/Particle-Academy/fancy-passkeys-py/blob/main/CONTRIBUTING.md).

MIT.
