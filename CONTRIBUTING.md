# Contributing to fancy-passkeys (Python)

Notes for anyone, human or agent, working ON this package's code. How to USE the
package is in [AGENTS.md](./AGENTS.md); what it is, is in [README.md](./README.md).
`CLAUDE.md` is a symlink to this file, so Claude Code reads these notes when it
works in this repo.

The Python twin of `particle-academy/fancy-passkeys` (PHP) and
`@particle-academy/fancy-passkeys` (Node). Process rules live in the envelope's
`RULES.md` and are not repeated here.

## Where things are

- `ceremony.py`: the only file that touches python-fido2. Reads what the browser sent,
  within limits, and has it verified.
- `server.py`: `PasskeyServer`. Challenges, whose passkey it is, sign counts,
  management.
- `http.py`: `PasskeyHandlers`, the routes as plain functions, and the host's hooks.
- `stores.py`, `sqlite.py`: the two store protocols, in memory and on SQLite.
- `relying_party.py`, `policy.py`, `types.py`: configuration and records, checked when made.
- `errors.py`: the closed set of codes, and which of them a client never sees.
- `certificates.py`, `encoding.py`: login certificates, base64url, canonical JSON.
- `tests/support.py` is a software authenticator. `tests/ceremonies.py` runs one recorded ceremony.

## Invariants a change must keep

- **No cryptography here.** python-fido2 verifies. If it cannot do something, neither can we.
- **The challenge is pulled before the response is read.** Any other order lets a captured
  response be used again.
- **A challenge is bound** to its session, its purpose and, when known, its account.
- **The origin is checked before the passkey is looked up**, so that answer says nothing
  about which passkeys exist.
- **A typed name gets the same bytes whoever it is**, apart from `state` and `challenge`, and no
  passkey is looked up for it. Do not fill the list with anything made up: real entries differ
  in count, length and transports. `list_credentials_for_username` gives this up, on purpose.
- **An unknown passkey costs the same steps as a known one**: the same store calls and one
  signature check, against a public key nobody uses. The stand-in is ES256, so against an RSA
  or EdDSA passkey the time is close and not equal.
- **Nothing about a stored passkey reaches a client before its signature verified**, and
  nothing is written before then either, the clone mark included.
- **A sign count moves by compare-and-set.** On a lost race the new count is read and judged
  again.
- **Hosts' mistakes raise `ConfigurationError` or `TypeError`** and never become a refusal, so
  they are found. A client's mistakes are always a `PasskeyError`, whatever the bytes.
- **Hooks that are missing refuse.**
- **Keys on the wire are camelCase**, as in the twins. Only the Python API is snake_case.
- **One runtime dependency**, proven by a CI job. python-fido2 was approved for this package
  only. A new one needs its own approval.

## What python-fido2 leaves to us

Read this before raising its version range:

- storing challenges, sign counts, and that a passkey is registered once;
- that `id`, `rawId` and the ID the authenticator vouched for are the same;
- strict base64url and size limits;
- that backup flags make sense and eligibility never changes;
- refusing a statement when the policy asked for none;
- refusing cross-origin frames, which we ask for with `verify_top_origin`.

## Next to the PHP and Node packages

The JSON, the set of codes, their statuses and the login certificates are the same. The
API around them is Python's own:

- `list_passkeys`, `rename_passkey` and `delete_passkey` are handlers here.
- Origins are written exactly as a browser sends them, with no option to allow subdomains.
- Malformed input is 400 `invalid_response` on every route.
- The hooks and stores are synchronous.

Not ported: Laravel's routes, tables, model, events and rate limiter.

## Testing

```bash
python -m venv .venv && .venv/Scripts/python -m pip install -e . --group dev
pytest
python tests/sabotage.py    # every mutation must be caught
ruff check . && ruff format --check . && mypy
```

`tests/fixtures/{errors,login-certificate,relying-party,wire}` are the PHP and Node
packages' files, byte for byte, and `test_contract.py` pins their SHA-256. Change them in
all three packages or in none.

`tests/fixtures/ceremonies/recorded.json` holds ceremonies all three packages end the
same way. To record new ones, add them to the script, then run all three:

```bash
python scripts/record_ceremonies.py
node scripts/verify_ceremonies.mjs ../fancy-passkeys-js     # built with npm run build
php scripts/verify_ceremonies.php ../fancy-passkeys-php     # after composer install
pytest tests/test_ceremonies.py
```

Never write an expected outcome by hand. The file was last checked against PHP 0.4.0 and
Node 0.3.0.

## Changelog

Update `CHANGELOG.md` in the same commit as the change.
