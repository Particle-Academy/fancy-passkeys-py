# Changelog

All notable changes to `fancy-passkeys` (the Python twin) are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Pre-1.0: breaking changes land in MINOR releases.** Read this file before
> upgrading a minor.

## [Unreleased]

### Changed

- **Docs:** the README and `AGENTS.md` say this package is on the Fancy MCP catalog
  server, which it now is. No code changed; nothing to do.

## [0.1.0] - 2026-12-23

First release, as 0.1.0.

### Added

**What it does**

- **`PasskeyServer`**: registration, sign-in with or without a username, and listing,
  renaming and deleting passkeys. No web framework is assumed.
- **`PasskeyHandlers`**: the four routes `@particle-academy/fancy-passkeys-ui` calls and three for
  management, as functions that take a request and a body and return a status and a body.
- **`ChallengeStore` and `CredentialStore`**, the storage protocols, in memory and on SQLite
  (`SqliteChallengeStore`, `SqliteCredentialStore`).
- **`RelyingParty` and `PasskeyPolicy`**, checked when they are made.
- **Login certificates**: an optional record of each ceremony and its SHA-256.

**Security behaviour**

- A challenge works once, expires, and belongs to one browser session, one purpose and,
  when known, one account. Two requests racing for one have one winner.
- Origins match exactly, a public suffix is no RP ID, and cross-origin frames are refused.
- A passkey goes only to the account that started and is registered once across all users.
- A sign count that does not advance refuses the sign-in and marks the passkey.
- An unknown passkey, a wrong owner, a bad signature and a copy get the same answer after
  the same steps.
- Every typed email gets the same answer, with no passkeys listed, and only that account can
  finish. How long your own lookup takes is not covered. `list_credentials_for_username=True`
  lists them, for older security keys that cannot store passkeys: anybody can then see which
  emails have passkeys.
- The last passkey on an account is deleted only with `allow_last`.
- A hook you leave out refuses what needs it. A mistake in the configuration raises.
- Malformed and oversized input is always a 400.

**Defaults**

- User verification and discoverable passkeys are `preferred`, attestation is `none`.
- A challenge lives 5 minutes. The browser waits 60 seconds.
- EdDSA, ES256 and RS256 are offered. ES384, ES512 and PS256 can be.
- A request body is at most 64 KB.

**Next to the PHP and Node packages**

- The JSON, error codes and login certificates are those of `particle-academy/fancy-passkeys`
  0.4.0 and `@particle-academy/fancy-passkeys` 0.3.0. 35 recorded ceremonies end the same in
  all three.
- How the Python API differs is in [CONTRIBUTING.md](https://github.com/Particle-Academy/fancy-passkeys-py/blob/main/CONTRIBUTING.md).
- Laravel's routes, tables, model, events and rate limiter are not here.

**Dependencies**

- `fido2>=2.3,<3` (python-fido2, by Yubico) does all WebAuthn verification. It brings
  `cryptography`, `cffi` and `pycparser`. [NOTICE](https://github.com/Particle-Academy/fancy-passkeys-py/blob/main/NOTICE) has versions and licences.
- `pytest`, `ruff` and `mypy` for development.
