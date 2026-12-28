# Changelog

User-facing changes are recorded here. Planned work is tracked in [the roadmap](docs/ROADMAP.md), not presented as shipped functionality.

## Unreleased

### Fixed
- Require `cryptography>=51.0.0`. In 50.x, several threads deriving a key with Argon2id at the same time (any lane count above 1, including Kist's default of 4) could deadlock permanently, which a burst of concurrent database reads can trigger. 51.0.0 fixes this.

### Limitations
- With the default 4-lane Argon2 parameters, `cryptography` runs key derivations one at a time per process, about 0.1 to 0.2 s each. Concurrent cache misses queue. Several worker processes each have their own queue.

## 0.3.2

### Added
- Support for Python 3.14 and 3.15. CI runs the unit tests on both, and the PostgreSQL integration tests on the newest.

### Changed
- Raised the minimum `psycopg[binary]` to 3.3.6, the first release with Python 3.15 wheels.
- Python 3.15 installs require `pyyaml>=6.0.4`, the first release with 3.15 wheels. Older Pythons keep `pyyaml>=6.0.3`.
- Removed the deprecated `License ::` trove classifier. The licence is declared as the SPDX expression `Apache-2.0` (PEP 639).

### Limitations
- Free-threaded (no-GIL) Python builds are not tested or claimed as supported.

## 0.3.1

### Added
- Optional per-call `timeout=` (seconds) on `get()` and `get_many()` for `Kist`, `AsyncKist`, `ReadSession` and `AsyncReadSession`. One monotonic budget covers lock waits, connection, schema check, key unlock, queries, decryption and cleanup, and PostgreSQL statement time is limited to the remaining budget. See [read budget integration](docs/read-budget-integration.md).
- Public read errors: `ReadError` (a `KistError`), `ReadDatabaseError` and `ReadTimeoutError` (also a `TimeoutError`), with `phase`, `elapsed_seconds`, `reason_code`, `sqlstate` and an advisory `retryable`. Messages use a fixed vocabulary and never include driver text, URLs or secret names. See [read errors](docs/read-errors.md).
- `SecretNotFoundError`, a `ReadError` and `KeyError` raised for an absent database secret on single, bulk, session and async reads. It never contains the requested name. See [missing secrets](docs/missing-secrets.md).
- Opt-in phase timings: `with trace_reads() as trace:` records per-phase seconds and outcomes for reads, without adding parameters to read methods. See [read timings](docs/read-timings.md).
- `Kist.check_health()` and `AsyncKist.check_health()`: bounded, read-only checks that report database liveness separately from profile readiness, with an optional deep key-unlock check. See [health checks](docs/health-checks.md).
- A runtime reliability roadmap covering the consumer requests, delivery blocks, and acceptance criteria.
- This changelog. Earlier releases are not exhaustively reconstructed here.

### Changed
- Database driver failures in public reads now raise `ReadDatabaseError` instead of a raw `psycopg.Error`, including when `timeout` is omitted. `ReadDatabaseError` is not a `psycopg.Error`; code that catches `psycopg.Error` around a read must catch `ReadDatabaseError`, `ReadError` or `KistError`. Write, CLI and administrative connections keep their previous errors.
- A missing database secret raises `SecretNotFoundError` instead of a plain `KeyError`. It is still a `KeyError`, but `args[0]` no longer holds the requested name. Offline `FileKist` and the TTL and dynamic store caches still raise the plain `KeyError`.
- Nonempty reads check for a profile password before reading database configuration or initialising the scope, so a missing password is reported first. It is still `MissingKeyError`, never a missing secret or a bulk default.
- Read sessions copy the source reader's explicit password state, including no password, instead of looking it up again from the environment or password files.
- When `timeout=` is given, each read issues extra statements (`SHOW` and `SET LOCAL statement_timeout`) in its transaction. A stricter existing server timeout is preserved.

### Fixed
- Explicitly run the dedicated runtime-read PostgreSQL tests in database CI jobs instead of excluding them through name filtering.
- Remove plaintext secret names from runtime store lookup, invalidation and notification debug logs.
- Add regression coverage ensuring missing profile passwords remain errors rather than defaults or negative-cache entries.

### Limitations
- The read budget is cooperative, not a hard end-to-end deadline. Connection establishment, synchronous transport stalls, key derivation, cancellation acknowledgement and cleanup can exceed it.
- No automatic retries, connection reuse or pooling, and no limit on concurrent key derivation. `retryable` is advice, not a promise that retrying is safe.
- `check_health(deep=True)` runs Argon2 and should not be polled frequently. Health reports and timings are diagnostics, not guarantees or an availability SLA.
- Cache and dynamic-store missing-key behaviour, cache-waiter deadlines, prefix reads and the other roadmap items are not part of this release.

## 0.3.0

### Added
- Bulk runtime reads and native async read sessions.
- Default database connection timeouts and TCP connection policy.

### Limitations
- Connection settings are not an end-to-end read deadline.
- This release does not add automatic retries or connection pooling.

See the repository's GitHub releases for earlier release notes.
