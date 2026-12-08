# Runtime reliability roadmap

Status: 0.3.1 is released (2026-11-29) and delivers requirements 1 to 3 and part of requirement 4. Python 3.14 and 3.15 support is implemented on main and ships in 0.3.2. Everything else below is planned and is not a claim of implemented functionality.

This programme preserves all 14 requests from the runtime consumer feedback and adds requirement 15 (Python version support). Release numbers are provisional delivery targets; split blocks when needed rather than dropping requirements or weakening acceptance criteria. Keep the package version unchanged until release preparation.

## Delivery blocks

| Target | Scope | Status |
| --- | --- | --- |
| 0.3.1 | Read budgets, typed errors, phase diagnostics, bounded health checks, database missing-secret errors | Released 2026-11-29 |
| 0.3.2 | Python 3.14 and 3.15 support | Implemented on main (#43); release pending |
| 0.3.3 | Connection reuse, bounded acquisition, concurrent-reader semantics, derivation admission control | Planned; audit and written contract first |
| 0.3.4 | Cache-waiter deadlines, prefix reads, missing-secret consistency for cache and store APIs | Planned |
| 0.3.5 | Revision revalidation, refresh-ahead, bulk/warm store operations, separate positive/negative TTLs | Planned |
| 0.3.6 | Dynamic-store freshness, connectivity, reconnect backoff, polling | Planned |
| Every block | Metrics, README, changelog, compatibility and concurrency documentation | Ongoing |

## Requirements and acceptance

Add implementation PR links and released versions as work lands. A partial implementation does not close the requirement.

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| 1 | Per-call read budget | One monotonic budget covers waits and read phases; test stalled queries, connection failures, cancellation and recovery. Document caller-return versus underlying-work termination guarantees, including key derivation. |
| 2 | Typed errors with sanitised cause | Distinguish timeout, unavailability, authentication and decryption; preserve safe provenance and structured reason/phase fields; test redaction and compatibility. Retryability must not be inferred from a broad driver exception alone. |
| 3 | Phase timings and health checks | Debug timings identify acquisition, connection, schema, unlock, query, decryption and cleanup as applicable. Health checks have their own budget and explicitly distinguish database liveness from profile readiness. |
| 4 | Missing-key consistency | Separate missing-secret semantics from the existing MissingKeyError, which means missing profile password. Preserve password errors as failures, never defaults or negative-cache entries. Define consistent secret-not-found behaviour across single, bulk, session and cache APIs, with compatibility tests. |
| 5 | Connection reuse | Repeated session reads reuse connections; acquisition is bounded; lifecycle and reuse checks are defined; failed or unresolved cancelled operations cannot return an unsafe connection for reuse. |
| 6 | Concurrent session reads | Define supported sharing and ordering. Test a stalled read alongside independent reads, bounded contention and recovery; removing a lock alone is not acceptance. |
| 7 | Prefix reads | Document prefix boundaries, flat/subtree result shape, empty results and snapshot consistency. Test sync/async parity without exposing plaintext names to database columns or logs. |
| 8 | Derivation admission control | Shared process-wide sync/async limit with configurable capacity and deadline-aware admission; narrowly translate derivation allocation failures; document per-process versus host-wide limits. |
| 9 | Cache-waiter deadlines | Each follower has an independent wait budget; follower timeout does not cancel work needed by others; leaders are bounded and in-flight state is cleared on every terminal path. |
| 10 | Cheap revalidation | Revision checks need no password derivation or key unlock; relevant changes update revisions atomically; define scope and concurrent-update semantics; test supported pooler mode. |
| 11 | Store refresh and bulk operations | Refresh-ahead, get_many/warm and separate found/missing TTLs share defined single-flight semantics; test refresh failure, shutdown, stampedes and explicit stale-serving policy. |
| 12 | Dynamic-store hardening | Preserve existing TTL expiry; define maximum freshness age and bounded refresh reads, connectivity status, bounded reconnect backoff and a polling alternative. Test lost notifications, disconnected listeners, listener shutdown/restart, recovery and pooled deployment behaviour. |
| 13 | Metrics | Framework-neutral hooks/counters for reads, failures, waits, unlocks, cache outcomes and retries if implemented; bounded labels and no secrets or plaintext secret names; document callback failure behaviour. |
| 14 | Stability and operations docs | Document public API/versioning policy, thread/task/fork safety, ownership and shutdown. Keep README and changelog current. Explain database operator responsibility for availability objectives; do not imply a library-provided SLA. |
| 15 | Python version support | Classifiers, the CI unit matrix and the minimum version agree (enforced by the release-consistency test). Unit tests run on every supported version, and PostgreSQL integration tests run on at least the oldest and newest. Dependency floors guarantee wheels for every supported version. Free-threaded builds are not claimed until their locking and cache behaviour has been audited. |

## Delivery status

A partial implementation does not close a requirement.

| ID | Status | Delivered by | Open acceptance items |
| --- | --- | --- | --- |
| 1 | Released in 0.3.1 (cooperative budget) | Read-budget foundations (#35), cooperative read integration (#36), statement budgets (#37) | Not a hard end-to-end deadline: connection establishment, synchronous transport stalls, key derivation, cancellation acknowledgement and cleanup can overrun. Documented in docs/read-budget-integration.md |
| 2 | Released in 0.3.1 | Sanitised database read errors (#38) | Decryption and malformed-envelope failures keep their existing `KistError` types and are not `ReadError` subclasses |
| 3 | Released in 0.3.1 | Opt-in read phase timings (#40), bounded read-only health checks (#41) | `connection_acquire` and `derivation_wait` are reserved for the connection-reuse block (0.3.3) and not recorded yet; errors do not carry timing tables |
| 4 | Partially released in 0.3.1 | Unified missing database secret errors (#39) | Cache and store APIs (TTL and dynamic stores) and offline FileKist still raise a plain `KeyError`; planned for 0.3.4 |
| 15 | Implemented on main; release pending (0.3.2) | Python 3.14 and 3.15 support (#43) | Free-threaded builds are not covered. Mark released when 0.3.2 is published |

Requirements 5 to 14 are not started.

## Implementation rules

- Audit current source and reproduce reported behaviour before changing it; consumer reports are not a completed source audit.
- Maintain sync/async API parity and native async database I/O. Thread offloading is allowed only for unavoidable blocking non-database operations.
- Preserve envelope-format compatibility, encrypted-name storage and credential redaction.
- Prefer additive 0.3.x changes. Explicitly review changed defaults or breaking contracts rather than hiding them in patch releases. Where a behaviour change is unavoidable, state it under "Changed" in the changelog, as 0.3.1 did for read errors and missing secrets.
- Do not silently add retries or stale-secret serving.
- Connection reuse and unlocked-material reuse have separate ownership and security lifecycles.

## Definition of done

For each block: public contract, deterministic regression tests, relevant live PostgreSQL and fault-injection tests, cancellation/resource-cleanup coverage, sync/async parity, README examples and limitations, changelog entry, and updated requirement status with PR links and released version. Run lint, whitespace checks, release-consistency tests, applicable suites and distribution builds. Never claim tests ran when they did not.

## Next work

1. Connection reuse (0.3.3): audit how `ReadSession`, `AsyncReadSession` and the connection wrappers open, close and share connections today.
2. Write the connection ownership and reuse contract before any code: acquisition bounds, what makes a connection unsafe to reuse, and cancellation behaviour.
3. Implement in reviewable PRs: foundations first, then integration, then PostgreSQL fault-injection coverage.
4. Update README limitations alongside each PR; do not document proposed APIs as available.

## Before 1.0

Proposed gate, to be revised once requirement 14 (API and versioning policy) is written: requirements 1 to 15 closed or explicitly deferred with reasons, a documented public API and deprecation policy, and no open behaviour changes hidden in patch releases.
