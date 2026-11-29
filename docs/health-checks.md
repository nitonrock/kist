# Health checks (unreleased)

`check_health()` answers two different questions and keeps them apart:

- **Is the database alive?** A connection opened and a trivial read-only query ran.
- **Is this profile ready to read?** The Kist schema, the profile row, and a
  supported key bundle exist. Optionally, the key bundle also unlocks with the
  configured password.

```python
from kist import Kist

report = Kist(profile_name="payments").check_health(timeout=3.0)
if not report.database_alive:
    ...  # connectivity problem
elif not report.profile_ready:
    ...  # database is fine; initialise or fix the profile
```

`AsyncKist.check_health()` is the native async twin with the same arguments,
report, and behaviour.

## Arguments

| Argument | Default | Meaning |
| --- | --- | --- |
| `level` | `"profile"` | `"liveness"`, `"schema"`, or `"profile"`; each level includes the earlier checks |
| `deep` | `False` | Profile level only: also unlock the key bundle with the configured password |
| `timeout` | `5.0` | Seconds for the whole check; a finite positive number, `None` is rejected |

Invalid arguments raise `ValueError` before any database access.

## The report

`HealthReport` is a frozen dataclass: `level`, `deep`, `checks`, `elapsed_seconds`,
and the properties `ok`, `database_alive`, `profile_ready`, `password_verified`,
plus `to_dict()` for JSON endpoints.

- `ok` is true only if every planned check passed. Skipped checks count against it.
- `database_alive` reflects the `connection` check alone.
- `profile_ready` is `None` unless `level="profile"`. It means the structure is
  present and supported. It does not prove the password works.
- `password_verified` is true only with `deep=True` and a successful unlock.

Each `HealthCheck` has `name`, `status` (`ok`, `failed`, `timeout`, `skipped`),
`seconds`, and optional `reason_code`, `phase`, and `sqlstate`. Checks run in
order: `connection`, `schema`, `profile`, `bundle`, and `unlock` (deep only).
After a failure, later checks are reported as `skipped`. A failure while closing
the connection adds a final `cleanup` check without changing `database_alive`.

Reason codes use a fixed vocabulary: the existing read-error codes (for example
`database_connection_failed`, `database_authentication_failed`,
`read_deadline_exceeded`) plus `database_not_configured`, `schema_not_initialised`,
`schema_version_unsupported`, `profile_not_found`, `bundle_not_found`,
`bundle_unsupported`, `password_missing`, and `decryption_failed`. Reports contain
no driver text, URLs, passwords, or secret names.

## What it does and does not do

- It uses one connection and a read-only transaction. It never creates a scope,
  profile, or key bundle, never calls `init_db()`, never reads or decrypts a
  secret, and never changes the `Kist` object. An uninitialised profile is
  reported as `profile_not_found`; it is not repaired.
- Without `deep`, no key derivation runs. With `deep=True` the check runs
  Argon2, the same cost as the first read of a profile. Sync callers pay it on
  the calling thread; async callers pay it on a worker thread. Do not poll deep
  checks frequently; no admission control exists yet (planned for 0.3.2).
- A missing password is reported as a failed `unlock` check with
  `password_missing`. It is never a missing-secret result and never a default.
- The check has its own budget. Like reads, the budget is cooperative: it
  does not stop SQL already running at the server beyond the statement
  timeout Kist sets, and connection establishment and cleanup can overrun it.
- No retries, caching, background polling, or callbacks. A report is a point-in-time
  observation, not a guarantee that a later read will succeed, and not an SLA.
- Only `Kist` and `AsyncKist` provide `check_health()`. Read sessions do not.
- It works under `trace_reads()`; phases appear as usual.

Unexpected programming errors and external task cancellation propagate unchanged.

No version, dependency minimum, ciphertext format, or release tag changes.
Metrics hooks (requirement 13) are separate work.
