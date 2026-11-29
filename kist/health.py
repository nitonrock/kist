"""Bounded health checks: database liveness is separate from profile readiness.

check_health() runs on one connection in a read-only transaction. It never
creates a scope, profile, or key bundle, never calls init_db(), never reads or
decrypts a secret, and never mutates the Kist object. Expected failures are
reported in a HealthReport; invalid arguments raise ValueError, and unexpected
programming errors and external task cancellation propagate unchanged.

The report states what was checked. It is a point-in-time observation, not a
guarantee that a later read will succeed, and it is not a library-provided SLA.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

from kist._read_budget import _async_connection, _await, _call, _connection, _operation
from kist._read_policy import _ReadDeadline
from kist._read_sql import _async_cursor, _cursor
from kist.core import (
    KEY_MODE_PASSWORD,
    SCHEMA_VERSION,
    DecryptionError,
    InvalidEnvelopeError,
    MissingKeyError,
    safe_async_db_connect,
    safe_db_connect,
)
from kist.read_errors import ReadError, ReadTimeoutError
from kist.read_trace import _now
from kist.runtime_reads import _BUNDLE_SQL, _unlock

LEVELS = ("liveness", "schema", "profile")
_PROFILE_SQL = """SELECT p.id FROM kist_profiles p
    JOIN kist_projects j ON j.id = p.project_id
    JOIN kist_organizations o ON o.id = j.organization_id
    WHERE o.slug = %s AND j.slug = %s AND p.profile_name = %s"""
_BUNDLE_STATE_SQL = "SELECT access_mode, bundle_version FROM kist_key_bundles WHERE profile_id = %s"
_EXPECTED = (ReadError, MissingKeyError, DecryptionError, InvalidEnvelopeError)


@dataclass(frozen=True)
class HealthCheck:
    """One check. status is ok, failed, timeout, or skipped.

    reason_code uses a fixed vocabulary and never carries driver text, URLs,
    or secret names. phase and sqlstate are set when a read failure supplies them.
    """

    name: str
    status: str
    seconds: float
    reason_code: str | None = None
    phase: str | None = None
    sqlstate: str | None = None


@dataclass(frozen=True)
class HealthReport:
    """Result of check_health(); see the properties for what each flag claims."""

    level: str
    deep: bool
    checks: tuple[HealthCheck, ...]
    elapsed_seconds: float

    def _status(self, name):
        return next((check.status for check in self.checks if check.name == name), None)

    @property
    def ok(self):
        """Every planned check passed (skipped checks and cleanup failures count against it)."""
        return all(check.status == "ok" for check in self.checks)

    @property
    def database_alive(self):
        """A connection opened and a trivial read-only query ran."""
        return self._status("connection") == "ok"

    @property
    def profile_ready(self):
        """Schema, profile row, and a supported key bundle exist; None if not checked.

        This does not show the password works unless password_verified is True.
        """
        if self.level != "profile":
            return None
        return all(self._status(name) == "ok" for name in ("schema", "profile", "bundle"))

    @property
    def password_verified(self):
        """deep=True and the key bundle unlocked with the configured password."""
        return self.deep and self._status("unlock") == "ok"

    def to_dict(self):
        return {
            "level": self.level,
            "deep": self.deep,
            "ok": self.ok,
            "database_alive": self.database_alive,
            "profile_ready": self.profile_ready,
            "password_verified": self.password_verified,
            "elapsed_seconds": self.elapsed_seconds,
            "checks": [
                {"name": c.name, "status": c.status, "seconds": c.seconds,
                 "reason_code": c.reason_code, "phase": c.phase, "sqlstate": c.sqlstate}
                for c in self.checks
            ],
        }


def _validate(level, deep, timeout):
    if level not in LEVELS:
        raise ValueError("Unknown health check level.")
    if type(deep) is not bool:
        raise ValueError("deep must be a bool.")
    if deep and level != "profile":
        raise ValueError("deep requires level='profile'.")
    if timeout is None:
        raise ValueError("Health checks require a finite positive timeout.")
    _ReadDeadline(timeout)
    return float(timeout)


def _plan(level, deep):
    names = ["connection"]
    if level != "liveness":
        names.append("schema")
    if level == "profile":
        names += ["profile", "bundle"] + (["unlock"] if deep else [])
    return names


def _classify(error):
    if isinstance(error, ReadTimeoutError):
        return "timeout", error.reason_code, error.phase, error.sqlstate
    if isinstance(error, ReadError):
        return "failed", error.reason_code, error.phase, error.sqlstate
    if isinstance(error, MissingKeyError):
        return "failed", "password_missing", None, None
    if isinstance(error, DecryptionError):
        return "failed", "decryption_failed", None, None
    return "failed", "bundle_unsupported", None, None


class _Run:
    def __init__(self):
        self.checks = {}

    @property
    def stopped(self):
        return any(check.status != "ok" for check in self.checks.values())

    def add(self, name, start, *, reason=None, error=None):
        seconds = max(0.0, _now() - start)
        if error is not None:
            status, reason, phase, sqlstate = _classify(error)
        else:
            status, phase, sqlstate = ("ok" if reason is None else "failed"), None, None
        self.checks[name] = HealthCheck(name, status, seconds, reason, phase, sqlstate)

    def report(self, level, deep, plan, started):
        ordered = [self.checks.get(name) or HealthCheck(name, "skipped", 0.0) for name in plan]
        if "cleanup" in self.checks:
            ordered.append(self.checks["cleanup"])
        return HealthReport(level, deep, tuple(ordered), max(0.0, _now() - started))


def _step(run, name, function, *args, start=None):
    start = _now() if start is None else start
    try:
        reason = function(*args)
    except _EXPECTED as error:
        run.add(name, start, error=error)
    else:
        run.add(name, start, reason=reason)


async def _astep(run, name, function, *args, start=None):
    start = _now() if start is None else start
    try:
        reason = await function(*args)
    except _EXPECTED as error:
        run.add(name, start, error=error)
    else:
        run.add(name, start, reason=reason)


def _schema_state(cursor):
    cursor.execute("SELECT to_regclass('kist_schema')")
    if cursor.fetchone()[0] is None:
        return "schema_not_initialised"
    cursor.execute("SELECT version FROM kist_schema WHERE singleton = TRUE")
    row = cursor.fetchone()
    return None if row is not None and row[0] == SCHEMA_VERSION else "schema_version_unsupported"


async def _schema_state_async(cursor):
    await cursor.execute("SELECT to_regclass('kist_schema')")
    if (await cursor.fetchone())[0] is None:
        return "schema_not_initialised"
    await cursor.execute("SELECT version FROM kist_schema WHERE singleton = TRUE")
    row = await cursor.fetchone()
    return None if row is not None and row[0] == SCHEMA_VERSION else "schema_version_unsupported"


def _bundle_reason(row, deep):
    mode, version = (row[1], row[2]) if deep else (row[0], row[1])
    return None if mode == KEY_MODE_PASSWORD and version == 1 else "bundle_unsupported"


def _live(reader, cursor, state, deep):
    _call("query", cursor.execute, "SET TRANSACTION READ ONLY")
    _call("query", cursor.execute, "SELECT 1")
    _call("query", cursor.fetchone)


def _schema(reader, cursor, state, deep):
    return _call("schema_check", _schema_state, cursor)


def _profile(reader, cursor, state, deep):
    scope = reader.scope
    _call("query", cursor.execute, _PROFILE_SQL, (scope.organization, scope.project, reader.profile_name))
    row = _call("query", cursor.fetchone)
    if row is None:
        return "profile_not_found"
    state["profile"] = row[0]
    return None


def _bundle(reader, cursor, state, deep):
    _call("query", cursor.execute, _BUNDLE_SQL if deep else _BUNDLE_STATE_SQL, (state["profile"],))
    row = _call("query", cursor.fetchone)
    if row is None:
        return "bundle_not_found"
    state["bundle"] = row
    return _bundle_reason(row, deep)


def _unlock_check(reader, cursor, state, deep):
    if not reader.password:
        return "password_missing"
    _call("key_unlock", _unlock, reader, state["bundle"])
    return None


async def _alive(reader, cursor, state, deep):
    await _await("query", cursor.execute, "SET TRANSACTION READ ONLY")
    await _await("query", cursor.execute, "SELECT 1")
    await _await("query", cursor.fetchone)


async def _aschema(reader, cursor, state, deep):
    return await _await("schema_check", _schema_state_async, cursor)


async def _aprofile(reader, cursor, state, deep):
    scope = reader.scope
    await _await("query", cursor.execute, _PROFILE_SQL,
                 (scope.organization, scope.project, reader.profile_name))
    row = await _await("query", cursor.fetchone)
    if row is None:
        return "profile_not_found"
    state["profile"] = row[0]
    return None


async def _abundle(reader, cursor, state, deep):
    await _await("query", cursor.execute, _BUNDLE_SQL if deep else _BUNDLE_STATE_SQL,
                 (state["profile"],))
    row = await _await("query", cursor.fetchone)
    if row is None:
        return "bundle_not_found"
    state["bundle"] = row
    return _bundle_reason(row, deep)


async def _aunlock(reader, cursor, state, deep):
    if not reader.password:
        return "password_missing"
    await _await("key_unlock", asyncio.to_thread, _unlock, reader, state["bundle"])
    return None


_SYNC_STEPS = {"schema": _schema, "profile": _profile, "bundle": _bundle, "unlock": _unlock_check}
_ASYNC_STEPS = {"schema": _aschema, "profile": _aprofile, "bundle": _abundle, "unlock": _aunlock}


def _run_sync(reader, plan, deep, run):
    state, started = {}, _now()
    try:
        with _connection(safe_db_connect, reader.db_url) as connection:
            with _cursor(connection) as cursor:
                _step(run, "connection", _live, reader, cursor, state, deep, start=started)
                for name in plan[1:]:
                    if run.stopped:
                        break
                    _step(run, name, _SYNC_STEPS[name], reader, cursor, state, deep)
    except ReadError as error:
        run.add("cleanup" if "connection" in run.checks else "connection", started, error=error)


async def _run_async(reader, plan, deep, run):
    state, started = {}, _now()
    try:
        async with _async_connection(safe_async_db_connect, reader.db_url) as connection:
            async with _async_cursor(connection) as cursor:
                await _astep(run, "connection", _alive, reader, cursor, state, deep, start=started)
                for name in plan[1:]:
                    if run.stopped:
                        break
                    await _astep(run, name, _ASYNC_STEPS[name], reader, cursor, state, deep)
    except ReadError as error:
        run.add("cleanup" if "connection" in run.checks else "connection", started, error=error)


def _check_sync(reader, *, level, deep, timeout):
    timeout = _validate(level, deep, timeout)
    plan, run, started = _plan(level, deep), _Run(), _now()
    if not reader.db_url:
        run.add("connection", started, reason="database_not_configured")
    else:
        try:
            with _operation(timeout):
                _run_sync(reader, plan, deep, run)
        except ReadError as error:
            # Entry or final budget checks; per-check failures were recorded above.
            if not run.checks:
                run.add("connection", started, error=error)
    return run.report(level, deep, plan, started)


async def _check_async(reader, *, level, deep, timeout):
    timeout = _validate(level, deep, timeout)
    plan, run, started = _plan(level, deep), _Run(), _now()
    if not reader.db_url:
        run.add("connection", started, reason="database_not_configured")
    else:
        try:
            with _operation(timeout):
                await _run_async(reader, plan, deep, run)
        except ReadError as error:
            if not run.checks:
                run.add("connection", started, error=error)
    return run.report(level, deep, plan, started)
