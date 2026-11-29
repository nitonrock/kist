"""Health checks. Offline: scripted fake database, no real crypto or PostgreSQL."""
import asyncio
import dataclasses
import json
import threading
import uuid

import psycopg
import pytest

from kist import HealthCheck, HealthReport, core, health, trace_reads
from kist import _read_budget as budget
from kist import runtime_reads as reads
from kist._read_policy import _ReadDeadline

_SECRET_TEXT = "hunter2-secret-driver-text"
_PASSWORD = "unit-test-password"
_URL = "postgresql://user:urlpassword@db.internal:5432/kist"
_KINDS = ["sync", "async"]


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Db:
    def __init__(self):
        self.schema_present = True
        self.schema_version = 1
        self.profile = uuid.uuid4()
        self.bundle = (core.KEY_MODE_PASSWORD, 1)
        self.statements = []
        self.fail_on = None
        self.error = None
        self.after = None
        self.exit_error = None
        self.connects = 0

    def answer(self, query):
        self.statements.append(query)
        if self.fail_on and self.fail_on in query:
            raise self.error
        if self.after:
            self.after(query)
        if query == "SHOW statement_timeout":
            return ("0",)
        if "to_regclass" in query:
            return ("kist_schema" if self.schema_present else None,)
        if "FROM kist_schema" in query:
            return None if self.schema_version is None else (self.schema_version,)
        if query == "SELECT 1":
            return (1,)
        if "FROM kist_profiles" in query:
            return None if self.profile is None else (self.profile,)
        if "FROM kist_key_bundles" in query:
            if self.bundle is None:
                return None
            if "wrapped_bundle" in query:
                return (uuid.uuid4(), *self.bundle, b"wrapped", 1)
            return self.bundle
        return None


class Cursor:
    def __init__(self, db):
        self.db = db
        self.row = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def execute(self, query, params=None):
        self.row = self.db.answer(query)
        return self

    def fetchone(self):
        return self.row


class AsyncCursor(Cursor):
    async def execute(self, query, params=None):
        return super().execute(query, params)

    async def fetchone(self):
        return self.row


class Manager:
    def __init__(self, db, cursor_class):
        self.db, self.cursor_class = db, cursor_class

    def cursor(self):
        return self.cursor_class(self.db)

    def _exit(self):
        if self.db.exit_error is not None:
            raise self.db.exit_error
        return False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return self._exit()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return self._exit()


@pytest.fixture
def setup(monkeypatch):
    reader = core.Kist.__new__(core.Kist)
    reader.profile_name = "default"
    reader.scope = core.KistScope()
    reader.password = _PASSWORD
    reader.db_url = _URL
    reader.organization_id = reader.project_id = reader.profile_id = None
    reader._scope_init_lock = threading.RLock()
    db = Db()

    def connect(url):
        db.connects += 1
        return Manager(db, Cursor)

    async def async_connect(url):
        db.connects += 1
        return Manager(db, AsyncCursor)

    db.unlocks = []
    monkeypatch.setattr(health, "safe_db_connect", connect)
    monkeypatch.setattr(health, "safe_async_db_connect", async_connect)
    monkeypatch.setattr(health, "_unlock", lambda source, row: db.unlocks.append(row))
    return reader, db


def run(kind, reader, **kwargs):
    if kind == "sync":
        return reader.check_health(**kwargs)
    return asyncio.run(reads.AsyncKist(kist=reader).check_health(**kwargs))


def summary(report):
    return [(check.name, check.status, check.reason_code) for check in report.checks]


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("level, names", [
    ("liveness", ["connection"]),
    ("schema", ["connection", "schema"]),
    ("profile", ["connection", "schema", "profile", "bundle"]),
])
def test_healthy_levels(setup, kind, level, names):
    reader, db = setup
    report = run(kind, reader, level=level)
    assert [check.name for check in report.checks] == names
    assert all(check.status == "ok" and check.reason_code is None for check in report.checks)
    assert report.ok and report.database_alive
    assert report.profile_ready is (True if level == "profile" else None)
    assert report.password_verified is False
    assert db.unlocks == []


@pytest.mark.parametrize("kind", _KINDS)
def test_deep_check_unlocks_and_verifies_password(setup, kind):
    reader, db = setup
    report = run(kind, reader, deep=True)
    assert [check.name for check in report.checks][-1] == "unlock"
    assert report.ok and report.profile_ready and report.password_verified
    assert len(db.unlocks) == 1


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("change, failed, reason", [
    (lambda db: setattr(db, "schema_present", False), "schema", "schema_not_initialised"),
    (lambda db: setattr(db, "schema_version", 2), "schema", "schema_version_unsupported"),
    (lambda db: setattr(db, "schema_version", None), "schema", "schema_version_unsupported"),
    (lambda db: setattr(db, "profile", None), "profile", "profile_not_found"),
    (lambda db: setattr(db, "bundle", None), "bundle", "bundle_not_found"),
    (lambda db: setattr(db, "bundle", ("other-mode", 1)), "bundle", "bundle_unsupported"),
    (lambda db: setattr(db, "bundle", (core.KEY_MODE_PASSWORD, 2)), "bundle", "bundle_unsupported"),
])
def test_expected_failures_stop_later_checks_but_keep_liveness(setup, kind, change, failed, reason):
    reader, db = setup
    change(db)
    report = run(kind, reader)
    names = [check.name for check in report.checks]
    position = names.index(failed)
    assert [c.status for c in report.checks[:position]] == ["ok"] * position
    assert (report.checks[position].status, report.checks[position].reason_code) == ("failed", reason)
    assert all(c.status == "skipped" and c.reason_code is None for c in report.checks[position + 1:])
    assert not report.ok and report.database_alive and report.profile_ready is False


@pytest.mark.parametrize("kind", _KINDS)
def test_deep_failures_are_distinct_from_missing_secrets(setup, kind, monkeypatch):
    reader, db = setup
    reader.password = None
    report = run(kind, reader, deep=True)
    assert summary(report)[-1] == ("unlock", "failed", "password_missing")
    assert report.profile_ready and not report.password_verified and not report.ok
    assert db.unlocks == []

    reader.password = _PASSWORD
    for error, reason in [(core.DecryptionError("bad"), "decryption_failed"),
                          (core.InvalidEnvelopeError("bad"), "bundle_unsupported")]:
        def unlock(source, row, error=error):
            raise error
        monkeypatch.setattr(health, "_unlock", unlock)
        report = run(kind, reader, deep=True)
        assert summary(report)[-1] == ("unlock", "failed", reason)
        assert report.profile_ready and not report.password_verified


@pytest.mark.parametrize("kind", _KINDS)
def test_unconfigured_database_is_reported_without_connecting(setup, kind):
    reader, db = setup
    reader.db_url = None
    report = run(kind, reader)
    assert summary(report) == [("connection", "failed", "database_not_configured"),
                               ("schema", "skipped", None), ("profile", "skipped", None),
                               ("bundle", "skipped", None)]
    assert not report.database_alive and db.connects == 0


@pytest.mark.parametrize("kind", _KINDS)
def test_connection_failure_is_sanitised(setup, kind, monkeypatch):
    reader, db = setup

    def refuse(url):
        raise psycopg.OperationalError(f"{_SECRET_TEXT} {url}")

    async def async_refuse(url):
        refuse(url)

    monkeypatch.setattr(health, "safe_db_connect", refuse)
    monkeypatch.setattr(health, "safe_async_db_connect", async_refuse)
    report = run(kind, reader)
    assert summary(report)[0] == ("connection", "failed", "database_connection_failed")
    assert report.checks[0].phase == "connect"
    assert [c.status for c in report.checks[1:]] == ["skipped"] * 3
    assert not report.database_alive and not report.ok
    text = repr(report) + json.dumps(report.to_dict())
    assert _SECRET_TEXT not in text and "urlpassword" not in text and _PASSWORD not in text


@pytest.mark.parametrize("kind", _KINDS)
def test_database_error_midway_is_attributed(setup, kind):
    reader, db = setup
    db.fail_on, db.error = "FROM kist_profiles", psycopg.OperationalError(_SECRET_TEXT)
    report = run(kind, reader)
    assert summary(report)[:2] == [("connection", "ok", None), ("schema", "ok", None)]
    assert summary(report)[2] == ("profile", "failed", "database_operation_failed")
    assert report.checks[2].phase == "query"
    assert report.database_alive and report.profile_ready is False
    assert _SECRET_TEXT not in repr(report)


@pytest.mark.parametrize("kind", _KINDS)
def test_unexpected_errors_propagate(setup, kind):
    reader, db = setup
    db.fail_on, db.error = "SELECT 1", RuntimeError("programming error")
    with pytest.raises(RuntimeError):
        run(kind, reader)


def test_async_cancellation_is_not_swallowed(setup):
    reader, db = setup
    db.fail_on, db.error = "SELECT 1", asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        run("async", reader)


@pytest.mark.parametrize("kind", _KINDS)
def test_cleanup_failure_is_reported_separately(setup, kind):
    reader, db = setup
    db.exit_error = psycopg.OperationalError(_SECRET_TEXT)
    report = run(kind, reader)
    assert [c.name for c in report.checks][-1] == "cleanup"
    assert report.checks[-1].status == "failed"
    assert report.database_alive and report.profile_ready is True and not report.ok
    assert _SECRET_TEXT not in repr(report)


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("failing", ["profile", "unlock"])
def test_budget_exhaustion_reports_timeout_and_skips_the_rest(setup, kind, monkeypatch, failing):
    reader, db = setup
    clock = Clock()
    monkeypatch.setattr(budget, "_ReadDeadline", lambda timeout: _ReadDeadline(timeout, clock=clock))
    if failing == "profile":
        db.after = lambda query: clock.advance(10) if "FROM kist_profiles" in query else None
    else:
        monkeypatch.setattr(health, "_unlock", lambda source, row: clock.advance(10))
    report = run(kind, reader, deep=True, timeout=1)
    states = {check.name: check for check in report.checks}
    assert states[failing].status == "timeout"
    assert states[failing].reason_code == "read_deadline_exceeded"
    assert report.database_alive and not report.ok
    later = list(states)[list(states).index(failing) + 1:]
    assert all(states[name].status in {"skipped", "timeout"} for name in later)


@pytest.mark.parametrize("kind", _KINDS)
@pytest.mark.parametrize("kwargs", [
    {"level": "full"}, {"level": None}, {"deep": True, "level": "schema"}, {"deep": 1},
    {"timeout": None}, {"timeout": 0}, {"timeout": -1}, {"timeout": True},
    {"timeout": float("nan")}, {"timeout": float("inf")}, {"timeout": "5"},
])
def test_invalid_arguments_raise_before_any_database_access(setup, kind, kwargs):
    reader, db = setup
    with pytest.raises(ValueError):
        run(kind, reader, **kwargs)
    assert db.connects == 0


@pytest.mark.parametrize("kind", _KINDS)
def test_health_check_is_read_only_and_leaves_the_reader_unchanged(setup, kind):
    reader, db = setup
    before = dict(vars(reader))
    run(kind, reader, deep=True)
    assert {k: v for k, v in vars(reader).items() if k != "_scope_init_lock"} == {
        k: v for k, v in before.items() if k != "_scope_init_lock"}
    assert reader.profile_id is None and reader.organization_id is None
    writes = ("INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP")
    assert not [q for q in db.statements if q.lstrip().upper().startswith(writes)]
    assert "SET TRANSACTION READ ONLY" in db.statements


@pytest.mark.parametrize("kind", _KINDS)
def test_timings_are_visible_under_a_trace(setup, kind):
    reader, db = setup
    with trace_reads() as trace:
        run(kind, reader)
    phases = {record.phase for record in trace.records}
    assert {"connect", "query", "schema_check", "cleanup"} <= phases
    assert {record.call for record in trace.records} == {1}


def test_reports_are_immutable_and_json_safe(setup):
    reader, db = setup
    report = run("sync", reader, deep=True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        report.level = "schema"
    with pytest.raises(dataclasses.FrozenInstanceError):
        report.checks[0].status = "failed"
    data = json.loads(json.dumps(report.to_dict()))
    assert data["ok"] and data["database_alive"] and data["password_verified"]
    assert [c["name"] for c in data["checks"]] == [c.name for c in report.checks]
    assert isinstance(report, HealthReport) and isinstance(report.checks[0], HealthCheck)
    assert report.elapsed_seconds >= 0 and all(c.seconds >= 0 for c in report.checks)


def test_skipped_checks_do_not_count_as_ok():
    report = HealthReport("profile", False, (HealthCheck("connection", "ok", 0.0),
                                             HealthCheck("schema", "skipped", 0.0)), 0.0)
    assert report.database_alive and not report.ok and report.profile_ready is False
