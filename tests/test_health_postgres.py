"""Health checks against a disposable PostgreSQL database."""
import asyncio
import os
import time
import uuid
from urllib.parse import urlsplit

import psycopg
import pytest

from kist import Kist, KistScope

_KINDS = ["sync", "async"]


@pytest.fixture
def url():
    value = os.getenv("KIST_TEST_DATABASE_URL")
    if not value:
        pytest.skip("Set KIST_TEST_DATABASE_URL to a disposable PostgreSQL database.")
    return value


def make(url, project, password="health-test-password"):
    return Kist(profile_name="default", password=password, db_url=url,
                scope=KistScope(organization="kist-health-tests", project=project))


@pytest.fixture
def ready(url):
    reader = make(url, uuid.uuid4().hex)
    reader.init_db()
    reader.get_or_create_scope()
    reader.set("present", 1)
    try:
        yield reader
    finally:
        reader.delete_profile()


def check(kind, reader, **kwargs):
    if kind == "sync":
        return reader.check_health(**kwargs)
    return asyncio.run(reader.as_async().check_health(**kwargs))


def count(url, table, slug):
    with psycopg.connect(url) as connection:
        return connection.execute(f"SELECT count(*) FROM {table} WHERE slug = %s", (slug,)).fetchone()[0]


@pytest.mark.parametrize("kind", _KINDS)
def test_postgres_ready_profile_at_every_level(ready, kind):
    for level in ("liveness", "schema", "profile"):
        report = check(kind, ready, level=level, timeout=10)
        assert report.ok and report.database_alive
        assert report.profile_ready is (True if level == "profile" else None)
        assert not report.password_verified
    assert check(kind, ready, deep=True, timeout=30).password_verified


@pytest.mark.parametrize("kind", _KINDS)
def test_postgres_wrong_and_missing_passwords_are_not_ready_to_decrypt(ready, url, kind):
    wrong = make(url, ready.scope.project, password="a-different-password")
    wrong.profile_id = None
    report = check(kind, wrong, deep=True, timeout=30)
    assert [(c.name, c.reason_code) for c in report.checks if c.status != "ok"] == [
        ("unlock", "decryption_failed")]
    assert report.profile_ready and not report.password_verified
    assert check(kind, wrong, timeout=10).ok

    missing = make(url, ready.scope.project)
    missing.password = None
    report = check(kind, missing, deep=True, timeout=30)
    assert [(c.name, c.reason_code) for c in report.checks if c.status != "ok"] == [
        ("unlock", "password_missing")]


@pytest.mark.parametrize("kind", _KINDS)
def test_postgres_unknown_profile_is_reported_and_nothing_is_created(ready, url, kind):
    project = uuid.uuid4().hex
    fresh = make(url, project)
    report = check(kind, fresh, timeout=10)
    assert [(c.name, c.status, c.reason_code) for c in report.checks] == [
        ("connection", "ok", None), ("schema", "ok", None),
        ("profile", "failed", "profile_not_found"), ("bundle", "skipped", None)]
    assert report.database_alive and report.profile_ready is False
    assert count(url, "kist_projects", project) == 0
    assert fresh.profile_id is None and fresh.project_id is None


@pytest.mark.parametrize("kind", _KINDS)
def test_postgres_profile_without_a_bundle_is_not_ready(ready, url, kind):
    fresh = make(url, uuid.uuid4().hex)
    fresh.get_or_create_scope()
    try:
        report = check(kind, fresh, timeout=10)
        assert [(c.name, c.reason_code) for c in report.checks if c.status == "failed"] == [
            ("bundle", "bundle_not_found")]
        assert report.database_alive and report.profile_ready is False
    finally:
        fresh.delete_profile()


@pytest.mark.parametrize("kind", _KINDS)
def test_postgres_unreachable_database_is_bounded_and_sanitised(ready, url, kind):
    parts = urlsplit(url)
    dead = Kist(profile_name="default", password="health-test-password",
                db_url=url.replace(f":{parts.port}", ":1", 1), scope=ready.scope)
    started = time.monotonic()
    report = check(kind, dead, timeout=5)
    assert time.monotonic() - started < 15
    assert report.checks[0].name == "connection" and report.checks[0].status in {"failed", "timeout"}
    assert not report.database_alive and not report.ok
    assert [c.status for c in report.checks[1:]] == ["skipped"] * 3
    assert "health-test-password" not in repr(report)


@pytest.mark.parametrize("kind", _KINDS)
def test_postgres_reads_still_work_after_health_checks(ready, kind):
    assert check(kind, ready, deep=True, timeout=30).ok
    assert ready.get("present", timeout=10) == 1
    assert check(kind, ready, timeout=10).ok
