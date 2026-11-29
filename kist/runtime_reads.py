"""Scoped read APIs and bounded caches; async SQL is native, crypto is offloaded."""
from __future__ import annotations

import asyncio
import math
import threading
import time
import uuid
from concurrent.futures import Future
from typing import TYPE_CHECKING, Any

import psycopg

from kist._read_budget import (
    _async_budgeted,
    _async_connection,
    _async_lock,
    _await,
    _budgeted,
    _call,
    _connection,
    _lock,
)
from kist._read_sql import _async_cursor, _cursor
from kist.core import (
    ENVELOPE_VERSION,
    KEY_MODE_PASSWORD,
    SCHEMA_VERSION,
    DecryptionError,
    InvalidEnvelopeError,
    Kist,
    KistError,
    SchemaVersionError,
    _KeyBundle,
    _validate_secret_key,
    decrypt_envelope,
    safe_async_db_connect,
    safe_db_connect,
)
from kist.read_errors import _secret_not_found

if TYPE_CHECKING:
    from kist.health import HealthReport

_MISSING = object()
_SELECT_MANY_SQL = """
    SELECT id, lookup_token, key_bundle_id, crypto_version,
           secret_version, encrypted_blob
    FROM kist_secrets
    WHERE profile_id = %s AND lookup_token = ANY(%s::bytea[])
"""
_BUNDLE_SQL = """SELECT id, access_mode, bundle_version, wrapped_bundle, wrapper_revision
    FROM kist_key_bundles WHERE profile_id = %s"""


def _names(keys):
    if isinstance(keys, (str, bytes)):
        raise TypeError("keys must be an iterable of names, not a string.")
    return list(dict.fromkeys(_validate_secret_key(key) for key in keys))


def _finish(names, values, default):
    result = {}
    for key in names:
        if key in values:
            result[key] = values[key]
        elif default is ...:
            raise _secret_not_found()
        else:
            result[key] = default
    return result


def _decode_rows(reader, bundle, tokens, rows):
    values = {}
    for row in rows:
        token = bytes(row[1])
        if token not in tokens:
            raise DecryptionError("Unexpected lookup token in bulk result.")
        key, value = _call("decrypt", reader._decode_row, bundle, row, tokens[token])
        if key in values:
            raise DecryptionError("Duplicate decrypted secret names.")
        values[key] = value
    return values


def _unlock(reader, row):
    bundle_id, mode, version, blob = row[:4]
    if mode != KEY_MODE_PASSWORD or version != 1:
        raise InvalidEnvelopeError("Unsupported key access mode or bundle version.")
    blob = bytes(blob)
    if len(blob) < 5 or blob[4] != ENVELOPE_VERSION:
        raise InvalidEnvelopeError("Database key bundles require envelope v1.")
    bundle_id = uuid.UUID(str(bundle_id))
    raw = _call("key_unlock", decrypt_envelope, blob, reader._require_password(),
                reader._bundle_context(bundle_id))
    if len(raw) != 68 or not raw.startswith(b"KKB1"):
        raise DecryptionError("Invalid key bundle payload.")
    return _KeyBundle(bundle_id, raw[4:36], raw[36:68])


def _identity(reader, row):
    return (reader.db_url, reader.scope, reader.profile_name, reader.organization_id,
            reader.project_id, reader.profile_id, reader.password, str(row[0]),
            row[1], row[2], bytes(row[3]), row[4])


def _ttl(value):
    if isinstance(value, bool):
        raise ValueError("TTL must be finite and positive.")
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("TTL must be finite and positive.")
    return value


@_budgeted
def get_one(reader, key, *, timeout=None):
    return reader._get(key)


@_budgeted
def get_many(reader, keys, default=..., *, timeout=None):
    names = _names(keys)
    if not names:
        return {}
    reader._require_password()
    reader._ensure_scope()
    values = {}
    with _connection(safe_db_connect, reader._require_database()) as connection:
        with _cursor(connection) as cursor:
            _call("query", cursor.execute, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            _call("schema_check", reader._check_schema, cursor)
            bundle = reader._load_bundle(cursor)
            if bundle is not None:
                tokens = {reader._lookup_token(bundle, key): key for key in names}
                _call("query", cursor.execute,
                    _SELECT_MANY_SQL,
                    (reader.profile_id, list(tokens)),
                )
                values = _decode_rows(reader, bundle, tokens, _call("query", cursor.fetchall))
    return _finish(names, values, default)


class _SessionReader(Kist):
    def _load_bundle(self, cursor, *, create=False):
        if create:
            raise KistError("Read sessions cannot create key bundles.")
        _call("query", cursor.execute, _BUNDLE_SQL, (self.profile_id,))
        row = _call("query", cursor.fetchone)
        identity = None if row is None else _identity(self, row)
        if (identity is not None and self._cached is not None
                and identity == self._identity and time.monotonic() < self._expires):
            return self._cached
        self._cached = self._identity = None
        self._expires = 0.0
        if row is None:
            return None
        bundle = _call("key_unlock", _unlock, self, row)
        self._cached, self._identity = bundle, identity
        self._expires = time.monotonic() + self._ttl
        return bundle


def _copy_reader(source, cls=Kist):
    # Snapshot explicit state, including password=None, without consulting env/files.
    reader = cls.__new__(cls)
    for name in ("profile_name", "password", "db_url", "scope", "organization_id",
                 "project_id", "profile_id"):
        setattr(reader, name, getattr(source, name))
    reader._scope_init_lock = threading.RLock()
    return reader


class ReadSession:
    def __init__(self, source, unlock_ttl_seconds=30):
        self._ttl = _ttl(unlock_ttl_seconds)
        self._reader = _copy_reader(source, _SessionReader)
        self._reader._ttl = self._ttl
        self._reader._cached = self._reader._identity = None
        self._reader._expires = 0.0
        self._lock = threading.RLock()
        self._closed = False

    def _check(self):
        if self._closed:
            raise KistError("Read session is closed.")

    @_budgeted
    def get(self, key, *, timeout=None):
        with _lock(self._lock, "cache_wait"):
            self._check()
            return self._reader.get(key)

    @_budgeted
    def get_many(self, keys, default=..., *, timeout=None):
        with _lock(self._lock, "cache_wait"):
            self._check()
            return self._reader.get_many(keys, default=default)

    def clear(self):
        with self._lock:
            self._reader._cached = self._reader._identity = None
            self._reader._expires = 0.0

    def close(self):
        with self._lock:
            self.clear()
            self._reader.password = None
            self._closed = True

    def __enter__(self):
        with self._lock:
            self._check()
        return self

    def __exit__(self, *exc):
        self.close()


class AsyncKist:
    """Native async database reads. Only pure cryptographic work uses to_thread.

    An instance belongs to one event loop. Constructor arguments match Kist.
    It intentionally exposes read APIs only; it does not imply async write APIs.
    """
    def __init__(self, *args, kist=None, **kwargs):
        if kist is not None and (args or kwargs):
            raise TypeError("Pass either kist= or Kist constructor arguments.")
        self._sync = kist if kist is not None else Kist(*args, **kwargs)
        self._scope_lock = asyncio.Lock()

    def __getattr__(self, name):
        if name in {"profile_name", "scope", "password", "db_url", "organization_id",
                    "project_id", "profile_id", "_require_database"}:
            return getattr(self._sync, name)
        raise AttributeError(name)

    async def _check_schema(cls, cursor: psycopg.AsyncCursor[Any]) -> None:
        await _await("query", cursor.execute, "SELECT to_regclass('kist_schema')")
        if (await _await("query", cursor.fetchone))[0] is None:
            raise SchemaVersionError('Initialize the v1 schema explicitly with init_db().')
        await _await("query", cursor.execute, 'SELECT version FROM kist_schema WHERE singleton = TRUE')
        row = await _await("query", cursor.fetchone)
        if row is None or row[0] != SCHEMA_VERSION:
            raise SchemaVersionError('Unsupported Kist schema version.')

    async def get_or_create_scope(self) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
        async with _async_connection(safe_async_db_connect, self._require_database()) as connection:
            async with _async_cursor(connection) as cursor:
                await _await("schema_check", self._check_schema, cursor)
                await _await("query", cursor.execute, 'INSERT INTO kist_organizations (id, slug) VALUES (%s, %s)\n                    ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug RETURNING id', (uuid.uuid4(), self.scope.organization))
                org = uuid.UUID(str((await _await("query", cursor.fetchone))[0]))
                await _await("query", cursor.execute, 'INSERT INTO kist_projects (id, organization_id, slug) VALUES (%s, %s, %s)\n                    ON CONFLICT (organization_id, slug) DO UPDATE SET slug = EXCLUDED.slug RETURNING id', (uuid.uuid4(), org, self.scope.project))
                project = uuid.UUID(str((await _await("query", cursor.fetchone))[0]))
                await _await("query", cursor.execute, 'INSERT INTO kist_profiles (id, project_id, profile_name) VALUES (%s, %s, %s)\n                    ON CONFLICT (project_id, profile_name) DO UPDATE\n                    SET profile_name = EXCLUDED.profile_name RETURNING id', (uuid.uuid4(), project, self.profile_name))
                profile = uuid.UUID(str((await _await("query", cursor.fetchone))[0]))
        self._sync.organization_id, self._sync.project_id, self._sync.profile_id = (org, project, profile)
        return (org, project, profile)

    async def _ensure_scope(self):
        async with _async_lock(self._scope_lock, "scope_wait"):
            if (self.organization_id is None or self.project_id is None
                    or self.profile_id is None):
                await _await("scope_init", self.get_or_create_scope)

    async def _load_bundle(self, cursor):
        await _await("query", cursor.execute, _BUNDLE_SQL, (self.profile_id,))
        row = await _await("query", cursor.fetchone)
        if row is None:
            return None
        return await _await("key_unlock", asyncio.to_thread, _unlock, self._sync, row)

    @_async_budgeted
    async def get(self, key, *, timeout=None):
        key = _validate_secret_key(key)
        return (await self.get_many([key]))[key]

    @_async_budgeted
    async def get_many(self, keys, default=..., *, timeout=None):
        names = _names(keys)
        if not names:
            return {}
        self._sync._require_password()
        await self._ensure_scope()
        values = {}
        async with _async_connection(safe_async_db_connect, self._sync._require_database()) as connection:
            async with _async_cursor(connection) as cursor:
                await _await("query", cursor.execute, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                await _await("schema_check", self._check_schema, cursor)
                bundle = await self._load_bundle(cursor)
                if bundle is not None:
                    tokens = {self._sync._lookup_token(bundle, key): key for key in names}
                    await _await("query", cursor.execute,
                        _SELECT_MANY_SQL,
                        (self.profile_id, list(tokens)),
                    )
                    rows = await _await("query", cursor.fetchall)
                    values = await _await("decrypt", asyncio.to_thread, _decode_rows, self._sync, bundle, tokens, rows)
        return _finish(names, values, default)

    def session(self, *, unlock_ttl_seconds=30):
        return AsyncReadSession(self._sync, unlock_ttl_seconds)

    async def check_health(self, *, level: str = "profile", deep: bool = False,
                           timeout: float = 5.0) -> HealthReport:
        """Native async twin of Kist.check_health; same report and semantics."""
        from kist.health import _check_async
        return await _check_async(self._sync, level=level, deep=deep, timeout=timeout)


class AsyncReadSession(AsyncKist):
    def __init__(self, source, unlock_ttl_seconds=30):
        self._ttl = _ttl(unlock_ttl_seconds)
        super().__init__(kist=_copy_reader(source))
        self._read_lock = asyncio.Lock()
        self._closed = False
        self._cached = self._identity = None
        self._expires = 0.0

    async def _load_bundle(self, cursor):
        await _await("query", cursor.execute, _BUNDLE_SQL, (self.profile_id,))
        row = await _await("query", cursor.fetchone)
        identity = None if row is None else _identity(self._sync, row)
        if (identity is not None and self._cached is not None
                and identity == self._identity and time.monotonic() < self._expires):
            return self._cached
        self._cached = self._identity = None
        self._expires = 0.0
        if row is None:
            return None
        # The worker returns a value only; it never publishes into session state.
        bundle = await _await("key_unlock", asyncio.to_thread, _unlock, self._sync, row)
        self._cached, self._identity = bundle, identity
        self._expires = time.monotonic() + self._ttl
        return bundle

    @_async_budgeted
    async def get_many(self, keys, default=..., *, timeout=None):
        async with _async_lock(self._read_lock, "cache_wait"):
            if self._closed:
                raise KistError("Read session is closed.")
            return await super().get_many(keys, default=default)

    async def clear(self):
        async with self._read_lock:
            self._cached = self._identity = None
            self._expires = 0.0

    async def close(self):
        async with self._read_lock:
            self._cached = self._identity = None
            self._expires = 0.0
            self._sync.password = None
            self._closed = True

    async def __aenter__(self):
        if self._closed:
            raise KistError("Read session is closed.")
        return self

    async def __aexit__(self, *exc):
        task = asyncio.create_task(self.close())
        task.add_done_callback(_observe)
        await asyncio.shield(task)


def _observe(task):
    if not task.cancelled():
        task.exception()


def _cached_value(value, key, default):
    if value is _MISSING:
        if default is ...:
            raise KeyError(key)
        return default
    return value


class SyncCache:
    def __init__(self, policy):
        _ttl(policy.ttl_seconds)
        if type(policy.max_entries) is not int or policy.max_entries <= 0:
            raise ValueError("max_entries must be positive.")
        self.policy = policy
        self.entries = {}
        self.flights = {}
        self.generation = 0
        self.lock = threading.Lock()

    def get(self, key, default, load):
        with self.lock:
            cached = self.entries.get(key)
            if cached is not None:
                if cached[0] > time.monotonic():
                    return _cached_value(cached[1], key, default)
                self.entries.pop(key, None)
            future = self.flights.get(key)
            leader = future is None
            if leader:
                future = Future()
                self.flights[key] = future
            generation = self.generation
        if not leader:
            return _cached_value(future.result(), key, default)
        try:
            try:
                value = load(key)
            except KeyError:
                value = _MISSING
            with self.lock:
                if self.policy.enabled and generation == self.generation:
                    if len(self.entries) >= self.policy.max_entries:
                        self.entries.pop(next(iter(self.entries)))
                    self.entries[key] = (time.monotonic() + self.policy.ttl_seconds, value)
            future.set_result(value)
        except BaseException as exc:
            future.set_exception(exc)
            raise
        finally:
            with self.lock:
                if self.flights.get(key) is future:
                    self.flights.pop(key, None)
        return _cached_value(value, key, default)

    def invalidate(self, key=None):
        with self.lock:
            self.generation += 1
            if key is None:
                self.entries.clear()
                self.flights.clear()
            else:
                self.entries.pop(key, None)
                self.flights.pop(key, None)


class AsyncCache:
    """One event loop per instance. Loader is an async callable with native SQL."""
    def __init__(self, policy):
        _ttl(policy.ttl_seconds)
        if type(policy.max_entries) is not int or policy.max_entries <= 0:
            raise ValueError("max_entries must be positive.")
        self.policy = policy
        self.entries = {}
        self.flights = {}
        self.generation = 0
        self.pending = set()
        self.closed = False

    async def get(self, key, default, load):
        if self.closed:
            raise KistError("Async cache is closed.")
        cached = self.entries.get(key)
        if cached is not None:
            if cached[0] > time.monotonic():
                return _cached_value(cached[1], key, default)
            self.entries.pop(key, None)
        task = self.flights.get(key)
        if task is None:
            task = asyncio.create_task(self._load(key, load, self.generation))
            self.flights[key] = task
            self.pending.add(task)
            task.add_done_callback(self.pending.discard)
            task.add_done_callback(_observe)
        return _cached_value(await asyncio.shield(task), key, default)

    async def _load(self, key, load, generation):
        try:
            try:
                value = await load(key)
            except KeyError:
                value = _MISSING
            if self.policy.enabled and generation == self.generation and not self.closed:
                if len(self.entries) >= self.policy.max_entries:
                    self.entries.pop(next(iter(self.entries)))
                self.entries[key] = (time.monotonic() + self.policy.ttl_seconds, value)
            return value
        finally:
            if self.flights.get(key) is asyncio.current_task():
                self.flights.pop(key, None)

    def invalidate(self, key=None):
        self.generation += 1
        if key is None:
            self.entries.clear()
            self.flights.clear()
        else:
            self.entries.pop(key, None)
            self.flights.pop(key, None)

    async def close(self):
        self.closed = True
        self.invalidate()
        tasks = tuple(self.pending)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
