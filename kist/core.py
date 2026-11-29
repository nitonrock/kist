"""Kist core: password-unlocked envelope encryption and opaque PostgreSQL storage.

Format version 1, specified byte by byte in FORMAT.md and frozen: every Kist 1.x
must open data written in it (see tests/vectors/format_v1.json). A future format
gets a new version number and readers keep reading v1. Git writes encrypt the
whole file.
One existing profile password unlocks a randomly generated content/index key
bundle. Names and values are encrypted together; exact name lookup uses HMAC.
All mutations through this module share a transaction-scoped profile lock.

No KMS, recipients, Guard, key caching, automatic content-Password rotation,
collection-completeness proof, or protection against old versions being put back is implemented here.
Future access constructions must have explicit versions and fail closed.
Profile labels, row counts, sizes, revisions, and access patterns remain visible.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import struct
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import psycopg
import yaml
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from psycopg.conninfo import conninfo_to_dict

if TYPE_CHECKING:
    from kist.health import HealthReport

KIST_DATABASE_URL = os.getenv("KIST_DATABASE_URL")
KEY_MODE_PASSWORD = "password-wrap-v1"  # noqa: S105 - a format label
SCHEMA_VERSION = 1
MAGIC = b"KIST"
ENVELOPE_VERSION = 1
ALGORITHM_AES_256_GCM = 1
KDF_ARGON2ID = 1
ENVELOPE_FLAGS = 0
ARGON2_MEMORY_COST = 65_536
ARGON2_ITERATIONS = 2
ARGON2_LANES = 4
ARGON2_KEY_LENGTH = 32
SALT_LENGTH = 16
NONCE_LENGTH = 12
AAD_HASH_LENGTH = 32
AES_GCM_TAG_LENGTH = 16
# Prefix: magic, version, cipher, KDF, flags, memory, iterations, lanes.
_PREFIX = struct.Struct(">4sBBBBIIH")
HEADER_SIZE = _PREFIX.size + SALT_LENGTH + NONCE_LENGTH + AAD_HASH_LENGTH
# v1 has a wrapped random content key after the password header.
WRAPPED_KEY_LENGTH = ARGON2_KEY_LENGTH + AES_GCM_TAG_LENGTH
_ROW_MAGIC = b"KSTR\x01"
_MAX_PASSWORD_BYTES = 1_048_576

class KistError(Exception):
    """Expected Kist failure."""

class MissingKeyError(KistError):
    """No usable profile password."""

class InvalidEnvelopeError(KistError):
    """Unsupported or malformed envelope."""

class DecryptionError(KistError):
    """Authentication or decrypted-record validation failed."""

class InsecureKeyStoreError(KistError):
    """Unsafe local credential storage."""

class ConcurrentWriteError(KistError):
    """A mutation exhausted its transaction retries."""

class SchemaVersionError(KistError):
    """Explicit initialization is required or the schema version is unsupported."""

@dataclass(frozen=True)
class Argon2Policy:
    memory_cost: int = ARGON2_MEMORY_COST
    iterations: int = ARGON2_ITERATIONS
    lanes: int = ARGON2_LANES

    def validated(self) -> Argon2Policy:
        if any(type(v) is not int for v in (self.memory_cost, self.iterations, self.lanes)):
            raise KistError("Argon2 parameters must be integers.")
        # Deliberately bounded reader workload: reject hostile high-cost headers.
        if not 19_456 <= self.memory_cost <= 262_144:
            raise KistError("Argon2 memory must be 19456..262144 KiB.")
        if not 1 <= self.iterations <= 10 or not 1 <= self.lanes <= 16:
            raise KistError("Argon2 iterations must be 1..10 and lanes 1..16.")
        if self.memory_cost < 8 * self.lanes:
            raise KistError("Argon2 memory must be at least eight times lanes.")
        return self

@dataclass(frozen=True)
class KistScope:
    organization: str = "local"
    project: str = "default"

    @classmethod
    def from_environment(cls, profile: str | None = None) -> KistScope:
        """Scope from KIST_ORG_ID / KIST_PROJECT_ID: environment, then ~/.kist/env_<profile>, then ~/.kist/env."""
        return cls(kist_setting("KIST_ORG_ID", profile) or "local",
                   kist_setting("KIST_PROJECT_ID", profile) or "default").validated()

    def validated(self) -> KistScope:
        return KistScope(_validate_scope_name(self.organization, "organization"),
                         _validate_scope_name(self.project, "project"))

SQL_SCHEMA = """
CREATE TABLE IF NOT EXISTS kist_schema (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    version INTEGER NOT NULL CHECK (version = 1)
);
INSERT INTO kist_schema (singleton, version) VALUES (TRUE, 1)
ON CONFLICT (singleton) DO NOTHING;
CREATE TABLE IF NOT EXISTS kist_organizations (
    id UUID PRIMARY KEY,
    slug VARCHAR(100) UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS kist_projects (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES kist_organizations(id) ON DELETE CASCADE,
    slug VARCHAR(100) NOT NULL,
    UNIQUE (organization_id, slug)
);
CREATE TABLE IF NOT EXISTS kist_profiles (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES kist_projects(id) ON DELETE CASCADE,
    profile_name VARCHAR(100) NOT NULL,
    UNIQUE (project_id, profile_name)
);
CREATE TABLE IF NOT EXISTS kist_key_bundles (
    id UUID PRIMARY KEY,
    profile_id UUID UNIQUE NOT NULL REFERENCES kist_profiles(id) ON DELETE CASCADE,
    access_mode VARCHAR(32) NOT NULL,
    bundle_version SMALLINT NOT NULL CHECK (bundle_version = 1),
    wrapped_bundle BYTEA NOT NULL,
    wrapper_revision BIGINT NOT NULL DEFAULT 1 CHECK (wrapper_revision >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (profile_id, id)
);
CREATE TABLE IF NOT EXISTS kist_secrets (
    id UUID PRIMARY KEY,
    profile_id UUID NOT NULL REFERENCES kist_profiles(id) ON DELETE CASCADE,
    lookup_token BYTEA NOT NULL CHECK (octet_length(lookup_token) = 32),
    key_bundle_id UUID NOT NULL,
    crypto_version SMALLINT NOT NULL CHECK (crypto_version = 1),
    secret_version BIGINT NOT NULL CHECK (secret_version >= 1),
    encrypted_blob BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (profile_id, key_bundle_id)
        REFERENCES kist_key_bundles(profile_id, id),
    UNIQUE (profile_id, lookup_token)
);
"""

def generate_password(length: int = 32) -> str:
    """Length is entropy bytes, not the final string character count."""
    if type(length) is not int or length < 16:
        raise KistError("Generated passwords need at least 16 entropy bytes.")
    return secrets.token_urlsafe(length)

def get_kist_dir() -> str:
    return os.getenv("KIST_DIR") or os.path.expanduser("~/.kist")

def _validate_scope_name(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise KistError(f"{label} must be a string.")
    value = value.strip()
    if not 1 <= len(value) <= 100 or value in {".", ".."}:
        raise KistError(f"Invalid {label} name.")
    if any(c in value for c in ("/", "\\", "\x00")):
        raise KistError(f"{label} cannot contain separators or NUL.")
    return value

def _validate_profile_name(value: str) -> str:
    return _validate_scope_name(value, "profile")

def _validate_secret_key(value: str) -> str:
    if not isinstance(value, str):
        raise KistError("Secret keys must be strings.")
    value = value.strip()
    if not 1 <= len(value) <= 255 or "\x00" in value:
        raise KistError("Invalid secret key length or NUL.")
    if any(not part or part != part.strip() for part in value.split(".")):
        raise KistError("Secret keys require non-empty, unpadded dot segments.")
    return value

def _password_bytes(password: str) -> bytes:
    if not isinstance(password, str) or not password:
        raise MissingKeyError("A non-empty profile password is required.")
    raw = password.encode("utf-8")
    if len(raw) > _MAX_PASSWORD_BYTES:
        raise KistError("Profile password is too large.")
    return raw

def profile_password_path(profile_name: str) -> Path:
    return Path(get_kist_dir()) / f"pwd_{_validate_profile_name(profile_name)}"

def _secure_status(status: os.stat_result, directory: bool = False) -> None:
    valid_kind = stat.S_ISDIR(status.st_mode) if directory else stat.S_ISREG(status.st_mode)
    if not valid_kind or status.st_uid != os.getuid() or stat.S_IMODE(status.st_mode) & 0o077:
        raise InsecureKeyStoreError("Credential storage must be owner-only and owned by this user.")

def _open_secure_directory(path: Path) -> int:
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise InsecureKeyStoreError("Local credential files require POSIX no-follow support; use environment credentials.")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _secure_status(os.fstat(fd), directory=True)
        return fd
    except BaseException:
        os.close(fd)
        raise

def _check_secure_directory(path: Path) -> None:
    fd = _open_secure_directory(path)
    os.close(fd)

def read_secure_local_password(path: Path) -> str:
    """Validate the opened descriptor, not a preceding path-stat result."""
    path = Path(path)
    directory = _open_secure_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as handle:
            _secure_status(os.fstat(handle.fileno()))
            raw = handle.read(_MAX_PASSWORD_BYTES + 1)
            if len(raw) > _MAX_PASSWORD_BYTES:
                raise InsecureKeyStoreError("Credential file is too large.")
            return raw.decode("utf-8").strip()
    finally:
        os.close(directory)

def write_secure_local_password(path: Path, password: str, *, overwrite: bool = False) -> None:
    """Atomic owner-only writes; do not silently repair unsafe existing directories."""
    raw = _password_bytes(password)
    if password != password.strip():
        raise KistError("Local-file passwords cannot have surrounding whitespace.")
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = _open_secure_directory(path.parent)
    temporary = f".kist-{secrets.token_hex(16)}"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        else:
            try:
                os.link(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory,
                        follow_symlinks=False)
            except FileExistsError as exc:
                raise KistError("Credential file already exists.") from exc
            os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.close(directory)

def _profile_env_names(profile: str) -> list[str]:
    """Profile-specific variable names: KIST_PASSWORD_<PROFILE>, then the exact-case spelling."""
    names = [f"KIST_PASSWORD_{profile.upper()}"]
    if profile != profile.upper():
        names.append(f"KIST_PASSWORD_{profile}")
    return names


def _generic_password_applies(profile: str) -> bool:
    """KIST_PASSWORD belongs to KIST_PROFILE when that is set; otherwise it is a last-resort fallback."""
    active = configured_profile()
    return not active or active == profile


def _password_sources(profile: str, allow_env: bool, allow_local_file: bool, allow_generic: bool) -> list[str]:
    """Lookup order for a profile password.

    1. KIST_PASSWORD_<PROFILE> (or the exact-case KIST_PASSWORD_<profile>)
    2. KIST_PASSWORD, when KIST_PROFILE names this profile
    3. ~/.kist/pwd_<profile>
    4. KIST_PASSWORD, when KIST_PROFILE is not set

    A generic password therefore never overrides another profile's own password.
    """
    sources: list[str] = list(_profile_env_names(profile)) if allow_env else []
    generic = allow_env and allow_generic and _generic_password_applies(profile)
    explicit_active = configured_profile() is not None
    if generic and explicit_active:
        sources.append("KIST_PASSWORD")
    if allow_local_file:
        sources.append("file")
    if generic and not explicit_active:
        sources.append("KIST_PASSWORD")
    return sources


def get_profile_password(profile_name: str, auto_generate: bool = False, *,
                         allow_env: bool = True, allow_local_file: bool = True,
                         allow_generic: bool = True) -> str | None:
    profile = _validate_profile_name(profile_name)
    for source in _password_sources(profile, allow_env, allow_local_file, allow_generic):
        if source == "file":
            try:
                value = read_secure_local_password(profile_password_path(profile))
            except FileNotFoundError:
                value = None
        else:
            value = os.getenv(source)
        if value:
            return value
    if auto_generate:
        raise KistError("Implicit generation is disabled; use create_profile_password().")
    return None

def password_history_enabled() -> bool:
    return (kist_setting("KIST_USE_RETIRED_PASSWORDS") or "on").strip().lower() not in {"0", "off", "false", "no"}

# --- Settings files: ~/.kist/env and ~/.kist/env_<profile> -------------------
# Lookup per setting: environment variable, then env_<profile>, then env, then
# the built-in default. Files hold KIST_NAME=value lines and are never executed.
PROFILE_FILE_SETTINGS = ("KIST_ORG_ID", "KIST_PROJECT_ID", "KIST_REPOSITORY_ID", "KIST_DATABASE_URL")
# Machine-wide only: one TLS/production policy per machine, whatever the profile.
MACHINE_FILE_SETTINGS = PROFILE_FILE_SETTINGS + (
    "KIST_ENV", "KIST_TLS_MODE", "KIST_USE_RETIRED_PASSWORDS", "KIST_PROFILE",
)
_MAX_SETTINGS_BYTES = 64 * 1024

def settings_file_path(profile: str | None = None) -> Path:
    name = "env" if profile is None else f"env_{_validate_profile_name(profile)}"
    return Path(get_kist_dir()) / name

def _read_secure_text(path: Path, limit: int) -> str:
    directory = _open_secure_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as handle:
            try:
                _secure_status(os.fstat(handle.fileno()))
            except InsecureKeyStoreError:
                raise InsecureKeyStoreError(
                    f"{path} must be a regular file owned by you with mode 600 (chmod 600 {path}).") from None
            raw = handle.read(limit + 1)
            if len(raw) > limit:
                raise InsecureKeyStoreError(f"{path} is too large.")
            return raw.decode("utf-8")
    finally:
        os.close(directory)

def read_settings_file(path: Path, allowed: tuple[str, ...]) -> dict[str, str]:
    """Parse KIST_NAME=value lines (blank lines and # comments allowed). Missing file: empty."""
    path = Path(path)
    if not os.path.lexists(path):
        return {}
    values: dict[str, str] = {}
    for number, line in enumerate(_read_secure_text(path, _MAX_SETTINGS_BYTES).splitlines(), 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("export "):
            text = text[len("export "):].lstrip()
        key, separator, value = text.partition("=")
        key = key.strip()
        if not separator or not re.fullmatch(r"KIST_[A-Z0-9_]+", key):
            raise KistError(f"{path}:{number}: expected KIST_NAME=value.")
        if key.startswith("KIST_PASSWORD") or key.startswith("KIST_RETIRED_PASSWORDS"):
            raise KistError(f"{path}:{number}: passwords go in ~/.kist/pwd_<profile>, not in {path.name}.")
        if key not in allowed:
            raise KistError(f"{path}:{number}: {key} cannot be set in {path.name} "
                            f"(allowed: {', '.join(allowed)}).")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key] = value
    return values

def kist_setting_with_source(name: str, profile: str | None = None) -> tuple[str | None, str]:
    """(value, source) for a KIST_* setting; source is 'environment', '~/.kist/env_<p>', '~/.kist/env' or 'default'."""
    value = os.environ.get(name)
    if value is not None and value.strip():
        return value, "environment"
    if profile is not None and name in PROFILE_FILE_SETTINGS:
        value = read_settings_file(settings_file_path(profile), PROFILE_FILE_SETTINGS).get(name)
        if value:
            return value, f"~/.kist/env_{_validate_profile_name(profile)}"
    if name in MACHINE_FILE_SETTINGS:
        value = read_settings_file(settings_file_path(None), MACHINE_FILE_SETTINGS).get(name)
        if value:
            return value, "~/.kist/env"
    return None, "default"

def kist_setting(name: str, profile: str | None = None) -> str | None:
    return kist_setting_with_source(name, profile)[0]

def configured_profile() -> str | None:
    """Optional default profile: process environment, then the machine settings file.

    Never read a default profile from env_<profile>; file-based operations still
    select their target profile from their path.
    """
    value = kist_setting("KIST_PROFILE")
    return _validate_profile_name(value) if value and value.strip() else None


def resolve_profile_name(explicit: str | None = None) -> str:
    """Resolve an unspecified CLI/runtime profile without changing file routing."""
    if explicit is not None:
        return _validate_profile_name(explicit)
    return configured_profile() or "default"


def retired_profile_password_files(profile_name: str) -> list[Path]:
    """Retired local passwords kept by 'kist profile rotate', newest first."""
    profile = _validate_profile_name(profile_name)
    directory = Path(get_kist_dir())
    if not directory.is_dir():
        return []
    return sorted(directory.glob(f"pwd_{profile}.old-*"), key=lambda p: p.name, reverse=True)

def retired_profile_passwords(profile_name: str) -> list[tuple[str, str]]:
    """(label, password) pairs for retired passwords, used for decryption only.

    Sources, newest first: ``KIST_RETIRED_PASSWORDS_<PROFILE>`` (one per line,
    for CI) then ``~/.kist/pwd_<profile>.old-<timestamp>`` files. Disabled
    entirely with ``KIST_USE_RETIRED_PASSWORDS=off``.
    """
    if not password_history_enabled():
        return []
    profile = _validate_profile_name(profile_name)
    keys: list[tuple[str, str]] = []
    env_value = os.getenv(f"KIST_RETIRED_PASSWORDS_{profile.upper()}", "")
    for index, line in enumerate(ln.strip() for ln in env_value.splitlines()):
        if line:
            keys.append((f"KIST_RETIRED_PASSWORDS_{profile.upper()}[{index}]", line))
    for path in retired_profile_password_files(profile):
        try:
            keys.append((path.name, read_secure_local_password(path)))
        except (OSError, KistError):
            continue
    return keys

def decrypt_with_password_history(envelope: bytes, profile_name: str, context: dict[str, str],
                             password: str | None) -> tuple[bytes, str | None]:
    """Decrypt with the current password, then with retired passwords (read-only fallback).

    Returns (plaintext, label of the retired password used or None). New encryption
    must always use the current password; this is only for reading older content.
    """
    first_error: DecryptionError | None = None
    if password:
        try:
            return decrypt_envelope(envelope, password, context), None
        except DecryptionError as exc:
            first_error = exc
    for label, retired in retired_profile_passwords(profile_name):
        if retired == password:
            continue
        try:
            return decrypt_envelope(envelope, retired, context), label
        except DecryptionError:
            continue
    if first_error is not None:
        raise first_error
    raise MissingKeyError(f"No password configured for profile {profile_name!r}.")

def create_profile_password(profile_name: str, *, rotate: bool = False) -> str:
    """Create a local password only. Replacing it is NOT ciphertext rotation."""
    if rotate:
        raise KistError("Use 'kist profile rotate'; replacing a password file is not rotation.")
    password = generate_password()
    write_secure_local_password(profile_password_path(profile_name), password)
    return password

def remove_profile_password(profile_name: str) -> bool:
    """Remove a local profile password file if it exists."""
    profile = _validate_profile_name(profile_name)
    path = profile_password_path(profile)
    try:
        os.remove(path)
        return True
    except FileNotFoundError:
        return False

delete_profile_password = remove_profile_password

def resolve_secret_file_path(path_or_name: str | None = None, profile: str | None = None) -> str:
    if path_or_name:
        candidates = [
            path_or_name,
            f"{path_or_name}.yaml",
            f"{path_or_name}.yml",
            os.path.join("secrets", path_or_name),
            os.path.join("secrets", f"{path_or_name}.yaml"),
            os.path.join("secrets", f"{path_or_name}.yml"),
            f"secrets_{path_or_name}.yaml",
            f"secrets_{path_or_name}.yml",
            os.path.join("secrets", f"secrets_{path_or_name}.yaml"),
            os.path.join("secrets", f"secrets_{path_or_name}.yml"),
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                return candidate
        name = path_or_name if path_or_name.endswith((".yaml", ".yml")) else f"{path_or_name}.yaml"
        return os.path.join("secrets", name) if os.path.isdir("secrets") else name

    target_profile = resolve_profile_name(profile)
    if target_profile == "default":
        candidates = [
            os.path.join("secrets", "default.yaml"),
            os.path.join("secrets", "default.yml"),
            os.path.join("secrets", "secrets.yaml"),
            os.path.join("secrets", "secrets.yml"),
            "secrets/default.yaml",
            "secrets/default.yml",
            "secrets.yaml",
            "secrets.yml",
            "secrets_default.yaml",
            "secrets_default.yml",
            "default.yaml",
            "default.yml",
        ]
        for candidate in candidates:
            if os.path.isfile(candidate):
                return candidate
        return os.path.join("secrets", "default.yaml") if os.path.isdir("secrets") else "secrets/default.yaml" if os.path.exists("secrets") else "secrets.yaml"

    candidates = [
        os.path.join("secrets", f"{target_profile}.yaml"),
        os.path.join("secrets", f"{target_profile}.yml"),
        os.path.join("secrets", f"secrets_{target_profile}.yaml"),
        os.path.join("secrets", f"secrets_{target_profile}.yml"),
        f"secrets_{target_profile}.yaml",
        f"secrets_{target_profile}.yml",
        f"{target_profile}.yaml",
        f"{target_profile}.yml",
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return os.path.join("secrets", f"{target_profile}.yaml") if os.path.isdir("secrets") else f"secrets_{target_profile}.yaml"

def profile_from_path(filepath: str) -> str:
    """Profile the Git filter derives from a secret file name (secrets/x.yaml -> x)."""
    name = os.path.basename(filepath)
    base = name[:-5] if name.endswith(".yaml") else name[:-4] if name.endswith(".yml") else name
    return _validate_profile_name("default" if base == "secrets" else base.removeprefix("secrets_"))

def get_profile_and_password(filepath: str, auto_generate: bool = False) -> tuple[str, str | None]:
    profile = profile_from_path(filepath)
    return profile, get_profile_password(profile, auto_generate)

def profile_password_source(profile_name: str, *, allow_generic: bool = True) -> str | None:
    """Where get_profile_password() would read from: env var name, 'file', or None."""
    profile = _validate_profile_name(profile_name)
    for source in _password_sources(profile, True, True, allow_generic):
        if source == "file":
            if profile_password_path(profile).exists():
                return "file"
        elif os.getenv(source):
            return source
    return None

def mask_db_url(db_url: str | None) -> str:
    """Conservative diagnostic: discard userinfo, query, and fragment entirely."""
    if not db_url:
        return ""
    try:
        p = urlsplit(db_url)
        host = p.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port = f":{p.port}" if p.port else ""
        return urlunsplit((p.scheme, host + port, p.path, "", ""))
    except (ValueError, TypeError):
        return "<invalid database URL>"

def _runtime_is_production(production: bool | None) -> bool:
    return production if production is not None else (kist_setting("KIST_ENV") or "development").strip().lower() == "production"

def enforce_ssl_url(db_url: str | None, default_sslmode: str = "require", *,
                    production: bool | None = None) -> str | None:
    if not db_url:
        return db_url
    p = urlsplit(db_url)
    if p.scheme not in {"postgres", "postgresql"} or not p.netloc or p.fragment:
        raise KistError("Database configuration must be a PostgreSQL URL without a fragment.")
    items = parse_qsl(p.query, keep_blank_values=True)
    if len({k for k, _ in items}) != len(items):
        raise KistError("Duplicate database URL options are not supported.")
    query = dict(items)
    requested = (kist_setting("KIST_TLS_MODE") or "auto").strip().lower()
    modes = {"disable", "require", "verify-ca", "verify-full"}
    if requested not in modes | {"auto"}:
        raise KistError("Invalid KIST_TLS_MODE.")
    effective = (query.get("sslmode") or default_sslmode).strip().lower() if requested == "auto" else requested
    if effective not in modes:
        raise KistError("Unsupported sslmode.")
    if effective == "disable" and _runtime_is_production(production):
        raise KistError("TLS cannot be disabled in production.")
    if effective in {"verify-ca", "verify-full"} and not (query.get("sslrootcert") or os.getenv("PGSSLROOTCERT")):
        raise KistError("Certificate verification requires sslrootcert or PGSSLROOTCERT.")
    query["sslmode"] = effective
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(query), ""))

def database_tls_mode(db_url: str | None) -> str | None:
    normalized = enforce_ssl_url(db_url)
    return dict(parse_qsl(urlsplit(normalized).query)).get("sslmode") if normalized else None

_DEFAULT_CONNECTION_OPTIONS = {
    "connect_timeout": 10,
    "keepalives": 1,
    "keepalives_idle": 30,
    "keepalives_interval": 10,
    "keepalives_count": 3,
    "tcp_user_timeout": 20_000,
}


def _connection_kwargs(db_url: str, kwargs: dict[str, Any]) -> dict[str, Any]:
    """Apply defaults without overriding explicit connection options."""
    if any(k in kwargs for k in ("sslmode", "sslrootcert", "sslcert", "sslkey", "service", "host", "hostaddr")):
        raise KistError("Specify transport settings in the database URL, not connection kwargs.")
    explicit = conninfo_to_dict(db_url, **kwargs)
    options = dict(kwargs)
    for name, default in _DEFAULT_CONNECTION_OPTIONS.items():
        if name in explicit:
            continue
        if name == "connect_timeout" and os.getenv("PGCONNECT_TIMEOUT"):
            continue
        options[name] = default
    return options


def safe_db_connect(db_url: str, **kwargs: Any) -> psycopg.Connection[Any]:
    try:
        normalized = enforce_ssl_url(db_url)
        if normalized is None:
            raise KistError("KIST_DATABASE_URL is not configured.")
        return psycopg.connect(normalized, **_connection_kwargs(normalized, kwargs))
    except psycopg.OperationalError as error:
        from kist.read_errors import _connection_failure
        failure = _connection_failure(error)
        if failure is None:
            raise psycopg.OperationalError(f"Database connection failed ({mask_db_url(db_url)}).") from None
    raise failure from None


async def safe_async_db_connect(db_url: str, **kwargs: Any) -> psycopg.AsyncConnection[Any]:
    try:
        normalized = enforce_ssl_url(db_url)
        if normalized is None:
            raise KistError("KIST_DATABASE_URL is not configured.")
        return await psycopg.AsyncConnection.connect(normalized, **_connection_kwargs(normalized, kwargs))
    except psycopg.OperationalError as error:
        from kist.read_errors import _connection_failure
        failure = _connection_failure(error)
        if failure is None:
            raise psycopg.OperationalError(f"Database connection failed ({mask_db_url(db_url)}).") from None
    raise failure from None


def _canonical_aad(context: dict[str, Any]) -> bytes:
    try:
        return json.dumps(context, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise KistError("Context must be valid JSON.") from exc

def _json_bytes(value: Any) -> bytes:
    # Reject non-string mapping keys, unsupported Python types, and non-finite numbers.
    def validate(item: Any) -> None:
        if item is None or type(item) in (str, bool, int, float):
            return
        if isinstance(item, list):
            for v in item:
                validate(v)
            return
        if isinstance(item, dict):
            if any(not isinstance(k, str) for k in item):
                raise KistError("JSON mapping keys must be strings.")
            for v in item.values():
                validate(v)
            return
        raise KistError("Secret values must use JSON types.")
    try:
        validate(value)
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise KistError("Secret value is not valid JSON.") from exc

def _strict_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    def invalid_constant(value: str) -> None:
        raise ValueError("Invalid JSON numeric constant")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecryptionError("Authenticated plaintext is not valid JSON.") from exc

def _derive_aes_key(password: str, salt: bytes, policy: Argon2Policy) -> bytes:
    policy.validated()
    if len(salt) != SALT_LENGTH:
        raise InvalidEnvelopeError("Invalid salt length.")
    return Argon2id(salt=salt, length=32, iterations=policy.iterations,
                    lanes=policy.lanes, memory_cost=policy.memory_cost).derive(_password_bytes(password))

def is_kist_envelope(data: bytes) -> bool:
    """Framing check only; not proof of validity or authentication."""
    return isinstance(data, bytes) and len(data) >= HEADER_SIZE + WRAPPED_KEY_LENGTH + NONCE_LENGTH + AES_GCM_TAG_LENGTH and data.startswith(MAGIC)

def envelope_header_problem(data: bytes) -> str | None:
    """Why ``data`` is not a well-formed v1 envelope, or None. Checks the header only; no password needed."""
    if not is_kist_envelope(data):
        return "not a Kist envelope"
    _, version, algorithm, kdf, flags, memory, iterations, lanes = _PREFIX.unpack(data[:_PREFIX.size])
    if version != ENVELOPE_VERSION or (algorithm, kdf, flags) != (ALGORITHM_AES_256_GCM, KDF_ARGON2ID, ENVELOPE_FLAGS):
        return "unsupported envelope version or algorithms"
    try:
        Argon2Policy(memory, iterations, lanes).validated()
    except KistError:
        return "invalid key-derivation parameters"
    return None

def encrypt_envelope(plaintext: bytes, password: str, context: dict[str, Any],
                     policy: Argon2Policy = Argon2Policy()) -> bytes:
    """Whole-object v1: password wraps random key, random key encrypts content."""
    if not isinstance(plaintext, bytes):
        raise KistError("Plaintext must be bytes.")
    policy.validated()
    salt, wrap_nonce, data_key = os.urandom(16), os.urandom(12), os.urandom(32)
    aad = _canonical_aad(context)
    header = (_PREFIX.pack(MAGIC, ENVELOPE_VERSION, 1, 1, 0, policy.memory_cost, policy.iterations, policy.lanes)
              + salt + wrap_nonce + hashlib.sha256(aad).digest())
    wrapping_key = _derive_aes_key(password, salt, policy)
    wrapped = AESGCM(wrapping_key).encrypt(wrap_nonce, data_key, b"kist-wrap-v1\x00" + header + aad)
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext,
                                         b"kist-content-v1\x00" + header + wrapped + aad)
    return header + wrapped + nonce + ciphertext

def decrypt_envelope(envelope: bytes, password: str, context: dict[str, Any]) -> bytes:
    """Authenticate and decrypt the sole supported random-key v1 envelope."""
    if not is_kist_envelope(envelope):
        raise InvalidEnvelopeError("Not a Kist envelope.")
    magic, version, algorithm, kdf, flags, memory, iterations, lanes = _PREFIX.unpack(envelope[:_PREFIX.size])
    if version != ENVELOPE_VERSION or (algorithm, kdf, flags) != (1, 1, 0):
        raise InvalidEnvelopeError("Unsupported envelope version or algorithms.")
    try:
        policy = Argon2Policy(memory, iterations, lanes).validated()
    except KistError as exc:
        raise InvalidEnvelopeError("KDF parameters exceed supported reader limits.") from exc
    salt = envelope[18:34]
    wrap_nonce = envelope[34:46]
    aad = _canonical_aad(context)
    if not hmac.compare_digest(envelope[46:78], hashlib.sha256(aad).digest()):
        raise DecryptionError("Envelope context mismatch.")
    if len(envelope) < HEADER_SIZE + WRAPPED_KEY_LENGTH + 12 + 16:
        raise InvalidEnvelopeError("Truncated v1 envelope.")
    wrapping_key = _derive_aes_key(password, salt, policy)
    try:
        header = envelope[:HEADER_SIZE]
        wrapped = envelope[HEADER_SIZE:HEADER_SIZE + WRAPPED_KEY_LENGTH]
        data_key = AESGCM(wrapping_key).decrypt(wrap_nonce, wrapped, b"kist-wrap-v1\x00" + header + aad)
        start = HEADER_SIZE + WRAPPED_KEY_LENGTH
        return AESGCM(data_key).decrypt(envelope[start:start + 12], envelope[start + 12:],
                                         b"kist-content-v1\x00" + header + wrapped + aad)
    except InvalidTag as exc:
        raise DecryptionError("Wrong password or modified ciphertext.") from exc

def git_context(profile_name: str, filepath: str, scope: KistScope | None = None) -> dict[str, str]:
    """Build authenticated context for whole-file Git encryption.

    Callers must pass a canonical repository-relative path on every platform.
    Renaming paths/scope/repository IDs requires decrypting and re-encrypting.
    """
    profile = _validate_profile_name(profile_name)
    scope = (scope or KistScope.from_environment(profile)).validated()
    return {"format": "kist-git-v1", "organization": scope.organization,
            "project": scope.project, "profile": profile,
            "repository": kist_setting("KIST_REPOSITORY_ID", profile) or "local-repository",
            "path": os.path.normpath(filepath).replace("\\", "/")}

@dataclass(frozen=True)
class _KeyBundle:
    id: uuid.UUID
    content_key: bytes
    index_key: bytes

# Reject duplicate YAML keys instead of silently keeping the last value, while supporting YAML merge keys (<<).
class _UniqueSafeLoader(yaml.SafeLoader):
    pass

def _unique_mapping(loader: _UniqueSafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[str, Any]:
    seen_explicit_keys: set[str] = set()
    for key_node, _ in node.value:
        if key_node.tag != "tag:yaml.org,2002:merge":
            key = loader.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise KistError("YAML keys must be strings.")
            if key in seen_explicit_keys:
                raise KistError(f"Duplicate YAML key: {key!r}")
            seen_explicit_keys.add(key)

    loader.flatten_mapping(node)
    result: dict[str, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise KistError("YAML keys must be strings.")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result

_UniqueSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)

class Kist:
    """One scoped password-only store. No decrypted keys are cached between calls.

    Initialization is explicit. Scope rows may be created on first use; key
    bundles are created only by writes. Methods open their own READ COMMITTED
    transactions. Restrict the database role and search_path to trusted schemas.
    """
    def __init__(self, profile_name: str | None = None, password: str | None = None,
                 db_url: str | None = None, scope: KistScope | None = None) -> None:
        self.profile_name = resolve_profile_name(profile_name)
        self.scope = (scope or KistScope.from_environment(self.profile_name)).validated()
        self.password = password if password is not None else get_profile_password(self.profile_name)
        if self.password is not None:
            _password_bytes(self.password)
        configured = kist_setting("KIST_DATABASE_URL", self.profile_name) if db_url is None else db_url
        self.db_url = enforce_ssl_url(configured) if configured else None
        self.organization_id: uuid.UUID | None = None
        self.project_id: uuid.UUID | None = None
        self.profile_id: uuid.UUID | None = None
        import threading
        self._scope_init_lock = threading.RLock()

    @classmethod
    def from_file(cls, path: Any, **kwargs: Any) -> Any:
        """Open a read-only, offline store from an encrypted Kist envelope file.

        No database is used. See :class:`kist.file_store.FileKist`.
        """
        from kist.file_store import FileKist
        return FileKist(path, **kwargs)

    def _require_password(self) -> str:
        if not self.password:
            raise MissingKeyError(f"No encryption key configured for profile {self.profile_name!r}.")
        return self.password

    def _require_database(self) -> str:
        if not self.db_url:
            raise KistError("KIST_DATABASE_URL is not configured.")
        return self.db_url

    @classmethod
    def _check_schema(cls, cursor: psycopg.Cursor[Any]) -> None:
        cursor.execute("SELECT to_regclass('kist_schema')")
        if cursor.fetchone()[0] is None:
            raise SchemaVersionError("Initialize the v1 schema explicitly with init_db().")
        cursor.execute("SELECT version FROM kist_schema WHERE singleton = TRUE")
        row = cursor.fetchone()
        if row is None or row[0] != SCHEMA_VERSION:
            raise SchemaVersionError("Unsupported Kist schema version.")

    def init_db(self) -> None:
        with safe_db_connect(self._require_database()) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_xact_lock(%s)", (_lock_id("kist-v1-schema"),))
                cursor.execute(SQL_SCHEMA)
                self._check_schema(cursor)

    def get_or_create_scope(self) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
        from kist._read_budget import _call, _connection
        from kist._read_sql import _cursor
        with _connection(safe_db_connect, self._require_database()) as connection:
            with _cursor(connection) as cursor:
                _call("schema_check", self._check_schema, cursor)
                _call("query", cursor.execute, """INSERT INTO kist_organizations (id, slug) VALUES (%s, %s)
                    ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug RETURNING id""",
                    (uuid.uuid4(), self.scope.organization))
                org = uuid.UUID(str(_call("query", cursor.fetchone)[0]))
                _call("query", cursor.execute, """INSERT INTO kist_projects (id, organization_id, slug) VALUES (%s, %s, %s)
                    ON CONFLICT (organization_id, slug) DO UPDATE SET slug = EXCLUDED.slug RETURNING id""",
                    (uuid.uuid4(), org, self.scope.project))
                project = uuid.UUID(str(_call("query", cursor.fetchone)[0]))
                _call("query", cursor.execute, """INSERT INTO kist_profiles (id, project_id, profile_name) VALUES (%s, %s, %s)
                    ON CONFLICT (project_id, profile_name) DO UPDATE
                    SET profile_name = EXCLUDED.profile_name RETURNING id""",
                    (uuid.uuid4(), project, self.profile_name))
                profile = uuid.UUID(str(_call("query", cursor.fetchone)[0]))
        self.organization_id, self.project_id, self.profile_id = org, project, profile
        return org, project, profile

    def _ensure_scope(self) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
        from kist._read_budget import _call, _lock
        with _lock(self._scope_init_lock, "scope_wait"):
            if self.organization_id is None or self.project_id is None or self.profile_id is None:
                return _call("scope_init", self.get_or_create_scope)
            return self.organization_id, self.project_id, self.profile_id

    def _scope_context(self) -> dict[str, str]:
        org, project, profile = self._ensure_scope()
        return {"organization_id": str(org), "project_id": str(project), "profile_id": str(profile)}

    def _bundle_context(self, bundle_id: uuid.UUID) -> dict[str, str]:
        return {"format": "kist-db-key-bundle-v1", **self._scope_context(),
                "bundle_id": str(bundle_id), "bundle_version": "1", "access_mode": KEY_MODE_PASSWORD}

    def _load_bundle(self, cursor: psycopg.Cursor[Any], *, create: bool = False) -> _KeyBundle | None:
        from kist._read_budget import _call
        _, _, profile = self._ensure_scope()
        _call("query", cursor.execute, """SELECT id, access_mode, bundle_version, wrapped_bundle
                          FROM kist_key_bundles WHERE profile_id = %s""", (profile,))
        row = _call("query", cursor.fetchone)
        if row is None:
            if not create:
                return None
            bundle = _KeyBundle(uuid.uuid4(), os.urandom(32), os.urandom(32))
            # Binary payload contains two separately generated keys.
            wrapped = encrypt_envelope(b"KKB1" + bundle.content_key + bundle.index_key,
                                       self._require_password(), self._bundle_context(bundle.id))
            _call("query", cursor.execute, """INSERT INTO kist_key_bundles
                (id, profile_id, access_mode, bundle_version, wrapped_bundle)
                VALUES (%s, %s, %s, 1, %s)""", (bundle.id, profile, KEY_MODE_PASSWORD, wrapped))
            return bundle
        bundle_id, mode, version, blob = row
        if mode != KEY_MODE_PASSWORD or version != 1:
            raise InvalidEnvelopeError("Unsupported key access mode or bundle version; no fallback permitted.")
        raw_blob = bytes(blob)
        if len(raw_blob) < 5 or raw_blob[4] != ENVELOPE_VERSION:
            raise InvalidEnvelopeError("Database key bundles require envelope v1.")
        raw = _call("key_unlock", decrypt_envelope, raw_blob, self._require_password(),
                    self._bundle_context(uuid.UUID(str(bundle_id))))
        if len(raw) != 68 or not raw.startswith(b"KKB1"):
            raise DecryptionError("Invalid key bundle payload.")
        return _KeyBundle(uuid.UUID(str(bundle_id)), raw[4:36], raw[36:68])

    def _lookup_token(self, bundle: _KeyBundle, key: str) -> bytes:
        context = {"format": "kist-name-index-v1", **self._scope_context(),
                   "secret_key": _validate_secret_key(key)}
        return hmac.new(bundle.index_key, _canonical_aad(context), hashlib.sha256).digest()

    def _row_context(self, bundle: _KeyBundle, row_id: uuid.UUID, token: bytes, version: int) -> bytes:
        if type(version) is not int or version < 1:
            raise InvalidEnvelopeError("Invalid secret version.")
        return _canonical_aad({"format": "kist-db-record-v1", **self._scope_context(),
                               "row_id": str(row_id), "bundle_id": str(bundle.id),
                               "lookup_token": token.hex(), "secret_version": str(version),
                               "crypto_version": "1"})

    def _decode_row(self, bundle: _KeyBundle, row: Any, expected_key: str | None = None) -> tuple[str, Any]:
        row_id, token, bundle_id, crypto_version, version, blob = row
        token, blob = bytes(token), bytes(blob)
        if uuid.UUID(str(bundle_id)) != bundle.id or crypto_version != 1:
            raise InvalidEnvelopeError("Unsupported record key reference or format.")
        if len(token) != 32 or len(blob) < len(_ROW_MAGIC) + 12 + 16 or not blob.startswith(_ROW_MAGIC):
            raise InvalidEnvelopeError("Malformed encrypted database record.")
        start = len(_ROW_MAGIC)
        aad = self._row_context(bundle, uuid.UUID(str(row_id)), token, int(version))
        try:
            raw = AESGCM(bundle.content_key).decrypt(blob[start:start + 12], blob[start + 12:], _ROW_MAGIC + aad)
        except InvalidTag as exc:
            raise DecryptionError("Database record authentication failed.") from exc
        record = _strict_json(raw)
        if not isinstance(record, dict) or set(record) != {"key", "value"}:
            raise DecryptionError("Invalid encrypted record payload.")
        try:
            key = _validate_secret_key(record["key"])
        except KistError as exc:
            raise DecryptionError("Invalid encrypted secret name.") from exc
        if key != record["key"] or not hmac.compare_digest(token, self._lookup_token(bundle, key)):
            raise DecryptionError("Encrypted name does not match lookup token.")
        if expected_key is not None and key != expected_key:
            raise DecryptionError("Encrypted name does not match requested name.")
        return key, record["value"]

    def _lock_profile(self, cursor: psycopg.Cursor[Any]) -> None:
        _, _, profile = self._ensure_scope()
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", (_lock_id(f"kist-v1-profile:{profile}"),))

    def _notify(self, cursor: psycopg.Cursor[Any], row_id: uuid.UUID, event: str) -> None:
        cursor.execute("SELECT pg_notify(%s, %s)", ("kist_secret_updated", json.dumps(
            {"format": "kist-invalidation-v1", "profile_id": str(self.profile_id),
             "secret_id": str(row_id), "event": event}, separators=(",", ":"))))

    def _write(self, operation: Callable[[psycopg.Cursor[Any]], Any], max_retries: int = 3) -> Any:
        if type(max_retries) is not int or not 1 <= max_retries <= 20:
            raise KistError("max_retries must be 1..20.")
        self._ensure_scope()
        for attempt in range(max_retries):
            try:
                with safe_db_connect(self._require_database()) as connection:
                    with connection.cursor() as cursor:
                        cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                        self._check_schema(cursor)
                        self._lock_profile(cursor)
                        result = operation(cursor)
                return result
            except (psycopg.errors.SerializationFailure, psycopg.errors.DeadlockDetected) as exc:
                if attempt + 1 == max_retries:
                    raise ConcurrentWriteError("Mutation exhausted transaction retries.") from exc
                time.sleep(min(0.02 * 2 ** attempt, 0.5) + secrets.randbelow(20) / 1000)
        raise AssertionError("Unreachable retry exit")

    def _store(self, cursor: psycopg.Cursor[Any], bundle: _KeyBundle, key: str, value: Any) -> int:
        token = self._lookup_token(bundle, key)
        cursor.execute("""SELECT id, lookup_token, key_bundle_id, crypto_version, secret_version, encrypted_blob
            FROM kist_secrets WHERE profile_id = %s AND lookup_token = %s""", (self.profile_id, token))
        old = cursor.fetchone()
        if old:
            self._decode_row(bundle, old, key)
        row_id = uuid.UUID(str(old[0])) if old else uuid.uuid4()
        version = int(old[4]) + 1 if old else 1
        if version > 2 ** 63 - 1:
            raise KistError("Secret version exhausted.")
        nonce = os.urandom(12)
        aad = self._row_context(bundle, row_id, token, version)
        blob = _ROW_MAGIC + nonce + AESGCM(bundle.content_key).encrypt(
            nonce, _json_bytes({"key": key, "value": value}), _ROW_MAGIC + aad)
        if old:
            cursor.execute("""UPDATE kist_secrets SET encrypted_blob = %s,
                secret_version = %s, updated_at = NOW() WHERE id = %s AND profile_id = %s""",
                (blob, version, row_id, self.profile_id))
        else:
            cursor.execute("""INSERT INTO kist_secrets
                (id, profile_id, lookup_token, key_bundle_id, crypto_version, secret_version, encrypted_blob)
                VALUES (%s, %s, %s, %s, 1, %s, %s)""",
                (row_id, self.profile_id, token, bundle.id, version, blob))
        self._notify(cursor, row_id, "updated")
        return version

    def set(self, key: str, value: Any, max_retries: int = 3) -> int:
        key = _validate_secret_key(key)
        _json_bytes(value)
        def operation(cursor: psycopg.Cursor[Any]) -> int:
            bundle = self._load_bundle(cursor, create=True)
            if bundle is None:
                raise KistError("Internal error: profile key bundle was not created.")
            return self._store(cursor, bundle, key, value)
        return self._write(operation, max_retries)

    def get(self, key: str, *, timeout: float | None = None) -> Any:
        """Read one value with an optional cooperative budget in seconds."""
        from kist.runtime_reads import get_one
        return get_one(self, key, timeout=timeout)

    def check_health(self, *, level: str = "profile", deep: bool = False,
                     timeout: float = 5.0) -> HealthReport:
        """Bounded read-only health check; see docs/health-checks.md.

        level is liveness, schema, or profile. deep=True (profile only) also
        unlocks the key bundle with the configured password. Expected failures
        are reported, not raised. Nothing is created, written, or cached.
        """
        from kist.health import _check_sync
        return _check_sync(self, level=level, deep=deep, timeout=timeout)

    def _get(self, key: str) -> Any:
        from kist._read_budget import _call, _connection
        from kist._read_sql import _cursor
        from kist.read_errors import _secret_not_found
        key = _validate_secret_key(key)
        self._require_password()
        self._ensure_scope()
        with _connection(safe_db_connect, self._require_database()) as connection:
            with _cursor(connection) as cursor:
                _call("query", cursor.execute, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                _call("schema_check", self._check_schema, cursor)
                bundle = self._load_bundle(cursor)
                if bundle is None:
                    raise _secret_not_found()
                _call("query", cursor.execute, """SELECT id, lookup_token, key_bundle_id, crypto_version, secret_version, encrypted_blob
                    FROM kist_secrets WHERE profile_id = %s AND lookup_token = %s""",
                    (self.profile_id, self._lookup_token(bundle, key)))
                row = _call("query", cursor.fetchone)
                if row is None:
                    raise _secret_not_found()
                return _call("decrypt", self._decode_row, bundle, row, key)[1]

    def get_many(self, keys, default: Any = ..., *, timeout: float | None = None) -> dict[str, Any]:
        """Read requested names in one repeatable-read snapshot with one unlock."""
        from kist.runtime_reads import get_many
        return get_many(self, keys, default=default, timeout=timeout)

    def session(self, *, unlock_ttl_seconds: float = 30.0):
        """Create a bounded read-only unlock session. Use as a context manager."""
        from kist.runtime_reads import ReadSession
        return ReadSession(self, unlock_ttl_seconds)

    def as_async(self):
        """Return a native-async database reader over this configuration."""
        from kist.runtime_reads import AsyncKist
        return AsyncKist(kist=self)

    def async_session(self, *, unlock_ttl_seconds: float = 30.0):
        """Create the native-async equivalent of session()."""
        return self.as_async().session(unlock_ttl_seconds=unlock_ttl_seconds)

    def delete(self, key: str) -> bool:
        key = _validate_secret_key(key)
        def operation(cursor: psycopg.Cursor[Any]) -> bool:
            bundle = self._load_bundle(cursor)
            if bundle is None:
                return False
            cursor.execute("""SELECT id, lookup_token, key_bundle_id, crypto_version, secret_version, encrypted_blob
                FROM kist_secrets WHERE profile_id = %s AND lookup_token = %s""",
                (self.profile_id, self._lookup_token(bundle, key)))
            row = cursor.fetchone()
            if row is None:
                return False
            self._decode_row(bundle, row, key)
            row_id = uuid.UUID(str(row[0]))
            cursor.execute("DELETE FROM kist_secrets WHERE id = %s AND profile_id = %s", (row_id, self.profile_id))
            self._notify(cursor, row_id, "deleted")
            return True
        return self._write(operation)

    def delete_profile(self, profile_name: str | None = None) -> bool:
        target_profile = _validate_profile_name(profile_name or self.profile_name)
        with safe_db_connect(self._require_database()) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                self._check_schema(cursor)
                cursor.execute("SELECT id FROM kist_organizations WHERE slug = %s", (self.scope.organization,))
                org_row = cursor.fetchone()
                if org_row is None:
                    return False
                org_id = uuid.UUID(str(org_row[0]))
                cursor.execute("SELECT id FROM kist_projects WHERE organization_id = %s AND slug = %s", (org_id, self.scope.project))
                proj_row = cursor.fetchone()
                if proj_row is None:
                    return False
                project_id = uuid.UUID(str(proj_row[0]))
                cursor.execute("SELECT id FROM kist_profiles WHERE project_id = %s AND profile_name = %s", (project_id, target_profile))
                profile_row = cursor.fetchone()
                if profile_row is None:
                    return False
                profile_id = uuid.UUID(str(profile_row[0]))
                cursor.execute("DELETE FROM kist_profiles WHERE id = %s", (profile_id,))
                if self.profile_id == profile_id:
                    self.profile_id = None
                return True

    @staticmethod
    def flatten(data: dict[str, Any], parent_key: str = "", sep: str = ".") -> dict[str, Any]:
        if sep != ".":
            raise KistError("Only the dot path separator is supported.")
        if not isinstance(data, dict):
            raise KistError("Secret data must be a mapping.")
        result: dict[str, Any] = {}
        active: set[int] = set()
        def walk(mapping: dict[str, Any], parent: str) -> None:
            if id(mapping) in active:
                raise KistError("Recursive YAML mappings are unsupported.")
            active.add(id(mapping))
            normalized: set[str] = set()
            try:
                for raw_key, value in mapping.items():
                    if not isinstance(raw_key, str):
                        raise KistError("YAML mapping keys must be strings.")
                    segment = raw_key.strip()
                    if not segment or "." in segment or "\x00" in segment or segment in normalized:
                        raise KistError("Invalid or normalization-colliding YAML key.")
                    normalized.add(segment)
                    name = _validate_secret_key(f"{parent}.{segment}" if parent else segment)
                    if isinstance(value, dict) and value:
                        walk(value, name)
                    else:
                        _json_bytes(value)
                        result[name] = value
            finally:
                active.remove(id(mapping))
        walk(data, parent_key)
        return result

    @staticmethod
    def unflatten(data: dict[str, Any], sep: str = ".") -> dict[str, Any]:
        if sep != ".":
            raise KistError("Only the dot separator is supported.")
        root: dict[str, Any] = {}
        leaves: set[tuple[str, ...]] = set()
        normalized: set[str] = set()
        for raw_key, value in data.items():
            key = _validate_secret_key(raw_key)
            if key in normalized:
                raise KistError("Normalization-colliding secret paths.")
            normalized.add(key)
            parts = key.split(".")
            current = root
            for index, part in enumerate(parts[:-1], 1):
                if tuple(parts[:index]) in leaves:
                    raise KistError("Conflicting leaf and nested secret paths.")
                current = current.setdefault(part, {})
            if parts[-1] in current:
                raise KistError("Conflicting leaf and nested secret paths.")
            current[parts[-1]] = value
            leaves.add(tuple(parts))
        return root

    def lock_yaml(self, yaml_string: str, prune: bool = False) -> tuple[int, int]:
        try:
            loaded = yaml.load(yaml_string, Loader=_UniqueSafeLoader)  # noqa: S506 - subclass of yaml.SafeLoader
        except (yaml.YAMLError, RecursionError) as exc:
            raise KistError("Invalid secret YAML.") from exc
        flattened = self.flatten({} if loaded is None else loaded)
        def operation(cursor: psycopg.Cursor[Any]) -> tuple[int, int]:
            bundle = self._load_bundle(cursor, create=True)
            if bundle is None:
                raise KistError("Internal error: profile key bundle was not created.")
            removed = 0
            if prune:
                wanted = {self._lookup_token(bundle, k) for k in flattened}
                cursor.execute("""SELECT id, lookup_token, key_bundle_id, crypto_version, secret_version, encrypted_blob
                    FROM kist_secrets WHERE profile_id = %s""", (self.profile_id,))
                for row in cursor.fetchall():
                    self._decode_row(bundle, row)
                    if bytes(row[1]) not in wanted:
                        row_id = uuid.UUID(str(row[0]))
                        cursor.execute("DELETE FROM kist_secrets WHERE id = %s AND profile_id = %s", (row_id, self.profile_id))
                        self._notify(cursor, row_id, "deleted")
                        removed += 1
            for key in sorted(flattened):
                self._store(cursor, bundle, key, flattened[key])
            return len(flattened), removed
        return self._write(operation)

    def unlock_yaml(self) -> str:
        self._ensure_scope()
        with safe_db_connect(self._require_database()) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                self._check_schema(cursor)
                bundle = self._load_bundle(cursor)
                if bundle is None:
                    return "{}\n"
                cursor.execute("""SELECT id, lookup_token, key_bundle_id, crypto_version, secret_version, encrypted_blob
                    FROM kist_secrets WHERE profile_id = %s""", (self.profile_id,))
                values: dict[str, Any] = {}
                for row in cursor.fetchall():
                    key, value = self._decode_row(bundle, row)
                    if key in values:
                        raise DecryptionError("Duplicate decrypted secret names.")
                    values[key] = value
        nested = self.unflatten(dict(sorted(values.items())))
        return yaml.safe_dump(nested, default_flow_style=False, sort_keys=False, allow_unicode=True)

    def rewrap_profile_password(self, new_password: str, *, policy: Argon2Policy = Argon2Policy()) -> None:
        """Rewrap DB keys only; does NOT rotate data/index keys or change Git/files/env.

        Old snapshots and previously obtained keys remain usable. Update password
        provisioning separately; this is not an atomic cross-platform operation.
        Do not concurrently share this instance while changing its password.
        """
        _password_bytes(new_password)
        policy.validated()
        def operation(cursor: psycopg.Cursor[Any]) -> None:
            bundle = self._load_bundle(cursor)
            if bundle is None:
                raise KistError("No profile password bundle exists to rewrap.")
            wrapped = encrypt_envelope(b"KKB1" + bundle.content_key + bundle.index_key,
                                       new_password, self._bundle_context(bundle.id), policy)
            cursor.execute("""UPDATE kist_key_bundles SET wrapped_bundle = %s,
                wrapper_revision = wrapper_revision + 1, updated_at = NOW()
                WHERE id = %s AND profile_id = %s""", (wrapped, bundle.id, self.profile_id))
            self._notify(cursor, bundle.id, "key_bundle_rewrapped")
        self._write(operation)
        self.password = new_password

    def secret_count(self) -> int | None:
        """Number of secrets in this profile, or None if it has no key bundle yet.

        Opening the bundle also proves the current password is correct.
        """
        self._ensure_scope()
        with safe_db_connect(self._require_database()) as connection:
            with connection.cursor() as cursor:
                self._check_schema(cursor)
                if self._load_bundle(cursor) is None:
                    return None
                cursor.execute("SELECT count(*) FROM kist_secrets WHERE profile_id = %s", (self.profile_id,))
                return int(cursor.fetchone()[0])

    def rotate_profile_keys(self, new_password: str, *, policy: Argon2Policy = Argon2Policy()) -> int:
        """Replace the profile's content and index keys and re-encrypt every secret.

        Runs in one transaction under the profile lock: either every record is
        re-encrypted under fresh random keys wrapped by ``new_password``, or
        nothing changes. Each record's ``secret_version`` is incremented, so
        records from older backups cannot be replayed into the rotated profile,
        and old backups stay readable only with the old password and old keys.
        Returns the number of re-encrypted secrets.
        """
        _password_bytes(new_password)
        policy.validated()
        if new_password == self._require_password():
            raise KistError("The new password must differ from the current one.")

        def operation(cursor: psycopg.Cursor[Any]) -> int:
            old = self._load_bundle(cursor)
            if old is None:
                raise KistError("No profile password bundle exists to rotate.")
            cursor.execute("""SELECT id, lookup_token, key_bundle_id, crypto_version, secret_version, encrypted_blob
                FROM kist_secrets WHERE profile_id = %s ORDER BY id FOR UPDATE""", (self.profile_id,))
            records = []
            for row in cursor.fetchall():
                key, value = self._decode_row(old, row)
                records.append((uuid.UUID(str(row[0])), key, value, int(row[4])))
            new = _KeyBundle(old.id, os.urandom(32), os.urandom(32))
            wrapped = encrypt_envelope(b"KKB1" + new.content_key + new.index_key,
                                       new_password, self._bundle_context(new.id), policy)
            cursor.execute("""UPDATE kist_key_bundles SET wrapped_bundle = %s,
                wrapper_revision = wrapper_revision + 1, updated_at = NOW()
                WHERE id = %s AND profile_id = %s""", (wrapped, new.id, self.profile_id))
            for row_id, key, value, version in records:
                if version >= 2 ** 63 - 1:
                    raise KistError("Secret version exhausted.")
                token = self._lookup_token(new, key)
                nonce = os.urandom(12)
                aad = self._row_context(new, row_id, token, version + 1)
                blob = _ROW_MAGIC + nonce + AESGCM(new.content_key).encrypt(
                    nonce, _json_bytes({"key": key, "value": value}), _ROW_MAGIC + aad)
                cursor.execute("""UPDATE kist_secrets SET lookup_token = %s, secret_version = %s,
                    encrypted_blob = %s, updated_at = NOW() WHERE id = %s AND profile_id = %s""",
                    (token, version + 1, blob, row_id, self.profile_id))
            self._notify(cursor, new.id, "key_bundle_rotated")
            return len(records)

        count = self._write(operation)
        self.password = new_password
        return count

    def git_clean(self) -> None:
        from kist.git import git_clean_stream
        git_clean_stream(self.profile_name, self.password)

    def git_smudge(self) -> None:
        from kist.git import git_smudge_stream
        git_smudge_stream(self.profile_name, self.password)


def _lock_id(name: str) -> int:
    """Stable signed 64-bit advisory ID; collisions serialize, not bypass locks."""
    return int.from_bytes(hashlib.sha256(name.encode("utf-8")).digest()[:8], "big", signed=True)
