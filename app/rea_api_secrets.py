"""OS-secure-storage SecretStore core for dynamic API providers (Phase 1A).

Security & governance invariants:
- v1 uses OS secure storage ONLY:
  - Linux: Secret Service / libsecret via hardened `/usr/bin/secret-tool` subprocess runner
    (`shell=False`, verified executable path, minimal sanitized env, raw secret passed strictly
    on stdin pipe — NEVER argv/env, bounded stdout/stderr reading, total stdout/stderr redaction,
    explicit timeout and child-process termination).
  - Windows: clean DPAPI extension seam (`WindowsDpapiSecretBackendSeam`), fail-closed
    `unsupported_platform` until implemented in a dedicated Windows phase.
  - NO custom AES-GCM passphrase vault, NO plaintext fallback, NO custom crypto protocol,
    NO automatic keyring unlock, NO package installation.
- Presence of `/usr/bin/secret-tool` does NOT guarantee an accessible/unlocked keyring.
  Unavailable, locked, cancelled, missing, or timed-out keyring states fail closed with typed
  errors and safe error codes.
- Raw secrets MUST NEVER appear in argv, env, config JSON, logs, repr/str, exceptions,
  exception chains (`from None`), evidence, SQLite, prompts, exports, or test logs.
- Memory honesty: `SecretLease` keeps a looked-up value scoped only to the caller's narrow
  usage window and drops references on close/exit, without fabricating a Python heap-zeroing
  guarantee (CPython `str` objects are immutable).
- Every `SecretRef` (`ankare.secret-ref/1`) is bound to `(service_name, secret_id, version,
  instance_id, account_id, bound_origin)` and versions are immutable so pinned Phase 1C runs
  remain resolvable across key rotations.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence

from rea_api_url_policy import (
    ApprovedEndpointBinding,
    UrlPolicyError,
    validate_canonical_origin,
)

SECRET_REF_SCHEMA = "ankare.secret-ref/1"
BACKEND_OS_KEYRING_LIBSECRET = "os_keyring_libsecret"
BACKEND_OS_KEYRING_WIN_DPAPI = "os_keyring_win_dpapi"
SUPPORTED_V1_BACKENDS = frozenset((BACKEND_OS_KEYRING_LIBSECRET,))
KNOWN_BACKEND_IDS = frozenset((BACKEND_OS_KEYRING_LIBSECRET, BACKEND_OS_KEYRING_WIN_DPAPI))

DEFAULT_STABLE_SERVICE_NAME = "ankare.rehkc.api_provider"
DEFAULT_DEV_SERVICE_NAME = "ankare.rehkc-dev.api_provider"
DEFAULT_SECRET_TOOL_PATH = "/usr/bin/secret-tool"
DEFAULT_SUBPROCESS_TIMEOUT_SECONDS = 10.0

MAX_SECRET_VALUE_CHARS = 4096
MAX_BACKEND_OUTPUT_BYTES = 16384
MIN_MASKED_HINT_SECRET_LEN = 16

_SECRET_ID_RE = re.compile(r"^sec_[0-9a-f]{32}$")
_INSTANCE_ID_RE = re.compile(r"^prov_[0-9a-f]{32}$")
_ACCOUNT_ID_RE = re.compile(r"^acct_[0-9a-f]{32}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,79}$")
_SAFE_HINT_TAIL_RE = re.compile(r"^[A-Za-z0-9_-]{4}$")

_SAFE_SUBPROCESS_ENV_KEYS = (
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "HOME",
    "LANG",
    "LC_ALL",
)

_HEADER_REDACT_RE = re.compile(
    r"(?i)(\b(?:authorization\s*:\s*bearer|x-api-key\s*:|x-goog-api-key\s*:|api[_-]?key\s*[=:])\s*)([^\s\"',;}\]]+)"
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_service_name() -> str:
    """Resolve channel-isolated keyring service name dynamically (no import-time freeze)."""
    channel = (os.environ.get("REHKC_CHANNEL") or "").strip().lower()
    if channel == "dev":
        return DEFAULT_DEV_SERVICE_NAME
    cfg_override = (os.environ.get("REHKC_CONFIG_DIR") or "").strip()
    if cfg_override and Path(cfg_override).name == "ankare-dev":
        return DEFAULT_DEV_SERVICE_NAME
    return DEFAULT_STABLE_SERVICE_NAME


def redact_text(text: str, known_secrets: Sequence[str] = ()) -> str:
    """Scrub auth headers and any known secret substrings from diagnostic text."""
    if not isinstance(text, str) or not text:
        return ""
    scrubbed = _HEADER_REDACT_RE.sub(r"\1[REDACTED]", text)
    for secret in known_secrets:
        if isinstance(secret, str) and len(secret) >= 4:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
    return scrubbed


def validate_secret_value(raw_secret: Any) -> str:
    """Validate raw API key material without echoing it in any error message."""
    if not isinstance(raw_secret, str):
        raise SecretValidationError("invalid_secret_value", "API secret must be a string.")
    if not raw_secret:
        raise SecretValidationError("empty_secret_value", "API secret must not be empty.")
    if len(raw_secret) > MAX_SECRET_VALUE_CHARS:
        raise SecretValidationError(
            "secret_too_long",
            f"API secret exceeds maximum allowed length ({MAX_SECRET_VALUE_CHARS} chars).",
        )
    if raw_secret != raw_secret.strip(" "):
        raise SecretValidationError(
            "secret_whitespace_boundary",
            "API secret must not have leading or trailing spaces.",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_secret):
        raise SecretValidationError(
            "secret_control_chars",
            "API secret must not contain control characters (e.g. newline, tab, NUL).",
        )
    try:
        raw_secret.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise SecretValidationError(
            "secret_invalid_encoding",
            "API secret contains invalid Unicode surrogate characters.",
        ) from None
    return raw_secret


def build_masked_hint(raw_secret: str) -> str:
    """Produce a non-revealing UI hint: '****REDACTED' for short/unsafe keys, else last 4 safe chars."""
    validate_secret_value(raw_secret)
    if len(raw_secret) < MIN_MASKED_HINT_SECRET_LEN:
        return "****REDACTED"
    tail = raw_secret[-4:]
    if not _SAFE_HINT_TAIL_RE.fullmatch(tail):
        return "****REDACTED"
    return f"****{tail}"


def _require_canonical_origin(raw_origin: Any) -> str:
    if not isinstance(raw_origin, str) or not raw_origin:
        raise SecretValidationError("invalid_bound_origin", "bound_origin must be a canonical http(s) origin")
    try:
        return validate_canonical_origin(raw_origin)
    except UrlPolicyError as exc:
        raise SecretValidationError("invalid_bound_origin", f"bound_origin rejected: {exc.message}") from None


def _resolve_endpoint_sha256(
    *,
    bound_origin: str,
    bound_endpoint: ApprovedEndpointBinding | None = None,
    bound_endpoint_sha256: str | None = None,
) -> str | None:
    if bound_endpoint is not None:
        if not isinstance(bound_endpoint, ApprovedEndpointBinding):
            raise SecretValidationError("invalid_endpoint_binding", "bound_endpoint must be an ApprovedEndpointBinding")
        if bound_endpoint.canonical_origin != bound_origin:
            raise SecretBindingMismatchError(
                "secret_origin_mismatch",
                "ApprovedEndpointBinding canonical_origin does not match bound_origin.",
            )
        computed = bound_endpoint.binding_sha256()
        if bound_endpoint_sha256 is not None and bound_endpoint_sha256 != computed:
            raise SecretBindingMismatchError(
                "secret_endpoint_binding_mismatch",
                "Provided bound_endpoint_sha256 does not match ApprovedEndpointBinding digest.",
            )
        return computed
    if bound_endpoint_sha256 is not None:
        if not isinstance(bound_endpoint_sha256, str) or not _SHA256_RE.fullmatch(bound_endpoint_sha256):
            raise SecretValidationError(
                "invalid_endpoint_binding",
                "bound_endpoint_sha256 must be 64 lowercase hex characters.",
            )
        return bound_endpoint_sha256
    return None


def origin_binding_sha256(canonical_origin: str) -> str:
    """Deterministic SHA-256 digest of a canonical origin for keyring attribute binding."""
    canon = _require_canonical_origin(canonical_origin)
    return hashlib.sha256(f"ankare-origin-v1:{canon}".encode("utf-8")).hexdigest()


def compute_salted_secret_fingerprint(
    *,
    secret_id: str,
    version: int,
    bound_origin: str,
    raw_secret: str,
    fingerprint_salt: str,
    bound_endpoint_sha256: str | None = None,
) -> str:
    """Compute a per-secret-version salted SHA-256 fingerprint for rotation/receipt attestation.

    Justification: Phase 1B/1C durable inference receipts and rotation audits need a
    non-secret way to prove whether key material changed between versions without storing
    raw keys or allowing cross-registry unsalted hash correlation. This value is NEVER
    included in secret-free exports.
    """
    if bound_endpoint_sha256 is None:
        payload = (
            f"ankare-secret-fp-v1:{secret_id}:{version}:{bound_origin}:{fingerprint_salt}:{raw_secret}"
        ).encode("utf-8")
    else:
        payload = (
            f"ankare-secret-fp-v2:{secret_id}:{version}:{bound_origin}:{bound_endpoint_sha256}:{fingerprint_salt}:{raw_secret}"
        ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class SecretStoreError(RuntimeError):
    """Base error for secret storage failures; guaranteed free of raw secret material."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")

    def __repr__(self) -> str:
        return f"{type(self).__name__}(code={self.code!r}, message={self.message!r})"


class SecretValidationError(SecretStoreError):
    """Raised for invalid secret input, malformed SecretRef, or binding/version mismatches."""


class SecretBindingMismatchError(SecretValidationError):
    """Raised when a secret lookup does not match its bound instance, account, origin, or version."""


class SecretNotFoundError(SecretStoreError):
    """Raised when a requested versioned secret does not exist in the OS keyring."""


class SecretBackendUnavailableError(SecretStoreError):
    """Raised when no supported OS secure-storage backend is available in this environment."""


class SecretBackendLockedError(SecretStoreError):
    """Raised when the OS keyring exists but is locked and requires user unlock."""


class SecretBackendCancelledError(SecretStoreError):
    """Raised when the OS keyring prompt or lookup was cancelled."""


class SecretBackendTimeoutError(SecretStoreError):
    """Raised when an OS keyring operation exceeded its deadline and was terminated."""


class SecretLease:
    """Narrow-scope wrapper around a looked-up secret string.

    Guarantees:
    - `__repr__` and `__str__` NEVER reveal the secret value.
    - `close()` / context exit drops the wrapper's reference immediately.
    - Explicit non-guarantee: CPython `str` is immutable; Python cannot guarantee
      physical heap memory zeroing upon object deallocation.
    """

    __slots__ = ("_secret", "_closed", "secret_id", "version", "bound_origin")

    def __init__(self, raw_secret: str, *, secret_id: str, version: int, bound_origin: str):
        self._secret: str | None = raw_secret
        self._closed = False
        self.secret_id = secret_id
        self.version = version
        self.bound_origin = bound_origin

    def reveal(self) -> str:
        if self._closed or self._secret is None:
            raise SecretValidationError("secret_lease_closed", "SecretLease has already been closed.")
        return self._secret

    def close(self) -> None:
        self._secret = None
        self._closed = True

    def __enter__(self) -> "SecretLease":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self._closed else "active"
        return f"<SecretLease secret_id={self.secret_id!r} version={self.version} state={state} value=[REDACTED]>"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class SecretRefIdentity:
    """Secret-free, fingerprint-free opaque identity for durable reconciliation journal and exact delete."""

    secret_id: str
    version: int
    backend: str
    service_name: str
    instance_id: str
    account_id: str
    bound_origin: str
    bound_endpoint_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.secret_id, str) or not _SECRET_ID_RE.fullmatch(self.secret_id):
            raise SecretValidationError("invalid_secret_id", "secret_id must match '^sec_[0-9a-f]{32}$'")
        if type(self.version) is not int or self.version < 1:
            raise SecretValidationError("invalid_secret_version", "secret version must be an integer >= 1")
        if not isinstance(self.backend, str) or self.backend not in KNOWN_BACKEND_IDS:
            raise SecretValidationError("unsupported_secret_backend", f"Unknown secret backend {self.backend!r}")
        if not isinstance(self.service_name, str) or not _SERVICE_NAME_RE.fullmatch(self.service_name):
            raise SecretValidationError("invalid_service_name", "service_name format is invalid")
        if not isinstance(self.instance_id, str) or not _INSTANCE_ID_RE.fullmatch(self.instance_id):
            raise SecretValidationError("invalid_instance_id", "instance_id format is invalid")
        if not isinstance(self.account_id, str) or not _ACCOUNT_ID_RE.fullmatch(self.account_id):
            raise SecretValidationError("invalid_account_id", "account_id format is invalid")
        _require_canonical_origin(self.bound_origin)
        if self.bound_endpoint_sha256 is not None:
            if not isinstance(self.bound_endpoint_sha256, str) or not _SHA256_RE.fullmatch(self.bound_endpoint_sha256):
                raise SecretValidationError(
                    "invalid_endpoint_binding",
                    "bound_endpoint_sha256 must be 64 lowercase hex chars or None",
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "secret_id": self.secret_id,
            "version": self.version,
            "backend": self.backend,
            "service_name": self.service_name,
            "instance_id": self.instance_id,
            "account_id": self.account_id,
            "bound_origin": self.bound_origin,
            "bound_endpoint_sha256": self.bound_endpoint_sha256,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "SecretRefIdentity":
        if not isinstance(raw, Mapping):
            raise SecretValidationError("invalid_secret_ref_identity", "secret_ref identity must be a mapping")
        expected = {
            "secret_id",
            "version",
            "backend",
            "service_name",
            "instance_id",
            "account_id",
            "bound_origin",
            "bound_endpoint_sha256",
        }
        if set(raw.keys()) != expected:
            raise SecretValidationError(
                "invalid_secret_ref_identity",
                "secret_ref identity has missing or unexpected fields",
            )
        return cls(
            secret_id=raw["secret_id"],
            version=raw["version"],
            backend=raw["backend"],
            service_name=raw["service_name"],
            instance_id=raw["instance_id"],
            account_id=raw["account_id"],
            bound_origin=raw["bound_origin"],
            bound_endpoint_sha256=raw["bound_endpoint_sha256"],
        )


@dataclass(frozen=True)
class SecretRef:
    """Immutable, non-secret pointer persisted in registry.json (`ankare.secret-ref/1`)."""

    secret_id: str
    version: int
    backend: str
    service_name: str
    instance_id: str
    account_id: str
    bound_origin: str
    masked_hint: str
    fingerprint_salt: str
    key_fingerprint_sha256: str
    created_at_utc: str
    schema: str = SECRET_REF_SCHEMA
    bound_endpoint_sha256: str | None = None

    def __post_init__(self) -> None:
        if self.schema != SECRET_REF_SCHEMA:
            raise SecretValidationError("unsupported_secret_ref_schema", f"Unsupported SecretRef schema {self.schema!r}")
        if not isinstance(self.secret_id, str) or not _SECRET_ID_RE.fullmatch(self.secret_id):
            raise SecretValidationError("invalid_secret_id", "secret_id must match '^sec_[0-9a-f]{32}$'")
        if type(self.version) is not int or self.version < 1:
            raise SecretValidationError("invalid_secret_version", "secret version must be an integer >= 1")
        if not isinstance(self.backend, str) or self.backend not in KNOWN_BACKEND_IDS:
            raise SecretValidationError("unsupported_secret_backend", f"Unknown secret backend {self.backend!r}")
        if not isinstance(self.service_name, str) or not _SERVICE_NAME_RE.fullmatch(self.service_name):
            raise SecretValidationError("invalid_service_name", "service_name format is invalid")
        if not isinstance(self.instance_id, str) or not _INSTANCE_ID_RE.fullmatch(self.instance_id):
            raise SecretValidationError("invalid_instance_id", "instance_id format is invalid")
        if not isinstance(self.account_id, str) or not _ACCOUNT_ID_RE.fullmatch(self.account_id):
            raise SecretValidationError("invalid_account_id", "account_id format is invalid")
        _require_canonical_origin(self.bound_origin)
        if self.bound_endpoint_sha256 is not None:
            if not isinstance(self.bound_endpoint_sha256, str) or not _SHA256_RE.fullmatch(self.bound_endpoint_sha256):
                raise SecretValidationError(
                    "invalid_endpoint_binding",
                    "bound_endpoint_sha256 must be 64 lowercase hex chars or None",
                )
        if not isinstance(self.masked_hint, str) or not (
            self.masked_hint == "****REDACTED"
            or (
                len(self.masked_hint) == 8
                and self.masked_hint.startswith("****")
                and bool(_SAFE_HINT_TAIL_RE.fullmatch(self.masked_hint[4:]))
            )
        ):
            raise SecretValidationError("invalid_masked_hint", "masked_hint format is invalid")
        if not isinstance(self.fingerprint_salt, str) or not re.fullmatch(r"^[0-9a-f]{32}$", self.fingerprint_salt):
            raise SecretValidationError("invalid_fingerprint_salt", "fingerprint_salt must be 32 lowercase hex chars")
        if not isinstance(self.key_fingerprint_sha256, str) or not _SHA256_RE.fullmatch(self.key_fingerprint_sha256):
            raise SecretValidationError("invalid_key_fingerprint", "key_fingerprint_sha256 must be 64 lowercase hex chars")
        if not isinstance(self.created_at_utc, str) or not self.created_at_utc:
            raise SecretValidationError("invalid_timestamp", "created_at_utc must be a non-empty string")

    def to_identity(self) -> SecretRefIdentity:
        return SecretRefIdentity(
            secret_id=self.secret_id,
            version=self.version,
            backend=self.backend,
            service_name=self.service_name,
            instance_id=self.instance_id,
            account_id=self.account_id,
            bound_origin=self.bound_origin,
            bound_endpoint_sha256=self.bound_endpoint_sha256,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "secret_id": self.secret_id,
            "version": self.version,
            "backend": self.backend,
            "service_name": self.service_name,
            "instance_id": self.instance_id,
            "account_id": self.account_id,
            "bound_origin": self.bound_origin,
            "masked_hint": self.masked_hint,
            "fingerprint_salt": self.fingerprint_salt,
            "key_fingerprint_sha256": self.key_fingerprint_sha256,
            "created_at_utc": self.created_at_utc,
        }
        if self.bound_endpoint_sha256 is not None:
            out["bound_endpoint_sha256"] = self.bound_endpoint_sha256
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "SecretRef":
        if not isinstance(raw, Mapping):
            raise SecretValidationError("invalid_secret_ref", "secret_ref must be a mapping")
        base_keys = {
            "schema",
            "secret_id",
            "version",
            "backend",
            "service_name",
            "instance_id",
            "account_id",
            "bound_origin",
            "masked_hint",
            "fingerprint_salt",
            "key_fingerprint_sha256",
            "created_at_utc",
        }
        keys = set(raw.keys())
        if keys != base_keys and keys != (base_keys | {"bound_endpoint_sha256"}):
            raise SecretValidationError("invalid_secret_ref", "secret_ref has missing or unexpected fields")
        return cls(
            schema=raw["schema"],
            secret_id=raw["secret_id"],
            version=raw["version"],
            backend=raw["backend"],
            service_name=raw["service_name"],
            instance_id=raw["instance_id"],
            account_id=raw["account_id"],
            bound_origin=raw["bound_origin"],
            bound_endpoint_sha256=raw.get("bound_endpoint_sha256"),
            masked_hint=raw["masked_hint"],
            fingerprint_salt=raw["fingerprint_salt"],
            key_fingerprint_sha256=raw["key_fingerprint_sha256"],
            created_at_utc=raw["created_at_utc"],
        )


class PreparedSecretWrite:
    """In-memory staged secret write separating opaque ID/ref generation from OS keyring I/O.

    Allows durable write-ahead intent recording BEFORE the backend store call executes.
    `__repr__`/`__str__` NEVER reveal the raw secret value.
    """

    __slots__ = ("secret_ref", "_raw_secret", "_committed")

    def __init__(self, secret_ref: SecretRef, raw_secret: str):
        self.secret_ref = secret_ref
        self._raw_secret: str | None = raw_secret
        self._committed = False

    def consume_raw_secret(self) -> str:
        if self._committed or self._raw_secret is None:
            raise SecretValidationError("prepared_write_consumed", "PreparedSecretWrite has already been committed or cleared.")
        raw = self._raw_secret
        self._raw_secret = None
        self._committed = True
        return raw

    def discard(self) -> None:
        self._raw_secret = None
        self._committed = True

    def __repr__(self) -> str:
        state = "consumed" if self._committed else "staged"
        return (
            f"<PreparedSecretWrite secret_id={self.secret_ref.secret_id!r} "
            f"version={self.secret_ref.version} state={state} value=[REDACTED]>"
        )

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class BackendAvailability:
    """Honest status report for an OS secret-storage backend."""

    backend_id: str
    available: bool
    status_code: str  # "ready" | "binary_missing" | "dbus_unavailable" | "unsupported_platform" | ...
    detail: str
    requires_live_operation_verification: bool = True


@dataclass(frozen=True)
class SubprocessResult:
    """Result returned by an injected or real hardened subprocess runner."""

    returncode: int
    stdout: bytes
    stderr: bytes


class SubprocessRunner(Protocol):
    """Injectable subprocess execution seam so unit tests NEVER touch the real OS keyring."""

    def run(
        self,
        argv: Sequence[str],
        *,
        stdin_bytes: bytes,
        env: Mapping[str, str],
        timeout_seconds: float,
        max_output_bytes: int,
        cancel_event: threading.Event | None = None,
    ) -> SubprocessResult:
        ...


class SecretBackend(Protocol):
    """Pluggable OS secure-storage backend interface (Linux libsecret now; Windows DPAPI seam)."""

    @property
    def backend_id(self) -> str:
        ...

    def check_availability(self) -> BackendAvailability:
        ...

    def store(
        self,
        *,
        service_name: str,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None = None,
        raw_secret: str,
        label: str,
        cancel_event: threading.Event | None = None,
    ) -> None:
        ...

    def lookup(
        self,
        *,
        service_name: str,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> str:
        ...

    def delete(
        self,
        *,
        service_name: str,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        ...


def _validate_safe_executable(executable_path: str) -> str:
    """Validate that an OS keyring CLI path is absolute, regular, executable, and not world-writable."""
    if not isinstance(executable_path, str) or not executable_path:
        raise SecretBackendUnavailableError("backend_binary_missing", "Secret backend executable path is empty.")
    path = Path(executable_path)
    if not path.is_absolute():
        raise SecretBackendUnavailableError(
            "backend_binary_unsafe",
            "Secret backend executable must be an absolute path.",
        )
    try:
        st = path.stat()
    except OSError:
        raise SecretBackendUnavailableError(
            "backend_binary_missing",
            f"Secret backend executable not found at {executable_path}.",
        ) from None
    if not stat.S_ISREG(st.st_mode):
        raise SecretBackendUnavailableError(
            "backend_binary_unsafe",
            "Secret backend executable must be a regular file.",
        )
    if st.st_mode & 0o002:
        raise SecretBackendUnavailableError(
            "backend_binary_unsafe",
            "Secret backend executable is world-writable and refused.",
        )
    if not os.access(str(path), os.X_OK):
        raise SecretBackendUnavailableError(
            "backend_binary_unsafe",
            "Secret backend executable is not executable.",
        )
    return str(path)


def _sanitized_env(source_env: Mapping[str, str] | None = None) -> dict[str, str]:
    src = os.environ if source_env is None else source_env
    return {k: str(src[k]) for k in _SAFE_SUBPROCESS_ENV_KEYS if k in src and src[k]}


def _has_dbus_session(source_env: Mapping[str, str] | None = None) -> bool:
    src = os.environ if source_env is None else source_env
    if src.get("DBUS_SESSION_BUS_ADDRESS"):
        return True
    runtime_dir = src.get("XDG_RUNTIME_DIR")
    if runtime_dir:
        bus_path = Path(runtime_dir) / "bus"
        try:
            st = bus_path.stat()
            if stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid():
                return True
        except OSError:
            pass
    return False


def _read_bounded_stream(stream: Any, max_bytes: int, sink: list[bytes]) -> None:
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            remaining = max_bytes - total
            if remaining > 0:
                chunks.append(chunk[:remaining])
                total += min(len(chunk), remaining)
            # Keep draining if needed up to a small cap so child doesn't block forever,
            # but cap total drained bytes to avoid runaway memory/CPU.
            if total >= max_bytes:
                break
    except OSError:
        pass
    finally:
        sink.append(b"".join(chunks))


class HardenedSubprocessRunner:
    """Real subprocess runner (`shell=False`, stdin pipe, bounded output, timeout & killpg cleanup)."""

    def run(
        self,
        argv: Sequence[str],
        *,
        stdin_bytes: bytes,
        env: Mapping[str, str],
        timeout_seconds: float,
        max_output_bytes: int,
        cancel_event: threading.Event | None = None,
    ) -> SubprocessResult:
        if not argv or not isinstance(argv[0], str):
            raise SecretBackendUnavailableError("backend_binary_missing", "Empty command argv.")
        proc: subprocess.Popen[bytes] | None = None
        stdout_sink: list[bytes] = []
        stderr_sink: list[bytes] = []
        try:
            proc = subprocess.Popen(
                list(argv),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(env),
                shell=False,
                close_fds=True,
                start_new_session=True,
            )
        except OSError:
            raise SecretBackendUnavailableError(
                "backend_spawn_failed",
                "Failed to start OS keyring helper process.",
            ) from None

        out_thread = threading.Thread(
            target=_read_bounded_stream, args=(proc.stdout, max_output_bytes, stdout_sink), daemon=True
        )
        err_thread = threading.Thread(
            target=_read_bounded_stream, args=(proc.stderr, max_output_bytes, stderr_sink), daemon=True
        )
        out_thread.start()
        err_thread.start()

        try:
            if proc.stdin is not None:
                try:
                    if stdin_bytes:
                        proc.stdin.write(stdin_bytes)
                    proc.stdin.flush()
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            deadline = time.monotonic() + max(0.05, float(timeout_seconds))
            while True:
                rc = proc.poll()
                if rc is not None:
                    break
                if cancel_event is not None and cancel_event.is_set():
                    self._terminate_process_group(proc)
                    raise SecretBackendCancelledError(
                        "keyring_cancelled",
                        "OS keyring operation was cancelled.",
                    )
                if time.monotonic() >= deadline:
                    self._terminate_process_group(proc)
                    raise SecretBackendTimeoutError(
                        "backend_timeout",
                        "OS keyring helper timed out and was terminated.",
                    )
                time.sleep(0.02)

            out_thread.join(timeout=1.0)
            err_thread.join(timeout=1.0)
            return SubprocessResult(
                returncode=int(rc),
                stdout=stdout_sink[0] if stdout_sink else b"",
                stderr=stderr_sink[0] if stderr_sink else b"",
            )
        except BaseException:
            if proc.poll() is None:
                self._terminate_process_group(proc)
            raise
        finally:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

    @staticmethod
    def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=0.5)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass


def _classify_libsecret_stderr(stderr_bytes: bytes, *, operation: str) -> SecretStoreError:
    """Classify stderr into a safe error code WITHOUT ever retaining or echoing raw stderr text."""
    lower = stderr_bytes.decode("utf-8", errors="replace").lower()
    if any(tok in lower for tok in ("dismissed", "cancelled", "canceled", "user declined", "prompt was dismissed")):
        return SecretBackendCancelledError(
            "keyring_cancelled",
            f"OS keyring {operation} was cancelled by the user or prompt.",
        )
    if any(tok in lower for tok in ("locked", "cannot unlock", "collection is locked", "unlock failed")):
        return SecretBackendLockedError(
            "keyring_locked",
            f"OS keyring is locked; unlock your desktop keyring manually before retrying {operation}.",
        )
    if any(
        tok in lower
        for tok in (
            "cannot autolaunch d-bus",
            "dbus",
            "org.freedesktop.secrets",
            "no such interface",
            "serviceunknown",
            "cannot connect",
            "failed to connect",
            "not provided by any .service",
            "session bus",
        )
    ):
        return SecretBackendUnavailableError(
            "keyring_service_unavailable",
            f"Linux Secret Service (org.freedesktop.secrets) is unavailable during {operation}.",
        )
    return SecretBackendUnavailableError(
        "backend_command_failed",
        f"OS keyring helper failed during {operation} (diagnostic details redacted).",
    )


class LinuxLibsecretBackend:
    """Linux Secret Service (libsecret) backend driven via `/usr/bin/secret-tool`.

    - Never passes secret material in `argv` or `env`.
    - Passes raw secret strictly via `stdin` pipe during `store`.
    - Never echoes raw stdout/stderr in exceptions (even if a buggy/malicious helper echoes the secret).
    - Requires explicit `secret_id`, `version`, `instance_id`, `account_id`, and `origin_sha256`
      attributes on every store/lookup/delete — NEVER performs wildcard enumeration or delete.
    """

    def __init__(
        self,
        *,
        executable_path: str = DEFAULT_SECRET_TOOL_PATH,
        runner: SubprocessRunner | None = None,
        timeout_seconds: float = DEFAULT_SUBPROCESS_TIMEOUT_SECONDS,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
        skip_executable_stat_check: bool = False,
    ):
        self._executable_path = executable_path
        self._runner: SubprocessRunner = runner if runner is not None else HardenedSubprocessRunner()
        self._timeout_seconds = float(timeout_seconds)
        self._env_provider = env_provider
        self._skip_executable_stat_check = bool(skip_executable_stat_check)

    @property
    def backend_id(self) -> str:
        return BACKEND_OS_KEYRING_LIBSECRET

    def _resolve_executable(self) -> str:
        if self._skip_executable_stat_check:
            if not isinstance(self._executable_path, str) or not Path(self._executable_path).is_absolute():
                raise SecretBackendUnavailableError(
                    "backend_binary_unsafe",
                    "Secret backend executable must be an absolute path.",
                )
            return self._executable_path
        return _validate_safe_executable(self._executable_path)

    def _current_env(self) -> Mapping[str, str]:
        return self._env_provider() if self._env_provider is not None else os.environ

    def check_availability(self) -> BackendAvailability:
        """Check local prerequisites honestly. Presence of binary does NOT guarantee an unlocked keyring."""
        if not sys.platform.startswith("linux") and not self._skip_executable_stat_check:
            return BackendAvailability(
                backend_id=self.backend_id,
                available=False,
                status_code="unsupported_platform",
                detail=f"Linux libsecret backend is not supported on platform {sys.platform!r}.",
            )
        try:
            self._resolve_executable()
        except SecretBackendUnavailableError as exc:
            return BackendAvailability(
                backend_id=self.backend_id,
                available=False,
                status_code=exc.code,
                detail=exc.message,
            )
        env = self._current_env()
        if not _has_dbus_session(env):
            return BackendAvailability(
                backend_id=self.backend_id,
                available=False,
                status_code="dbus_session_unavailable",
                detail="No active D-Bus user session bus detected; Secret Service cannot be reached.",
            )
        return BackendAvailability(
            backend_id=self.backend_id,
            available=True,
            status_code="prerequisites_present",
            detail="secret-tool binary and D-Bus session detected; keyring lock state is verified on operation.",
            requires_live_operation_verification=True,
        )

    def _require_ready_env(self) -> tuple[str, dict[str, str]]:
        exe = self._resolve_executable()
        src_env = self._current_env()
        if not _has_dbus_session(src_env):
            raise SecretBackendUnavailableError(
                "dbus_session_unavailable",
                "No active D-Bus user session bus detected; OS keyring is unavailable.",
            )
        return exe, _sanitized_env(src_env)

    @staticmethod
    def _attribute_args(
        *,
        service_name: str,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None = None,
    ) -> list[str]:
        attrs = [
            "service",
            service_name,
            "secret_id",
            secret_id,
            "secret_version",
            str(version),
            "instance_id",
            instance_id,
            "account_id",
            account_id,
            "origin_sha256",
            origin_binding_sha256(bound_origin),
        ]
        if bound_endpoint_sha256 is not None:
            attrs.extend(("endpoint_binding_sha256", bound_endpoint_sha256))
        return attrs

    def store(
        self,
        *,
        service_name: str,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None = None,
        raw_secret: str,
        label: str,
        cancel_event: threading.Event | None = None,
    ) -> None:
        validate_secret_value(raw_secret)
        exe, env = self._require_ready_env()
        safe_label = re.sub(r"[^A-Za-z0-9._() -]", "_", label)[:96] or f"AnkaRe API Key ({secret_id} v{version})"
        argv = [
            exe,
            "store",
            f"--label={safe_label}",
            *self._attribute_args(
                service_name=service_name,
                secret_id=secret_id,
                version=version,
                instance_id=instance_id,
                account_id=account_id,
                bound_origin=bound_origin,
                bound_endpoint_sha256=bound_endpoint_sha256,
            ),
        ]
        try:
            result = self._runner.run(
                argv,
                stdin_bytes=raw_secret.encode("utf-8"),
                env=env,
                timeout_seconds=self._timeout_seconds,
                max_output_bytes=MAX_BACKEND_OUTPUT_BYTES,
                cancel_event=cancel_event,
            )
        except SecretStoreError:
            raise
        except Exception:
            raise SecretBackendUnavailableError(
                "backend_runner_error",
                "OS keyring store operation failed unexpectedly (details redacted).",
            ) from None

        if result.returncode != 0:
            raise _classify_libsecret_stderr(result.stderr, operation="store") from None

    def lookup(
        self,
        *,
        service_name: str,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> str:
        exe, env = self._require_ready_env()
        argv = [
            exe,
            "lookup",
            *self._attribute_args(
                service_name=service_name,
                secret_id=secret_id,
                version=version,
                instance_id=instance_id,
                account_id=account_id,
                bound_origin=bound_origin,
                bound_endpoint_sha256=bound_endpoint_sha256,
            ),
        ]
        try:
            result = self._runner.run(
                argv,
                stdin_bytes=b"",
                env=env,
                timeout_seconds=self._timeout_seconds,
                max_output_bytes=MAX_BACKEND_OUTPUT_BYTES,
                cancel_event=cancel_event,
            )
        except SecretStoreError:
            raise
        except Exception:
            raise SecretBackendUnavailableError(
                "backend_runner_error",
                "OS keyring lookup operation failed unexpectedly (details redacted).",
            ) from None

        if result.returncode != 0:
            if result.stderr:
                raise _classify_libsecret_stderr(result.stderr, operation="lookup") from None
            raise SecretNotFoundError(
                "secret_not_found",
                f"Secret {secret_id} (v{version}) was not found in OS keyring.",
            ) from None

        try:
            decoded = result.stdout.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise SecretValidationError(
                "corrupt_secret_material",
                "OS keyring returned non-UTF-8 secret material.",
            ) from None
        # secret-tool lookup may append a trailing newline depending on libsecret version; strip only single trailing LF
        if decoded.endswith("\n"):
            decoded = decoded[:-1]
        if not decoded:
            raise SecretNotFoundError(
                "secret_not_found",
                f"Secret {secret_id} (v{version}) returned empty payload from OS keyring.",
            )
        validate_secret_value(decoded)
        return decoded

    def delete(
        self,
        *,
        service_name: str,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        exe, env = self._require_ready_env()
        argv = [
            exe,
            "clear",
            *self._attribute_args(
                service_name=service_name,
                secret_id=secret_id,
                version=version,
                instance_id=instance_id,
                account_id=account_id,
                bound_origin=bound_origin,
                bound_endpoint_sha256=bound_endpoint_sha256,
            ),
        ]
        try:
            result = self._runner.run(
                argv,
                stdin_bytes=b"",
                env=env,
                timeout_seconds=self._timeout_seconds,
                max_output_bytes=MAX_BACKEND_OUTPUT_BYTES,
                cancel_event=cancel_event,
            )
        except SecretStoreError:
            raise
        except Exception:
            raise SecretBackendUnavailableError(
                "backend_runner_error",
                "OS keyring delete operation failed unexpectedly (details redacted).",
            ) from None

        if result.returncode != 0:
            raise _classify_libsecret_stderr(result.stderr, operation="delete") from None


class WindowsDpapiSecretBackendSeam:
    """Extension seam for future Windows DPAPI secure-storage implementation (fail-closed in Phase 1A)."""

    @property
    def backend_id(self) -> str:
        return BACKEND_OS_KEYRING_WIN_DPAPI

    def check_availability(self) -> BackendAvailability:
        return BackendAvailability(
            backend_id=self.backend_id,
            available=False,
            status_code="windows_dpapi_not_implemented_in_phase1a",
            detail="Windows DPAPI backend seam is reserved for a dedicated Windows phase; no plaintext fallback.",
        )

    def _fail(self) -> None:
        raise SecretBackendUnavailableError(
            "windows_dpapi_not_implemented_in_phase1a",
            "Windows DPAPI backend is not implemented in Phase 1A; refusing insecure fallback.",
        )

    def store(self, **kwargs: Any) -> None:
        self._fail()

    def lookup(self, **kwargs: Any) -> str:
        self._fail()
        raise AssertionError("unreachable")

    def delete(self, **kwargs: Any) -> None:
        self._fail()


class UnsupportedPlatformSecretBackend:
    """Fail-closed backend for platforms without an implemented OS secure-storage driver."""

    def __init__(self, platform_name: str):
        self._platform_name = platform_name

    @property
    def backend_id(self) -> str:
        return f"unsupported_{self._platform_name}"

    def check_availability(self) -> BackendAvailability:
        return BackendAvailability(
            backend_id=self.backend_id,
            available=False,
            status_code="unsupported_platform",
            detail=f"OS secure storage is not supported on platform {self._platform_name!r}; no plaintext fallback.",
        )

    def _fail(self) -> None:
        raise SecretBackendUnavailableError(
            "unsupported_platform",
            f"OS secure storage is not supported on platform {self._platform_name!r}.",
        )

    def store(self, **kwargs: Any) -> None:
        self._fail()

    def lookup(self, **kwargs: Any) -> str:
        self._fail()
        raise AssertionError("unreachable")

    def delete(self, **kwargs: Any) -> None:
        self._fail()


def default_secret_backend(*, platform_name: str | None = None) -> SecretBackend:
    """Select the OS secure-storage backend for the active platform (fail-closed; no plaintext fallback)."""
    plat = sys.platform if platform_name is None else platform_name
    if plat.startswith("linux"):
        return LinuxLibsecretBackend()
    if plat.startswith("win"):
        return WindowsDpapiSecretBackendSeam()
    return UnsupportedPlatformSecretBackend(plat)


class SecretStore:
    """High-level versioned, origin-bound secret lifecycle manager backed exclusively by OS secure storage."""

    def __init__(
        self,
        *,
        backend: SecretBackend | None = None,
        service_name: str | None = None,
        clock: Callable[[], str] = _utc_now_iso,
    ):
        self._backend: SecretBackend = backend if backend is not None else default_secret_backend()
        resolved_service = service_name if service_name is not None else default_service_name()
        if not isinstance(resolved_service, str) or not _SERVICE_NAME_RE.fullmatch(resolved_service):
            raise SecretValidationError("invalid_service_name", "SecretStore service_name format is invalid.")
        self._service_name = resolved_service
        self._clock = clock

    @property
    def backend_id(self) -> str:
        return self._backend.backend_id

    @property
    def service_name(self) -> str:
        return self._service_name

    def availability(self) -> BackendAvailability:
        return self._backend.check_availability()

    def prepare_secret_create(
        self,
        *,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        raw_secret: str,
        bound_endpoint: ApprovedEndpointBinding | None = None,
        bound_endpoint_sha256: str | None = None,
    ) -> PreparedSecretWrite:
        """Stage a brand-new version-1 SecretRef WITHOUT touching the OS keyring yet."""
        validate_secret_value(raw_secret)
        canon_origin = _require_canonical_origin(bound_origin)
        ep_sha = _resolve_endpoint_sha256(
            bound_origin=canon_origin,
            bound_endpoint=bound_endpoint,
            bound_endpoint_sha256=bound_endpoint_sha256,
        )
        secret_id = f"sec_{secrets.token_hex(16)}"
        return self._prepare_version(
            secret_id=secret_id,
            version=1,
            instance_id=instance_id,
            account_id=account_id,
            bound_origin=canon_origin,
            bound_endpoint_sha256=ep_sha,
            raw_secret=raw_secret,
        )

    def prepare_secret_rotate(
        self,
        *,
        previous_ref: SecretRef,
        expected_instance_id: str,
        expected_account_id: str,
        bound_origin: str,
        new_raw_secret: str,
        bound_endpoint: ApprovedEndpointBinding | None = None,
        bound_endpoint_sha256: str | None = None,
        allow_origin_rebind: bool = False,
        allow_endpoint_rebind: bool = False,
    ) -> PreparedSecretWrite:
        """Stage a new immutable version (`version + 1`) WITHOUT touching the OS keyring yet."""
        validate_secret_value(new_raw_secret)
        if not isinstance(previous_ref, SecretRef):
            raise SecretValidationError("invalid_secret_ref", "previous_ref must be a SecretRef")
        canon_origin = _require_canonical_origin(bound_origin)
        ep_sha = _resolve_endpoint_sha256(
            bound_origin=canon_origin,
            bound_endpoint=bound_endpoint,
            bound_endpoint_sha256=bound_endpoint_sha256,
        )
        if previous_ref.instance_id != expected_instance_id or previous_ref.account_id != expected_account_id:
            raise SecretBindingMismatchError(
                "secret_binding_mismatch",
                "Cannot rotate secret: previous_ref does not belong to expected instance/account.",
            )
        rebind_authorized = bool(allow_origin_rebind or allow_endpoint_rebind)
        if previous_ref.bound_origin != canon_origin and not rebind_authorized:
            raise SecretBindingMismatchError(
                "origin_rebind_not_authorized",
                "Cannot rotate secret across different origin without explicit allow_origin_rebind=True.",
            )
        if previous_ref.bound_endpoint_sha256 != ep_sha and not rebind_authorized:
            raise SecretBindingMismatchError(
                "endpoint_rebind_not_authorized",
                "Cannot rotate secret across different approved endpoint binding without explicit rebind authorization.",
            )
        return self._prepare_version(
            secret_id=previous_ref.secret_id,
            version=previous_ref.version + 1,
            instance_id=expected_instance_id,
            account_id=expected_account_id,
            bound_origin=canon_origin,
            bound_endpoint_sha256=ep_sha,
            raw_secret=new_raw_secret,
        )

    def commit_prepared_secret(
        self,
        prepared: PreparedSecretWrite,
        *,
        cancel_event: threading.Event | None = None,
    ) -> SecretRef:
        """Persist a previously staged `PreparedSecretWrite` into the OS keyring."""
        if not isinstance(prepared, PreparedSecretWrite):
            raise SecretValidationError("invalid_prepared_write", "Expected PreparedSecretWrite instance.")
        ref = prepared.secret_ref
        raw_secret = prepared.consume_raw_secret()
        label = f"AnkaRe API Provider ({ref.secret_id} v{ref.version})"
        self._backend.store(
            service_name=ref.service_name,
            secret_id=ref.secret_id,
            version=ref.version,
            instance_id=ref.instance_id,
            account_id=ref.account_id,
            bound_origin=ref.bound_origin,
            bound_endpoint_sha256=ref.bound_endpoint_sha256,
            raw_secret=raw_secret,
            label=label,
            cancel_event=cancel_event,
        )
        return ref

    def create_secret(
        self,
        *,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        raw_secret: str,
        bound_endpoint: ApprovedEndpointBinding | None = None,
        bound_endpoint_sha256: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> SecretRef:
        """Create a new cryptographically random opaque secret_id at version 1."""
        prepared = self.prepare_secret_create(
            instance_id=instance_id,
            account_id=account_id,
            bound_origin=bound_origin,
            raw_secret=raw_secret,
            bound_endpoint=bound_endpoint,
            bound_endpoint_sha256=bound_endpoint_sha256,
        )
        return self.commit_prepared_secret(prepared, cancel_event=cancel_event)

    def rotate_secret(
        self,
        *,
        previous_ref: SecretRef,
        expected_instance_id: str,
        expected_account_id: str,
        bound_origin: str,
        new_raw_secret: str,
        bound_endpoint: ApprovedEndpointBinding | None = None,
        bound_endpoint_sha256: str | None = None,
        allow_origin_rebind: bool = False,
        allow_endpoint_rebind: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> SecretRef:
        """Store a new immutable version (`version + 1`) without deleting `previous_ref`.

        If `bound_origin` or `bound_endpoint` differs from `previous_ref`, explicit
        `allow_origin_rebind=True` / `allow_endpoint_rebind=True` is required.
        """
        prepared = self.prepare_secret_rotate(
            previous_ref=previous_ref,
            expected_instance_id=expected_instance_id,
            expected_account_id=expected_account_id,
            bound_origin=bound_origin,
            new_raw_secret=new_raw_secret,
            bound_endpoint=bound_endpoint,
            bound_endpoint_sha256=bound_endpoint_sha256,
            allow_origin_rebind=allow_origin_rebind,
            allow_endpoint_rebind=allow_endpoint_rebind,
        )
        return self.commit_prepared_secret(prepared, cancel_event=cancel_event)

    def _prepare_version(
        self,
        *,
        secret_id: str,
        version: int,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None,
        raw_secret: str,
    ) -> PreparedSecretWrite:
        salt = secrets.token_hex(16)
        ref = SecretRef(
            secret_id=secret_id,
            version=version,
            backend=self._backend.backend_id,
            service_name=self._service_name,
            instance_id=instance_id,
            account_id=account_id,
            bound_origin=bound_origin,
            bound_endpoint_sha256=bound_endpoint_sha256,
            masked_hint=build_masked_hint(raw_secret),
            fingerprint_salt=salt,
            key_fingerprint_sha256=compute_salted_secret_fingerprint(
                secret_id=secret_id,
                version=version,
                bound_origin=bound_origin,
                bound_endpoint_sha256=bound_endpoint_sha256,
                raw_secret=raw_secret,
                fingerprint_salt=salt,
            ),
            created_at_utc=self._clock(),
        )
        return PreparedSecretWrite(ref, raw_secret)

    def lookup_secret(
        self,
        secret_ref: SecretRef,
        *,
        expected_instance_id: str,
        expected_account_id: str,
        expected_origin: str,
        expected_endpoint: ApprovedEndpointBinding | None = None,
        expected_endpoint_sha256: str | None = None,
        expected_version: int | None = None,
        cancel_event: threading.Event | None = None,
    ) -> SecretLease:
        """Resolve a versioned secret ONLY after strict origin and endpoint-tuple binding verification."""
        self._verify_ref_binding(
            secret_ref,
            expected_instance_id=expected_instance_id,
            expected_account_id=expected_account_id,
            expected_origin=expected_origin,
            expected_endpoint=expected_endpoint,
            expected_endpoint_sha256=expected_endpoint_sha256,
            expected_version=expected_version,
        )
        raw = self._backend.lookup(
            service_name=secret_ref.service_name,
            secret_id=secret_ref.secret_id,
            version=secret_ref.version,
            instance_id=secret_ref.instance_id,
            account_id=secret_ref.account_id,
            bound_origin=secret_ref.bound_origin,
            bound_endpoint_sha256=secret_ref.bound_endpoint_sha256,
            cancel_event=cancel_event,
        )
        observed_fp = compute_salted_secret_fingerprint(
            secret_id=secret_ref.secret_id,
            version=secret_ref.version,
            bound_origin=secret_ref.bound_origin,
            bound_endpoint_sha256=secret_ref.bound_endpoint_sha256,
            raw_secret=raw,
            fingerprint_salt=secret_ref.fingerprint_salt,
        )
        if not secrets.compare_digest(observed_fp, secret_ref.key_fingerprint_sha256):
            raise SecretBindingMismatchError(
                "secret_fingerprint_mismatch",
                "Looked-up secret material does not match pinned SecretRef fingerprint.",
            )
        return SecretLease(
            raw,
            secret_id=secret_ref.secret_id,
            version=secret_ref.version,
            bound_origin=secret_ref.bound_origin,
        )

    def delete_secret_version(
        self,
        secret_ref: SecretRef,
        *,
        expected_instance_id: str,
        expected_account_id: str,
        expected_origin: str,
        expected_endpoint: ApprovedEndpointBinding | None = None,
        expected_endpoint_sha256: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        """Delete ONE exact, fully-bound secret version. Never enumerates or wildcard-deletes."""
        if not isinstance(secret_ref, SecretRef):
            raise SecretValidationError("invalid_secret_ref", "secret_ref must be a SecretRef instance.")
        self.delete_secret_by_identity(
            secret_ref.to_identity(),
            expected_instance_id=expected_instance_id,
            expected_account_id=expected_account_id,
            expected_origin=expected_origin,
            expected_endpoint=expected_endpoint,
            expected_endpoint_sha256=expected_endpoint_sha256 if expected_endpoint_sha256 is not None else secret_ref.bound_endpoint_sha256,
            cancel_event=cancel_event,
        )

    def delete_secret_by_identity(
        self,
        identity: SecretRefIdentity,
        *,
        expected_instance_id: str,
        expected_account_id: str,
        expected_origin: str,
        expected_endpoint: ApprovedEndpointBinding | None = None,
        expected_endpoint_sha256: str | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        """Delete ONE exact secret version using its secret-free, fingerprint-free `SecretRefIdentity`."""
        self._verify_identity_binding(
            identity,
            expected_instance_id=expected_instance_id,
            expected_account_id=expected_account_id,
            expected_origin=expected_origin,
            expected_endpoint=expected_endpoint,
            expected_endpoint_sha256=expected_endpoint_sha256,
            expected_version=identity.version if isinstance(identity, SecretRefIdentity) else None,
        )
        self._backend.delete(
            service_name=identity.service_name,
            secret_id=identity.secret_id,
            version=identity.version,
            instance_id=identity.instance_id,
            account_id=identity.account_id,
            bound_origin=identity.bound_origin,
            bound_endpoint_sha256=identity.bound_endpoint_sha256,
            cancel_event=cancel_event,
        )

    def _verify_ref_binding(
        self,
        secret_ref: SecretRef,
        *,
        expected_instance_id: str,
        expected_account_id: str,
        expected_origin: str,
        expected_endpoint: ApprovedEndpointBinding | None = None,
        expected_endpoint_sha256: str | None = None,
        expected_version: int | None,
    ) -> None:
        if not isinstance(secret_ref, SecretRef):
            raise SecretValidationError("invalid_secret_ref", "secret_ref must be a SecretRef instance.")
        self._verify_identity_binding(
            secret_ref.to_identity(),
            expected_instance_id=expected_instance_id,
            expected_account_id=expected_account_id,
            expected_origin=expected_origin,
            expected_endpoint=expected_endpoint,
            expected_endpoint_sha256=expected_endpoint_sha256,
            expected_version=expected_version,
        )

    def _verify_identity_binding(
        self,
        identity: SecretRefIdentity,
        *,
        expected_instance_id: str,
        expected_account_id: str,
        expected_origin: str,
        expected_endpoint: ApprovedEndpointBinding | None = None,
        expected_endpoint_sha256: str | None = None,
        expected_version: int | None,
    ) -> None:
        if not isinstance(identity, SecretRefIdentity):
            raise SecretValidationError("invalid_secret_ref_identity", "Expected a SecretRefIdentity instance.")
        canon_origin = _require_canonical_origin(expected_origin)
        expected_ep_sha = _resolve_endpoint_sha256(
            bound_origin=canon_origin,
            bound_endpoint=expected_endpoint,
            bound_endpoint_sha256=expected_endpoint_sha256,
        )
        if identity.backend != self._backend.backend_id:
            raise SecretBindingMismatchError(
                "secret_backend_mismatch",
                f"SecretRef backend {identity.backend!r} does not match active backend {self._backend.backend_id!r}.",
            )
        if identity.service_name != self._service_name:
            raise SecretBindingMismatchError(
                "secret_service_mismatch",
                "SecretRef service_name does not match this SecretStore channel.",
            )
        if identity.instance_id != expected_instance_id:
            raise SecretBindingMismatchError(
                "secret_instance_mismatch",
                "SecretRef is bound to a different provider instance.",
            )
        if identity.account_id != expected_account_id:
            raise SecretBindingMismatchError(
                "secret_account_mismatch",
                "SecretRef is bound to a different account.",
            )
        if identity.bound_origin != canon_origin:
            raise SecretBindingMismatchError(
                "secret_origin_mismatch",
                "SecretRef is bound to a different canonical origin; explicit rebind required.",
            )
        if expected_ep_sha is not None:
            if identity.bound_endpoint_sha256 is None:
                raise SecretBindingMismatchError(
                    "secret_endpoint_binding_rebind_required",
                    "Legacy SecretRef lacks full approved endpoint tuple binding; explicit rebind required.",
                )
            if identity.bound_endpoint_sha256 != expected_ep_sha:
                raise SecretBindingMismatchError(
                    "secret_endpoint_binding_mismatch",
                    "SecretRef is bound to a different approved endpoint tuple (path/scope/policy); explicit rebind required.",
                )
        elif identity.bound_endpoint_sha256 is not None:
            raise SecretBindingMismatchError(
                "secret_endpoint_binding_required",
                "Endpoint-bound SecretRef requires matching expected_endpoint or expected_endpoint_sha256.",
            )
        if expected_version is not None and identity.version != expected_version:
            raise SecretBindingMismatchError(
                "secret_version_mismatch",
                f"SecretRef version {identity.version} does not match expected version {expected_version}.",
            )
