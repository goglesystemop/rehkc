"""Versioned, atomic, secret-free API Provider Registry core (`ankare.api-provider-registry/1`).

Phase 1A scope:
- Offline data model, validation, multi-instance/multi-account catalog isolation,
  atomic crash-consistent storage (reusing `PosixStorage` on POSIX), optimistic
  concurrency (file lock + CAS revision), partial-save compensation/reconciliation,
  Phase 1C reference-guard/run-pin seams, and secret-free export/import seams.
- Performs ZERO HTTP/network/DNS calls, ZERO GUI code, ZERO import-time I/O, and
  ZERO edits to legacy configs (`gui_settings.json`, `role-policy.json`, etc.).
- Strictly vendor-neutral: no hardcoded provider names, URLs, or model lists.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
from typing import Any, Callable, Iterator, Mapping, Protocol, Sequence

from rea_api_secrets import (
    PreparedSecretWrite,
    SecretBindingMismatchError,
    SecretLease,
    SecretRef,
    SecretRefIdentity,
    SecretStore,
    SecretStoreError,
    SecretValidationError,
    validate_secret_value,
)
from rea_api_url_policy import (
    ApprovedEndpointBinding,
    DEFAULT_CHAT_COMPLETIONS_PATH,
    DEFAULT_MODELS_PATH,
    EndpointPaths,
    NetworkPolicy,
    UrlPolicyError,
    ValidatedEndpoint,
    validate_base_url,
    validate_canonical_origin,
)
from rehkc_paths import config_dir

REGISTRY_SCHEMA = "ankare.api-provider-registry/1"
REGISTRY_SCHEMA_PREFIX = "ankare.api-provider-registry/"
REGISTRY_SCHEMA_MAJOR = 1
EXPORT_TEMPLATE_SCHEMA = "ankare.api-provider-export/1"
JOURNAL_SCHEMA = "ankare.api-provider-reconciliation-journal/1"
JOURNAL_SCHEMA_PREFIX = "ankare.api-provider-reconciliation-journal/"

REGISTRY_DIR_NAME = "api_providers"
REGISTRY_FILE_NAME = "registry.json"
REGISTRY_LOCK_NAME = "registry.lock"
JOURNAL_FILE_NAME = "reconciliation_journal.json"

# Bounded collection limits (evaluated & justified in Phase 1A ADR)
MAX_PROVIDER_INSTANCES = 32
MAX_ACCOUNTS_PER_INSTANCE = 16
MAX_TOTAL_ACCOUNTS = 512
MAX_CATALOG_ENTRIES_PER_ACCOUNT = 512
MAX_TOTAL_CATALOG_ENTRIES = 2048
MAX_ENABLED_MODELS_FOR_ROLES = 64
MAX_RETAINED_SECRET_VERSIONS_PER_ACCOUNT = 16
MAX_REGISTRY_BYTES = 4 * 1024 * 1024
MAX_JOURNAL_BYTES = 1 * 1024 * 1024
MAX_JOURNAL_ENTRIES = 128
MAX_JSON_DEPTH = 64
DEFAULT_SAFETY_MARGIN_TOKENS = 256

MAX_DISPLAY_NAME_CHARS = 80
MAX_MODEL_DISPLAY_NAME_CHARS = 120
MAX_RAW_MODEL_ID_CHARS = 256
MAX_NOTES_CHARS = 500

PROTOCOL_OPENAI_CHAT_COMPLETIONS = "openai_chat_completions"
SUPPORTED_PROTOCOLS = frozenset((PROTOCOL_OPENAI_CHAT_COMPLETIONS,))
RESERVED_FUTURE_PROTOCOLS = frozenset(("openai_responses", "anthropic_messages", "gemini_native"))

AUTH_KIND_BEARER_API_KEY = "bearer_api_key"
SUPPORTED_AUTH_KINDS = frozenset((AUTH_KIND_BEARER_API_KEY,))

VALID_BINDING_STATES = frozenset(("bound", "rebind_required"))
VALID_HEALTH_STATES = frozenset((
    "untested",
    "healthy",
    "auth_failed",
    "quota_exhausted",
    "rate_limited",
    "endpoint_unreachable",
    "secret_missing",
    "origin_rebind_required",
    "endpoint_rebind_required",
))
VALID_POLICY_COMPATIBILITY_STATES = frozenset((
    "compatible",
    "policy_exceeds_remote_capacity",
))
VALID_JOURNAL_OPERATION_KINDS = frozenset((
    "create_account",
    "rotate_account_secret",
    "delete_secret_cleanup",
    "purge_retained_secret",
))
VALID_JOURNAL_PHASES = frozenset((
    "intent_recorded",
    "secret_written",
    "secret_write_failed",
    "compensation_failed",
    "registry_replace_ambiguous",
    "pending_secret_delete",
    "cleanup_failed",
))
VALID_JOURNAL_CERTAINTIES = frozenset((
    "confirmed_committed",
    "known_uncommitted",
    "uncertain",
))
_OPERATION_ID_RE = re.compile(r"^op_[0-9a-f]{32}$")
VALID_DISCOVERY_SOURCES = frozenset(("remote_models_endpoint", "manual_exact_id"))
VALID_AVAILABILITY_STATES = frozenset((
    "discovered_live",
    "manual_unverified",
    "probe_verified",
    "missing_from_remote",
    "disabled_by_user",
))
VALID_CAPACITY_PROVENANCES = frozenset((
    "unknown",
    "remote_declared",
    "user_declared",
    "observed",
    "probe_verified",
))
VALID_CAPABILITY_PROVENANCES = frozenset((
    "unknown",
    "remote_declared",
    "user_declared",
    "observed",
    "probe_verified",
    "unsupported",
))
VALID_STRUCTURED_OUTPUT_MODES = frozenset((
    "json_schema_strict",
    "json_object_prompt_guided",
    "prompt_only_strict_parse",
))
VALID_REASONING_MODES = frozenset((
    "none",
    "openai_reasoning_effort",
    "thinking_budget_tokens",
))
VALID_REASONING_EFFORTS = frozenset(("none", "minimal", "low", "medium", "high", "xhigh", "max"))
VALID_USAGE_REPORTING = frozenset(("unknown", "reported", "partial", "omitted"))
VALID_PRICING_PROVENANCES = frozenset(("unknown", "remote_declared", "user_declared", "observed"))

MIN_CONTEXT_TOKENS = 1024
MAX_CONTEXT_TOKENS = 4194304
MIN_OUTPUT_TOKENS = 128
MAX_OUTPUT_TOKENS = 1048576

_INSTANCE_ID_RE = re.compile(r"^prov_[0-9a-f]{32}$")
_ACCOUNT_ID_RE = re.compile(r"^acct_[0-9a-f]{32}$")
_CATALOG_ID_RE = re.compile(r"^cat_[0-9a-f]{32}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_ERROR_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")

_FORBIDDEN_EXPORT_SECRET_KEYS = frozenset((
    "api_key",
    "apikey",
    "raw_secret",
    "secret",
    "secret_ref",
    "secret_id",
    "retained_secret_refs",
    "masked_hint",
    "key_fingerprint_sha256",
    "fingerprint_salt",
    "authorization",
    "bearer_token",
    "access_token",
    "refresh_token",
    "password",
))


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_registry_dir() -> Path:
    """Resolve active channel's registry directory dynamically (never frozen at import time).

    Honors `REHKC_CONFIG_DIR` via `rehkc_paths.config_dir()` so dev (`~/.config/ankare-dev`)
    and stable (`~/.config/rehkc`) configurations never cross-contaminate.
    """
    return config_dir() / REGISTRY_DIR_NAME


# ---------------------------------------------------------------------------
# Typed error hierarchy (cleanly distinguishes corrupt/missing/unsupported/locked/etc.)
# ---------------------------------------------------------------------------


class RegistryError(RuntimeError):
    """Base error for API Provider Registry operations (guaranteed free of raw secrets)."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


class RegistryValidationError(RegistryError):
    """Raised when input or schema constraints are violated."""


class RegistryLimitError(RegistryError):
    """Raised when bounded collection size limits are exceeded."""


class RegistryCorruptError(RegistryError):
    """Raised when registry.json is truncated, invalid JSON, malformed, or violates security invariants."""


class RegistryUnsupportedVersionError(RegistryError):
    """Raised when registry.json uses an unknown or newer schema version (never overwritten)."""


class RegistryLockedError(RegistryError):
    """Raised when registry.lock cannot be acquired within timeout."""


class RegistryStaleRevisionError(RegistryError):
    """Raised when optimistic CAS revision check fails due to a concurrent writer."""

    def __init__(self, *, expected_revision: int, actual_revision: int):
        self.expected_revision = expected_revision
        self.actual_revision = actual_revision
        super().__init__(
            "stale_revision",
            f"Registry revision conflict: expected revision {expected_revision}, found {actual_revision}.",
        )


class RegistryNotFoundError(RegistryError):
    """Raised when a requested instance, account, catalog entry, or secret version does not exist."""


class RegistryConflictError(RegistryError):
    """Raised on duplicate keys or unsafe state transitions (e.g. origin change without explicit rebind)."""


class RegistryActiveReferenceError(RegistryError):
    """Raised when an operation is blocked because an active/retained run holds a reference or guard is unverified."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        active_run_ids: tuple[str, ...] = (),
        retained_run_ids: tuple[str, ...] = (),
    ):
        self.active_run_ids = active_run_ids
        self.retained_run_ids = retained_run_ids
        super().__init__(code, message)


@dataclass(frozen=True)
class PendingSecretReconciliation:
    """Explicit record of a known secret version requiring manual or deferred reconciliation."""

    secret_ref: SecretRef
    reason: str
    error_code: str | None = None
    operation_id: str | None = None


@dataclass(frozen=True)
class ReconciliationJournalEntry:
    """Secret-free, fingerprint-free durable write-ahead intent/reconciliation journal entry."""

    operation_id: str
    operation_kind: str
    expected_revision: int
    target_revision: int
    instance_id: str
    account_id: str | None
    bound_origin: str | None
    bound_endpoint_sha256: str | None
    old_secret_ref: SecretRefIdentity | None
    new_secret_ref: SecretRefIdentity | None
    delete_secret_refs: tuple[SecretRefIdentity, ...]
    phase: str
    commit_certainty: str
    created_at_utc: str
    updated_at_utc: str
    last_error_code: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.operation_id, str) or not _OPERATION_ID_RE.fullmatch(self.operation_id):
            raise RegistryValidationError("invalid_operation_id", "operation_id must match '^op_[0-9a-f]{32}$'")
        if self.operation_kind not in VALID_JOURNAL_OPERATION_KINDS:
            raise RegistryValidationError("invalid_journal_entry", f"Unsupported operation_kind {self.operation_kind!r}")
        _require_int(self.expected_revision, "expected_revision", minimum=0)
        _require_int(self.target_revision, "target_revision", minimum=1)
        if not isinstance(self.instance_id, str) or not _INSTANCE_ID_RE.fullmatch(self.instance_id):
            raise RegistryValidationError("invalid_instance_id", "journal instance_id format is invalid")
        if self.account_id is not None and (not isinstance(self.account_id, str) or not _ACCOUNT_ID_RE.fullmatch(self.account_id)):
            raise RegistryValidationError("invalid_account_id", "journal account_id format is invalid")
        if self.bound_origin is not None:
            try:
                validate_canonical_origin(self.bound_origin)
            except UrlPolicyError as exc:
                raise RegistryValidationError("invalid_bound_origin", exc.message) from None
        if self.bound_endpoint_sha256 is not None:
            if not isinstance(self.bound_endpoint_sha256, str) or not re.fullmatch(r"^[0-9a-f]{64}$", self.bound_endpoint_sha256):
                raise RegistryValidationError("invalid_endpoint_binding", "journal bound_endpoint_sha256 is invalid")
        if self.old_secret_ref is not None and not isinstance(self.old_secret_ref, SecretRefIdentity):
            raise RegistryValidationError("invalid_journal_entry", "old_secret_ref must be SecretRefIdentity or None")
        if self.new_secret_ref is not None and not isinstance(self.new_secret_ref, SecretRefIdentity):
            raise RegistryValidationError("invalid_journal_entry", "new_secret_ref must be SecretRefIdentity or None")
        del_refs = tuple(self.delete_secret_refs)
        object.__setattr__(self, "delete_secret_refs", del_refs)
        if any(not isinstance(r, SecretRefIdentity) for r in del_refs):
            raise RegistryValidationError("invalid_journal_entry", "delete_secret_refs must contain SecretRefIdentity")
        if self.phase not in VALID_JOURNAL_PHASES:
            raise RegistryValidationError("invalid_journal_entry", f"Unsupported journal phase {self.phase!r}")
        if self.commit_certainty not in VALID_JOURNAL_CERTAINTIES:
            raise RegistryValidationError("invalid_journal_entry", f"Unsupported commit_certainty {self.commit_certainty!r}")
        _require_iso_utc(self.created_at_utc, "created_at_utc")
        _require_iso_utc(self.updated_at_utc, "updated_at_utc")
        _require_error_code(self.last_error_code, "last_error_code")

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "operation_kind": self.operation_kind,
            "expected_revision": self.expected_revision,
            "target_revision": self.target_revision,
            "instance_id": self.instance_id,
            "account_id": self.account_id,
            "bound_origin": self.bound_origin,
            "bound_endpoint_sha256": self.bound_endpoint_sha256,
            "old_secret_ref": None if self.old_secret_ref is None else self.old_secret_ref.to_dict(),
            "new_secret_ref": None if self.new_secret_ref is None else self.new_secret_ref.to_dict(),
            "delete_secret_refs": [r.to_dict() for r in self.delete_secret_refs],
            "phase": self.phase,
            "commit_certainty": self.commit_certainty,
            "created_at_utc": self.created_at_utc,
            "updated_at_utc": self.updated_at_utc,
            "last_error_code": self.last_error_code,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ReconciliationJournalEntry":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_journal_entry", "Journal entry must be a mapping")
        expected = {
            "operation_id",
            "operation_kind",
            "expected_revision",
            "target_revision",
            "instance_id",
            "account_id",
            "bound_origin",
            "bound_endpoint_sha256",
            "old_secret_ref",
            "new_secret_ref",
            "delete_secret_refs",
            "phase",
            "commit_certainty",
            "created_at_utc",
            "updated_at_utc",
            "last_error_code",
        }
        if set(raw.keys()) != expected:
            raise RegistryValidationError("invalid_journal_entry", "Journal entry has missing or unexpected fields")
        del_raw = raw["delete_secret_refs"]
        if not isinstance(del_raw, list):
            raise RegistryValidationError("invalid_journal_entry", "delete_secret_refs must be a list")
        try:
            old_ref = None if raw["old_secret_ref"] is None else SecretRefIdentity.from_dict(raw["old_secret_ref"])
            new_ref = None if raw["new_secret_ref"] is None else SecretRefIdentity.from_dict(raw["new_secret_ref"])
            del_refs = tuple(SecretRefIdentity.from_dict(item) for item in del_raw)
        except SecretValidationError as exc:
            raise RegistryValidationError(exc.code, exc.message) from None
        return cls(
            operation_id=raw["operation_id"],
            operation_kind=raw["operation_kind"],
            expected_revision=raw["expected_revision"],
            target_revision=raw["target_revision"],
            instance_id=raw["instance_id"],
            account_id=raw["account_id"],
            bound_origin=raw["bound_origin"],
            bound_endpoint_sha256=raw["bound_endpoint_sha256"],
            old_secret_ref=old_ref,
            new_secret_ref=new_ref,
            delete_secret_refs=del_refs,
            phase=raw["phase"],
            commit_certainty=raw["commit_certainty"],
            created_at_utc=raw["created_at_utc"],
            updated_at_utc=raw["updated_at_utc"],
            last_error_code=raw["last_error_code"],
        )


@dataclass(frozen=True)
class ReconciliationEntryAssessment:
    """Read-only diagnostic proof assessment of one durable journal entry against registry.json."""

    entry: ReconciliationJournalEntry
    proven_state: str  # "confirmed_committed" | "known_uncommitted" | "uncertain"
    proof_reason: str
    safe_for_destructive_cleanup: bool
    operator_status: str
    recommended_next_step: str


@dataclass(frozen=True)
class ReconciliationReport:
    """Read-only Phase 1D diagnostics contract for durable crash/reconciliation journal inspection."""

    schema: str
    journal_exists: bool
    registry_revision: int
    entries: tuple[ReconciliationEntryAssessment, ...]
    confirmed_committed_count: int
    known_uncommitted_count: int
    uncertain_count: int
    all_clean: bool
    operator_summary: str


@dataclass(frozen=True)
class ReconciliationOutcome:
    """Honest result of explicit idempotent journal reconciliation (never claims complete if uncertain)."""

    finalized_committed_ids: tuple[str, ...] = ()
    purged_uncommitted_refs: tuple[SecretRefIdentity, ...] = ()
    purged_deleted_refs: tuple[SecretRefIdentity, ...] = ()
    blocked_by_reference_guard_ids: tuple[str, ...] = ()
    uncertain_entry_ids: tuple[str, ...] = ()
    failed_cleanup_ids: tuple[str, ...] = ()
    remaining_entries: tuple[ReconciliationEntryAssessment, ...] = ()
    recovery_complete: bool = True
    operator_summary: str = "no_pending_entries"


class RegistryCommitError(RegistryError):
    """Raised when a coordinated SecretStore + Registry commit fails partially or ambiguously."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        commit_outcome: str,  # "not_committed" | "ambiguous"
        orphan_compensated: bool,
        pending_reconciliation: tuple[PendingSecretReconciliation, ...] = (),
    ):
        self.commit_outcome = commit_outcome
        self.orphan_compensated = orphan_compensated
        self.pending_reconciliation = pending_reconciliation
        super().__init__(code, message)


# ---------------------------------------------------------------------------
# Protocol driver extension seam
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProtocolDriverDescriptor:
    protocol_id: str
    display_name: str
    enabled_in_phase1a: bool
    default_models_path: str | None
    default_inference_path: str | None


PROTOCOL_DRIVER_DESCRIPTORS: Mapping[str, ProtocolDriverDescriptor] = {
    PROTOCOL_OPENAI_CHAT_COMPLETIONS: ProtocolDriverDescriptor(
        protocol_id=PROTOCOL_OPENAI_CHAT_COMPLETIONS,
        display_name="OpenAI-Compatible Chat Completions",
        enabled_in_phase1a=True,
        default_models_path=DEFAULT_MODELS_PATH,
        default_inference_path=DEFAULT_CHAT_COMPLETIONS_PATH,
    ),
    "openai_responses": ProtocolDriverDescriptor(
        protocol_id="openai_responses",
        display_name="OpenAI Responses (Future Extension Seam)",
        enabled_in_phase1a=False,
        default_models_path="/models",
        default_inference_path="/responses",
    ),
    "anthropic_messages": ProtocolDriverDescriptor(
        protocol_id="anthropic_messages",
        display_name="Anthropic Messages (Future Extension Seam)",
        enabled_in_phase1a=False,
        default_models_path=None,
        default_inference_path="/messages",
    ),
    "gemini_native": ProtocolDriverDescriptor(
        protocol_id="gemini_native",
        display_name="Gemini Native REST (Future Extension Seam)",
        enabled_in_phase1a=False,
        default_models_path=None,
        default_inference_path=None,
    ),
}


# ---------------------------------------------------------------------------
# Phase 1C Active / Retained Run Reference Guard seam
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReferenceCheckResult:
    """Result from an authoritative Phase 1C run-reference guard."""

    in_use: bool
    verified: bool
    active_run_ids: tuple[str, ...] = ()
    retained_run_ids: tuple[str, ...] = ()
    reason: str | None = None


class SecretReferenceGuard(Protocol):
    """Phase 1C extension seam: checks whether active or retained runs reference an entity or secret version."""

    def is_instance_in_use(self, instance_id: str) -> ReferenceCheckResult:
        ...

    def is_account_in_use(self, instance_id: str, account_id: str) -> ReferenceCheckResult:
        ...

    def is_secret_version_in_use(self, secret_id: str, version: int) -> ReferenceCheckResult:
        ...


class DefaultUnverifiedReferenceGuard:
    """Phase 1A default guard: never claims destructive secret cleanup is safe without Phase 1C verification."""

    def is_instance_in_use(self, instance_id: str) -> ReferenceCheckResult:
        return ReferenceCheckResult(
            in_use=False,
            verified=False,
            reason="phase1a_no_live_run_reference_index",
        )

    def is_account_in_use(self, instance_id: str, account_id: str) -> ReferenceCheckResult:
        return ReferenceCheckResult(
            in_use=False,
            verified=False,
            reason="phase1a_no_live_run_reference_index",
        )

    def is_secret_version_in_use(self, secret_id: str, version: int) -> ReferenceCheckResult:
        return ReferenceCheckResult(
            in_use=False,
            verified=False,
            reason="phase1a_no_live_run_reference_index",
        )


@dataclass(frozen=True)
class CleanupOutcome:
    """Honest outcome of post-delete or explicit secret cleanup."""

    status: str  # "purged" | "deferred_no_reference_guard" | "deferred_by_caller" | "cleanup_failed_reconciliation_required"
    purged_refs: tuple[SecretRef, ...] = ()
    deferred_refs: tuple[SecretRef, ...] = ()
    pending_reconciliation: tuple[PendingSecretReconciliation, ...] = ()


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _require_bool(val: Any, field_name: str) -> bool:
    if type(val) is not bool:
        raise RegistryValidationError("invalid_type", f"{field_name} must be a boolean")
    return val


def _require_int(val: Any, field_name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if type(val) is not int:
        raise RegistryValidationError("invalid_type", f"{field_name} must be an integer")
    if minimum is not None and val < minimum:
        raise RegistryValidationError("value_out_of_range", f"{field_name} must be >= {minimum}")
    if maximum is not None and val > maximum:
        raise RegistryValidationError("value_out_of_range", f"{field_name} must be <= {maximum}")
    return val


def _require_printable_text(val: Any, field_name: str, *, min_len: int, max_len: int, strip: bool = True) -> str:
    if not isinstance(val, str):
        raise RegistryValidationError("invalid_type", f"{field_name} must be a string")
    text = val.strip() if strip else val
    if len(text) < min_len or len(text) > max_len:
        raise RegistryValidationError(
            "invalid_length",
            f"{field_name} length must be between {min_len} and {max_len} characters",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise RegistryValidationError("control_characters_rejected", f"{field_name} must not contain control characters")
    return text


def _require_raw_model_id(val: Any) -> str:
    """Validate exact wire model ID without case-folding or mutating characters."""
    if not isinstance(val, str):
        raise RegistryValidationError("invalid_raw_model_id", "raw_model_id must be a string")
    if not val or len(val) > MAX_RAW_MODEL_ID_CHARS:
        raise RegistryValidationError(
            "invalid_raw_model_id",
            f"raw_model_id length must be between 1 and {MAX_RAW_MODEL_ID_CHARS} characters",
        )
    if val != val.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
        raise RegistryValidationError(
            "invalid_raw_model_id",
            "raw_model_id must not have leading/trailing whitespace or control characters",
        )
    return val


def _require_iso_utc(val: Any, field_name: str, *, allow_none: bool = False) -> str | None:
    if val is None and allow_none:
        return None
    if not isinstance(val, str) or not _ISO_UTC_RE.fullmatch(val):
        raise RegistryValidationError("invalid_timestamp", f"{field_name} must be an ISO-8601 UTC timestamp")
    return val


def _require_error_code(val: Any, field_name: str) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str) or not _ERROR_CODE_RE.fullmatch(val):
        raise RegistryValidationError("invalid_error_code", f"{field_name} must be a safe machine error code")
    return val


def _sanitize_remote_display_name(raw_name: Any, *, fallback_raw_model_id: str) -> str:
    """Safely sanitize and bound a remote catalog display_name without EVER mutating raw_model_id."""
    if isinstance(raw_name, str):
        cleaned = "".join(" " if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in raw_name)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if cleaned:
            return cleaned[:MAX_MODEL_DISPLAY_NAME_CHARS]
    return fallback_raw_model_id[:MAX_MODEL_DISPLAY_NAME_CHARS]


def _check_json_depth(value: Any, *, max_depth: int, _depth: int = 0) -> None:
    if _depth > max_depth:
        raise RegistryCorruptError(
            "json_depth_exceeded",
            f"JSON nesting depth exceeds maximum allowed limit ({max_depth}).",
        )
    if isinstance(value, dict):
        for v in value.values():
            _check_json_depth(v, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_json_depth(item, max_depth=max_depth, _depth=_depth + 1)


def strict_json_loads(raw_data: bytes | str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON strictly: rejects duplicate keys at every nesting level, NaN/Infinity, and excessive depth."""
    if isinstance(raw_data, bytes):
        try:
            text = raw_data.decode("utf-8")
        except UnicodeDecodeError:
            raise RegistryCorruptError("corrupt_json", "File is not valid UTF-8 JSON.") from None
    elif isinstance(raw_data, str):
        text = raw_data
    else:
        raise RegistryCorruptError("corrupt_json", "Expected UTF-8 bytes or string for JSON parsing.")

    def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                raise RegistryCorruptError("duplicate_json_key", f"Duplicate JSON object key {key!r} rejected.")
            obj[key] = val
        return obj

    def _reject_constant(token: str) -> Any:
        raise RegistryCorruptError("nonstandard_json_constant", f"Nonstandard JSON constant {token!r} rejected.")

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except RegistryCorruptError:
        raise
    except RecursionError:
        raise RegistryCorruptError(
            "json_depth_exceeded",
            f"JSON nesting depth exceeds maximum allowed limit ({max_depth}).",
        ) from None
    except json.JSONDecodeError:
        raise RegistryCorruptError("corrupt_json", "File is corrupt or truncated JSON.") from None

    _check_json_depth(parsed, max_depth=max_depth)
    return parsed


# ---------------------------------------------------------------------------
# Immutable Domain Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AccountHealthStatus:
    state: str = "untested"
    last_checked_at_utc: str | None = None
    last_error_code: str | None = None
    cooldown_until_utc: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.state, str) or self.state not in VALID_HEALTH_STATES:
            raise RegistryValidationError("invalid_health_state", f"Unsupported health state {self.state!r}")
        _require_iso_utc(self.last_checked_at_utc, "last_checked_at_utc", allow_none=True)
        _require_error_code(self.last_error_code, "last_error_code")
        _require_iso_utc(self.cooldown_until_utc, "cooldown_until_utc", allow_none=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "last_checked_at_utc": self.last_checked_at_utc,
            "last_error_code": self.last_error_code,
            "cooldown_until_utc": self.cooldown_until_utc,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "AccountHealthStatus":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_health_status", "health_status must be a mapping")
        expected = {"state", "last_checked_at_utc", "last_error_code", "cooldown_until_utc"}
        if set(raw.keys()) != expected:
            raise RegistryValidationError("invalid_health_status", "health_status has missing or unexpected fields")
        return cls(
            state=raw["state"],
            last_checked_at_utc=raw["last_checked_at_utc"],
            last_error_code=raw["last_error_code"],
            cooldown_until_utc=raw["cooldown_until_utc"],
        )


@dataclass(frozen=True)
class CatalogRefreshState:
    last_attempt_at_utc: str | None = None
    last_success_at_utc: str | None = None
    last_generation: int = 0
    last_error_code: str | None = None
    last_catalog_complete: bool = True

    def __post_init__(self) -> None:
        _require_iso_utc(self.last_attempt_at_utc, "last_attempt_at_utc", allow_none=True)
        _require_iso_utc(self.last_success_at_utc, "last_success_at_utc", allow_none=True)
        _require_int(self.last_generation, "last_generation", minimum=0)
        _require_error_code(self.last_error_code, "last_error_code")
        _require_bool(self.last_catalog_complete, "last_catalog_complete")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "last_attempt_at_utc": self.last_attempt_at_utc,
            "last_success_at_utc": self.last_success_at_utc,
            "last_generation": self.last_generation,
            "last_error_code": self.last_error_code,
        }
        if not self.last_catalog_complete:
            out["last_catalog_complete"] = False
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "CatalogRefreshState":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_refresh_state", "catalog_refresh_state must be a mapping")
        base_keys = {"last_attempt_at_utc", "last_success_at_utc", "last_generation", "last_error_code"}
        keys = set(raw.keys())
        if keys != base_keys and keys != (base_keys | {"last_catalog_complete"}):
            raise RegistryValidationError(
                "invalid_refresh_state", "catalog_refresh_state has missing or unexpected fields"
            )
        return cls(
            last_attempt_at_utc=raw["last_attempt_at_utc"],
            last_success_at_utc=raw["last_success_at_utc"],
            last_generation=raw["last_generation"],
            last_error_code=raw["last_error_code"],
            last_catalog_complete=raw.get("last_catalog_complete", True),
        )


@dataclass(frozen=True)
class ModelCapabilities:
    """Honest model capability declarations with strict provenance separation (Jale Correction A).

    Unknown capabilities MUST remain `None` with provenance `'unknown'` — NEVER auto-filled
    with guessed defaults like 16384 or 1024.
    """

    context_window_tokens: int | None = None
    context_window_provenance: str = "unknown"
    max_output_tokens: int | None = None
    max_output_provenance: str = "unknown"
    structured_output_mode: str | None = None
    structured_output_provenance: str = "unknown"
    reasoning_mode: str | None = None
    reasoning_provenance: str = "unknown"
    reasoning_allowed_efforts: tuple[str, ...] = ()
    temperature_supported: bool | None = None
    streaming_supported: bool | None = None
    usage_reporting: str = "unknown"

    def __post_init__(self) -> None:
        if self.context_window_provenance not in VALID_CAPACITY_PROVENANCES:
            raise RegistryValidationError("invalid_provenance", "Invalid context_window_provenance")
        if self.context_window_provenance == "unknown":
            if self.context_window_tokens is not None:
                raise RegistryValidationError(
                    "contradictory_unknown_capacity",
                    "context_window_tokens must be None when context_window_provenance is 'unknown'",
                )
        else:
            _require_int(
                self.context_window_tokens,
                "context_window_tokens",
                minimum=MIN_CONTEXT_TOKENS,
                maximum=MAX_CONTEXT_TOKENS,
            )

        if self.max_output_provenance not in VALID_CAPACITY_PROVENANCES:
            raise RegistryValidationError("invalid_provenance", "Invalid max_output_provenance")
        if self.max_output_provenance == "unknown":
            if self.max_output_tokens is not None:
                raise RegistryValidationError(
                    "contradictory_unknown_capacity",
                    "max_output_tokens must be None when max_output_provenance is 'unknown'",
                )
        else:
            _require_int(
                self.max_output_tokens,
                "max_output_tokens",
                minimum=MIN_OUTPUT_TOKENS,
                maximum=MAX_OUTPUT_TOKENS,
            )

        if (
            self.context_window_tokens is not None
            and self.max_output_tokens is not None
            and self.max_output_tokens >= self.context_window_tokens
        ):
            raise RegistryValidationError(
                "contradictory_capacity",
                "max_output_tokens must be strictly less than context_window_tokens",
            )

        if self.structured_output_provenance not in VALID_CAPABILITY_PROVENANCES:
            raise RegistryValidationError("invalid_provenance", "Invalid structured_output_provenance")
        if self.structured_output_provenance in ("unknown", "unsupported"):
            if self.structured_output_mode is not None:
                raise RegistryValidationError(
                    "contradictory_structured_output",
                    "structured_output_mode must be None when provenance is 'unknown' or 'unsupported'",
                )
        else:
            if self.structured_output_mode not in VALID_STRUCTURED_OUTPUT_MODES:
                raise RegistryValidationError(
                    "invalid_structured_output_mode",
                    f"Unsupported structured_output_mode {self.structured_output_mode!r}",
                )

        if self.reasoning_provenance not in VALID_CAPABILITY_PROVENANCES:
            raise RegistryValidationError("invalid_provenance", "Invalid reasoning_provenance")
        efforts_tuple = tuple(self.reasoning_allowed_efforts)
        object.__setattr__(self, "reasoning_allowed_efforts", efforts_tuple)
        if self.reasoning_provenance in ("unknown", "unsupported"):
            if self.reasoning_mode is not None or efforts_tuple:
                raise RegistryValidationError(
                    "contradictory_reasoning",
                    "reasoning_mode and reasoning_allowed_efforts must be unset when provenance is 'unknown' or 'unsupported'",
                )
        else:
            if self.reasoning_mode not in VALID_REASONING_MODES:
                raise RegistryValidationError("invalid_reasoning_mode", f"Unsupported reasoning_mode {self.reasoning_mode!r}")
            if any(not isinstance(e, str) or e not in VALID_REASONING_EFFORTS for e in efforts_tuple):
                raise RegistryValidationError("invalid_reasoning_efforts", "reasoning_allowed_efforts contains invalid value")
            if len(set(efforts_tuple)) != len(efforts_tuple):
                raise RegistryValidationError("invalid_reasoning_efforts", "reasoning_allowed_efforts must not have duplicates")
            if self.reasoning_mode != "openai_reasoning_effort" and efforts_tuple:
                raise RegistryValidationError(
                    "contradictory_reasoning",
                    "reasoning_allowed_efforts is only valid for reasoning_mode='openai_reasoning_effort'",
                )

        if self.temperature_supported is not None:
            _require_bool(self.temperature_supported, "temperature_supported")
        if self.streaming_supported is not None:
            _require_bool(self.streaming_supported, "streaming_supported")
        if self.usage_reporting not in VALID_USAGE_REPORTING:
            raise RegistryValidationError("invalid_usage_reporting", f"Invalid usage_reporting {self.usage_reporting!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "context_window_tokens": self.context_window_tokens,
            "context_window_provenance": self.context_window_provenance,
            "max_output_tokens": self.max_output_tokens,
            "max_output_provenance": self.max_output_provenance,
            "structured_output_mode": self.structured_output_mode,
            "structured_output_provenance": self.structured_output_provenance,
            "reasoning_mode": self.reasoning_mode,
            "reasoning_provenance": self.reasoning_provenance,
            "reasoning_allowed_efforts": list(self.reasoning_allowed_efforts),
            "temperature_supported": self.temperature_supported,
            "streaming_supported": self.streaming_supported,
            "usage_reporting": self.usage_reporting,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ModelCapabilities":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_capabilities", "capabilities must be a mapping")
        expected = {
            "context_window_tokens",
            "context_window_provenance",
            "max_output_tokens",
            "max_output_provenance",
            "structured_output_mode",
            "structured_output_provenance",
            "reasoning_mode",
            "reasoning_provenance",
            "reasoning_allowed_efforts",
            "temperature_supported",
            "streaming_supported",
            "usage_reporting",
        }
        if set(raw.keys()) != expected:
            raise RegistryValidationError("invalid_capabilities", "capabilities has missing or unexpected fields")
        efforts = raw["reasoning_allowed_efforts"]
        if not isinstance(efforts, list):
            raise RegistryValidationError("invalid_reasoning_efforts", "reasoning_allowed_efforts must be a list")
        return cls(
            context_window_tokens=raw["context_window_tokens"],
            context_window_provenance=raw["context_window_provenance"],
            max_output_tokens=raw["max_output_tokens"],
            max_output_provenance=raw["max_output_provenance"],
            structured_output_mode=raw["structured_output_mode"],
            structured_output_provenance=raw["structured_output_provenance"],
            reasoning_mode=raw["reasoning_mode"],
            reasoning_provenance=raw["reasoning_provenance"],
            reasoning_allowed_efforts=tuple(efforts),
            temperature_supported=raw["temperature_supported"],
            streaming_supported=raw["streaming_supported"],
            usage_reporting=raw["usage_reporting"],
        )


@dataclass(frozen=True)
class ModelPolicyLimits:
    """Optional operator-imposed policy ceilings, strictly separate from model actual capacity."""

    max_input_tokens_policy: int | None = None
    max_output_tokens_policy: int | None = None

    def __post_init__(self) -> None:
        if self.max_input_tokens_policy is not None:
            _require_int(
                self.max_input_tokens_policy,
                "max_input_tokens_policy",
                minimum=MIN_CONTEXT_TOKENS,
                maximum=MAX_CONTEXT_TOKENS,
            )
        if self.max_output_tokens_policy is not None:
            _require_int(
                self.max_output_tokens_policy,
                "max_output_tokens_policy",
                minimum=MIN_OUTPUT_TOKENS,
                maximum=MAX_OUTPUT_TOKENS,
            )
        if (
            self.max_input_tokens_policy is not None
            and self.max_output_tokens_policy is not None
            and self.max_output_tokens_policy >= self.max_input_tokens_policy
        ):
            raise RegistryValidationError(
                "contradictory_policy_limits",
                "max_output_tokens_policy must be strictly less than max_input_tokens_policy",
            )

    def to_dict(self) -> dict[str, int | None]:
        return {
            "max_input_tokens_policy": self.max_input_tokens_policy,
            "max_output_tokens_policy": self.max_output_tokens_policy,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ModelPolicyLimits":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_policy_limits", "policy_limits must be a mapping")
        expected = {"max_input_tokens_policy", "max_output_tokens_policy"}
        if set(raw.keys()) != expected:
            raise RegistryValidationError("invalid_policy_limits", "policy_limits has missing or unexpected fields")
        return cls(
            max_input_tokens_policy=raw["max_input_tokens_policy"],
            max_output_tokens_policy=raw["max_output_tokens_policy"],
        )


@dataclass(frozen=True)
class ModelPricing:
    """Honest model unit pricing: unknown pricing MUST be `None`, NEVER fabricated `0`."""

    pricing_provenance: str = "unknown"
    currency: str = "USD"
    input_per_million_micros: int | None = None
    output_per_million_micros: int | None = None
    cache_read_per_million_micros: int | None = None
    reasoning_per_million_micros: int | None = None

    def __post_init__(self) -> None:
        if self.pricing_provenance not in VALID_PRICING_PROVENANCES:
            raise RegistryValidationError("invalid_pricing", f"Invalid pricing_provenance {self.pricing_provenance!r}")
        if self.currency != "USD":
            raise RegistryValidationError("invalid_pricing", "Only 'USD' pricing currency is supported in schema v1")
        fields = (
            ("input_per_million_micros", self.input_per_million_micros),
            ("output_per_million_micros", self.output_per_million_micros),
            ("cache_read_per_million_micros", self.cache_read_per_million_micros),
            ("reasoning_per_million_micros", self.reasoning_per_million_micros),
        )
        if self.pricing_provenance == "unknown":
            if any(v is not None for _, v in fields):
                raise RegistryValidationError(
                    "contradictory_unknown_pricing",
                    "All pricing amounts must be None when pricing_provenance is 'unknown' (never 0).",
                )
        else:
            if self.input_per_million_micros is None and self.output_per_million_micros is None:
                raise RegistryValidationError(
                    "incomplete_declared_pricing",
                    "Declared pricing must specify at least input or output micros (use 'unknown' if unknown).",
                )
            for name, val in fields:
                if val is not None:
                    _require_int(val, name, minimum=0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pricing_provenance": self.pricing_provenance,
            "currency": self.currency,
            "input_per_million_micros": self.input_per_million_micros,
            "output_per_million_micros": self.output_per_million_micros,
            "cache_read_per_million_micros": self.cache_read_per_million_micros,
            "reasoning_per_million_micros": self.reasoning_per_million_micros,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ModelPricing":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_pricing", "pricing must be a mapping")
        expected = {
            "pricing_provenance",
            "currency",
            "input_per_million_micros",
            "output_per_million_micros",
            "cache_read_per_million_micros",
            "reasoning_per_million_micros",
        }
        if set(raw.keys()) != expected:
            raise RegistryValidationError("invalid_pricing", "pricing has missing or unexpected fields")
        return cls(
            pricing_provenance=raw["pricing_provenance"],
            currency=raw["currency"],
            input_per_million_micros=raw["input_per_million_micros"],
            output_per_million_micros=raw["output_per_million_micros"],
            cache_read_per_million_micros=raw["cache_read_per_million_micros"],
            reasoning_per_million_micros=raw["reasoning_per_million_micros"],
        )


@dataclass(frozen=True)
class ProviderInstance:
    instance_id: str
    display_name: str
    protocol: str
    base_url: str
    canonical_origin: str
    endpoint_paths: EndpointPaths
    network_policy: NetworkPolicy
    enabled: bool
    notes: str
    created_at_utc: str
    updated_at_utc: str

    def __post_init__(self) -> None:
        if not isinstance(self.instance_id, str) or not _INSTANCE_ID_RE.fullmatch(self.instance_id):
            raise RegistryValidationError("invalid_instance_id", "instance_id must match '^prov_[0-9a-f]{32}$'")
        clean_name = _require_printable_text(self.display_name, "display_name", min_len=1, max_len=MAX_DISPLAY_NAME_CHARS)
        object.__setattr__(self, "display_name", clean_name)
        if not isinstance(self.protocol, str) or self.protocol not in SUPPORTED_PROTOCOLS:
            raise RegistryValidationError(
                "unsupported_protocol",
                f"Protocol {self.protocol!r} is not supported/enabled in Phase 1A (supported: {sorted(SUPPORTED_PROTOCOLS)}).",
            )
        if not isinstance(self.network_policy, NetworkPolicy):
            raise RegistryValidationError("invalid_network_policy", "network_policy must be a NetworkPolicy")
        if not isinstance(self.endpoint_paths, EndpointPaths):
            raise RegistryValidationError("invalid_endpoint_paths", "endpoint_paths must be an EndpointPaths")
        try:
            validated = validate_base_url(self.base_url, self.network_policy)
        except UrlPolicyError as exc:
            raise RegistryValidationError(exc.code, exc.message) from None
        if self.base_url != validated.canonical_base_url or self.canonical_origin != validated.canonical_origin:
            raise RegistryValidationError(
                "noncanonical_endpoint_stored",
                "base_url and canonical_origin must match canonical validated endpoint",
            )
        _require_bool(self.enabled, "enabled")
        clean_notes = _require_printable_text(self.notes, "notes", min_len=0, max_len=MAX_NOTES_CHARS)
        object.__setattr__(self, "notes", clean_notes)
        _require_iso_utc(self.created_at_utc, "created_at_utc")
        _require_iso_utc(self.updated_at_utc, "updated_at_utc")

    @property
    def base_path(self) -> str:
        return self.base_url[len(self.canonical_origin) :]

    @property
    def approved_endpoint_binding(self) -> ApprovedEndpointBinding:
        return ApprovedEndpointBinding(
            canonical_origin=self.canonical_origin,
            base_path=self.base_path,
            endpoint_paths=self.endpoint_paths,
            network_policy=self.network_policy,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "display_name": self.display_name,
            "protocol": self.protocol,
            "base_url": self.base_url,
            "canonical_origin": self.canonical_origin,
            "endpoint_paths": self.endpoint_paths.to_dict(),
            "network_policy": self.network_policy.to_dict(),
            "enabled": self.enabled,
            "notes": self.notes,
            "created_at_utc": self.created_at_utc,
            "updated_at_utc": self.updated_at_utc,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ProviderInstance":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_instance", "instance entry must be a mapping")
        expected = {
            "instance_id",
            "display_name",
            "protocol",
            "base_url",
            "canonical_origin",
            "endpoint_paths",
            "network_policy",
            "enabled",
            "notes",
            "created_at_utc",
            "updated_at_utc",
        }
        if set(raw.keys()) != expected:
            raise RegistryValidationError("invalid_instance", "instance entry has missing or unexpected fields")
        try:
            paths = EndpointPaths.from_dict(raw["endpoint_paths"])
            policy = NetworkPolicy.from_dict(raw["network_policy"])
        except UrlPolicyError as exc:
            raise RegistryValidationError(exc.code, exc.message) from None
        return cls(
            instance_id=raw["instance_id"],
            display_name=raw["display_name"],
            protocol=raw["protocol"],
            base_url=raw["base_url"],
            canonical_origin=raw["canonical_origin"],
            endpoint_paths=paths,
            network_policy=policy,
            enabled=raw["enabled"],
            notes=raw["notes"],
            created_at_utc=raw["created_at_utc"],
            updated_at_utc=raw["updated_at_utc"],
        )


@dataclass(frozen=True)
class ProviderAccount:
    account_id: str
    instance_id: str
    display_label: str
    auth_kind: str
    bound_origin: str
    binding_state: str
    secret_ref: SecretRef
    retained_secret_refs: tuple[SecretRef, ...]
    enabled: bool
    is_default_for_instance: bool
    health_status: AccountHealthStatus
    catalog_refresh_state: CatalogRefreshState
    created_at_utc: str
    updated_at_utc: str
    bound_endpoint: ApprovedEndpointBinding | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.account_id, str) or not _ACCOUNT_ID_RE.fullmatch(self.account_id):
            raise RegistryValidationError("invalid_account_id", "account_id must match '^acct_[0-9a-f]{32}$'")
        if not isinstance(self.instance_id, str) or not _INSTANCE_ID_RE.fullmatch(self.instance_id):
            raise RegistryValidationError("invalid_instance_id", "instance_id must match '^prov_[0-9a-f]{32}$'")
        clean_label = _require_printable_text(self.display_label, "display_label", min_len=1, max_len=MAX_DISPLAY_NAME_CHARS)
        object.__setattr__(self, "display_label", clean_label)
        if self.auth_kind not in SUPPORTED_AUTH_KINDS:
            raise RegistryValidationError("unsupported_auth_kind", f"Unsupported auth_kind {self.auth_kind!r}")
        try:
            validate_canonical_origin(self.bound_origin)
        except UrlPolicyError as exc:
            raise RegistryValidationError("invalid_bound_origin", exc.message) from None
        if self.bound_endpoint is not None:
            if not isinstance(self.bound_endpoint, ApprovedEndpointBinding):
                raise RegistryValidationError("invalid_endpoint_binding", "bound_endpoint must be an ApprovedEndpointBinding")
            if self.bound_endpoint.canonical_origin != self.bound_origin:
                raise RegistryValidationError(
                    "secret_account_binding_mismatch",
                    "bound_endpoint canonical_origin does not match account bound_origin",
                )
        if self.binding_state not in VALID_BINDING_STATES:
            raise RegistryValidationError("invalid_binding_state", f"Invalid binding_state {self.binding_state!r}")
        if not isinstance(self.secret_ref, SecretRef):
            raise RegistryValidationError("invalid_secret_ref", "secret_ref must be a SecretRef")
        if (
            self.secret_ref.instance_id != self.instance_id
            or self.secret_ref.account_id != self.account_id
            or self.secret_ref.bound_origin != self.bound_origin
        ):
            raise RegistryValidationError(
                "secret_account_binding_mismatch",
                "secret_ref binding does not match account's (instance_id, account_id, bound_origin)",
            )
        if self.bound_endpoint is not None:
            expected_sha = self.bound_endpoint.binding_sha256()
            if self.secret_ref.bound_endpoint_sha256 != expected_sha:
                raise RegistryValidationError(
                    "secret_account_binding_mismatch",
                    "secret_ref bound_endpoint_sha256 does not match account bound_endpoint",
                )
        elif self.secret_ref.bound_endpoint_sha256 is not None:
            raise RegistryValidationError(
                "secret_account_binding_mismatch",
                "secret_ref carries bound_endpoint_sha256 while account bound_endpoint is missing",
            )
        retained = tuple(self.retained_secret_refs)
        object.__setattr__(self, "retained_secret_refs", retained)
        if len(retained) > MAX_RETAINED_SECRET_VERSIONS_PER_ACCOUNT:
            raise RegistryLimitError(
                "retained_secret_version_limit_exceeded",
                f"Retained secret versions ({len(retained)}) exceed max {MAX_RETAINED_SECRET_VERSIONS_PER_ACCOUNT}",
            )
        seen_versions = {(self.secret_ref.secret_id, self.secret_ref.version)}
        for ref in retained:
            if not isinstance(ref, SecretRef):
                raise RegistryValidationError("invalid_secret_ref", "retained_secret_refs must contain SecretRef objects")
            if ref.instance_id != self.instance_id or ref.account_id != self.account_id:
                raise RegistryValidationError(
                    "retained_secret_binding_mismatch",
                    "retained secret_ref does not belong to this instance/account",
                )
            key = (ref.secret_id, ref.version)
            if key in seen_versions:
                raise RegistryValidationError("duplicate_secret_version", "Duplicate secret_id/version in account")
            seen_versions.add(key)

        _require_bool(self.enabled, "enabled")
        _require_bool(self.is_default_for_instance, "is_default_for_instance")
        if self.binding_state != "bound" and self.enabled:
            raise RegistryValidationError(
                "account_requires_origin_rebind",
                "Account with binding_state='rebind_required' cannot be enabled until explicitly rebound.",
            )
        if not isinstance(self.health_status, AccountHealthStatus):
            raise RegistryValidationError("invalid_health_status", "health_status must be an AccountHealthStatus")
        if not isinstance(self.catalog_refresh_state, CatalogRefreshState):
            raise RegistryValidationError("invalid_refresh_state", "catalog_refresh_state must be a CatalogRefreshState")
        _require_iso_utc(self.created_at_utc, "created_at_utc")
        _require_iso_utc(self.updated_at_utc, "updated_at_utc")

    def all_secret_refs(self) -> tuple[SecretRef, ...]:
        return (self.secret_ref, *self.retained_secret_refs)

    def find_secret_ref(self, *, secret_id: str, version: int) -> SecretRef | None:
        for ref in self.all_secret_refs():
            if ref.secret_id == secret_id and ref.version == version:
                return ref
        return None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "account_id": self.account_id,
            "instance_id": self.instance_id,
            "display_label": self.display_label,
            "auth_kind": self.auth_kind,
            "bound_origin": self.bound_origin,
            "binding_state": self.binding_state,
            "secret_ref": self.secret_ref.to_dict(),
            "retained_secret_refs": [r.to_dict() for r in self.retained_secret_refs],
            "enabled": self.enabled,
            "is_default_for_instance": self.is_default_for_instance,
            "health_status": self.health_status.to_dict(),
            "catalog_refresh_state": self.catalog_refresh_state.to_dict(),
            "created_at_utc": self.created_at_utc,
            "updated_at_utc": self.updated_at_utc,
        }
        if self.bound_endpoint is not None:
            out["bound_endpoint"] = self.bound_endpoint.to_dict()
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ProviderAccount":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_account", "account entry must be a mapping")
        base_keys = {
            "account_id",
            "instance_id",
            "display_label",
            "auth_kind",
            "bound_origin",
            "binding_state",
            "secret_ref",
            "retained_secret_refs",
            "enabled",
            "is_default_for_instance",
            "health_status",
            "catalog_refresh_state",
            "created_at_utc",
            "updated_at_utc",
        }
        keys = set(raw.keys())
        if keys != base_keys and keys != (base_keys | {"bound_endpoint"}):
            raise RegistryValidationError("invalid_account", "account entry has missing or unexpected fields")
        retained_raw = raw["retained_secret_refs"]
        if not isinstance(retained_raw, list):
            raise RegistryValidationError("invalid_account", "retained_secret_refs must be a list")
        try:
            secret_ref = SecretRef.from_dict(raw["secret_ref"])
            retained_refs = tuple(SecretRef.from_dict(item) for item in retained_raw)
            bound_ep = (
                ApprovedEndpointBinding.from_dict(raw["bound_endpoint"])
                if "bound_endpoint" in raw and raw["bound_endpoint"] is not None
                else None
            )
        except (SecretValidationError, UrlPolicyError) as exc:
            raise RegistryValidationError(exc.code, exc.message) from None
        return cls(
            account_id=raw["account_id"],
            instance_id=raw["instance_id"],
            display_label=raw["display_label"],
            auth_kind=raw["auth_kind"],
            bound_origin=raw["bound_origin"],
            bound_endpoint=bound_ep,
            binding_state=raw["binding_state"],
            secret_ref=secret_ref,
            retained_secret_refs=retained_refs,
            enabled=raw["enabled"],
            is_default_for_instance=raw["is_default_for_instance"],
            health_status=AccountHealthStatus.from_dict(raw["health_status"]),
            catalog_refresh_state=CatalogRefreshState.from_dict(raw["catalog_refresh_state"]),
            created_at_utc=raw["created_at_utc"],
            updated_at_utc=raw["updated_at_utc"],
        )


@dataclass(frozen=True)
class ModelCatalogEntry:
    """Account-scoped model catalog entry (`(instance_id, account_id, raw_model_id)` unique)."""

    catalog_entry_id: str
    instance_id: str
    account_id: str
    raw_model_id: str
    display_name: str
    discovery_source: str
    availability_state: str
    discovery_generation: int
    manual_override: bool
    enabled_for_roles: bool
    capabilities: ModelCapabilities
    policy_limits: ModelPolicyLimits
    pricing: ModelPricing
    first_observed_at_utc: str
    last_observed_at_utc: str | None
    policy_compatibility_state: str = "compatible"

    def __post_init__(self) -> None:
        if not isinstance(self.catalog_entry_id, str) or not _CATALOG_ID_RE.fullmatch(self.catalog_entry_id):
            raise RegistryValidationError("invalid_catalog_entry_id", "catalog_entry_id must match '^cat_[0-9a-f]{32}$'")
        if not isinstance(self.instance_id, str) or not _INSTANCE_ID_RE.fullmatch(self.instance_id):
            raise RegistryValidationError("invalid_instance_id", "instance_id format is invalid")
        if not isinstance(self.account_id, str) or not _ACCOUNT_ID_RE.fullmatch(self.account_id):
            raise RegistryValidationError("invalid_account_id", "account_id format is invalid")
        _require_raw_model_id(self.raw_model_id)
        clean_name = _require_printable_text(
            self.display_name, "display_name", min_len=1, max_len=MAX_MODEL_DISPLAY_NAME_CHARS
        )
        object.__setattr__(self, "display_name", clean_name)
        if self.discovery_source not in VALID_DISCOVERY_SOURCES:
            raise RegistryValidationError("invalid_discovery_source", f"Invalid discovery_source {self.discovery_source!r}")
        if self.availability_state not in VALID_AVAILABILITY_STATES:
            raise RegistryValidationError(
                "invalid_availability_state", f"Invalid availability_state {self.availability_state!r}"
            )
        if self.policy_compatibility_state not in VALID_POLICY_COMPATIBILITY_STATES:
            raise RegistryValidationError(
                "invalid_policy_compatibility_state",
                f"Invalid policy_compatibility_state {self.policy_compatibility_state!r}",
            )
        _require_int(self.discovery_generation, "discovery_generation", minimum=0)
        _require_bool(self.manual_override, "manual_override")
        _require_bool(self.enabled_for_roles, "enabled_for_roles")
        if not isinstance(self.capabilities, ModelCapabilities):
            raise RegistryValidationError("invalid_capabilities", "capabilities must be ModelCapabilities")
        if not isinstance(self.policy_limits, ModelPolicyLimits):
            raise RegistryValidationError("invalid_policy_limits", "policy_limits must be ModelPolicyLimits")
        if not isinstance(self.pricing, ModelPricing):
            raise RegistryValidationError("invalid_pricing", "pricing must be ModelPricing")
        input_exceeds = (
            self.capabilities.context_window_tokens is not None
            and self.policy_limits.max_input_tokens_policy is not None
            and self.policy_limits.max_input_tokens_policy > self.capabilities.context_window_tokens
        )
        output_exceeds = (
            self.capabilities.max_output_tokens is not None
            and self.policy_limits.max_output_tokens_policy is not None
            and self.policy_limits.max_output_tokens_policy > self.capabilities.max_output_tokens
        )
        if input_exceeds or output_exceeds:
            if self.policy_compatibility_state != "policy_exceeds_remote_capacity":
                msg = (
                    "max_input_tokens_policy cannot exceed model context_window_tokens"
                    if input_exceeds
                    else "max_output_tokens_policy cannot exceed model max_output_tokens"
                )
                raise RegistryValidationError("policy_exceeds_model_capacity", msg)
        elif self.policy_compatibility_state != "compatible":
            raise RegistryValidationError(
                "contradictory_policy_compatibility_state",
                "policy_compatibility_state must be 'compatible' when policy_limits fit model capabilities",
            )
        _require_iso_utc(self.first_observed_at_utc, "first_observed_at_utc")
        _require_iso_utc(self.last_observed_at_utc, "last_observed_at_utc", allow_none=True)

    @property
    def composite_key(self) -> tuple[str, str, str]:
        return (self.instance_id, self.account_id, self.raw_model_id)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "catalog_entry_id": self.catalog_entry_id,
            "instance_id": self.instance_id,
            "account_id": self.account_id,
            "raw_model_id": self.raw_model_id,
            "display_name": self.display_name,
            "discovery_source": self.discovery_source,
            "availability_state": self.availability_state,
            "discovery_generation": self.discovery_generation,
            "manual_override": self.manual_override,
            "enabled_for_roles": self.enabled_for_roles,
            "capabilities": self.capabilities.to_dict(),
            "policy_limits": self.policy_limits.to_dict(),
            "pricing": self.pricing.to_dict(),
            "first_observed_at_utc": self.first_observed_at_utc,
            "last_observed_at_utc": self.last_observed_at_utc,
        }
        if self.policy_compatibility_state != "compatible":
            out["policy_compatibility_state"] = self.policy_compatibility_state
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ModelCatalogEntry":
        if not isinstance(raw, Mapping):
            raise RegistryValidationError("invalid_catalog_entry", "catalog entry must be a mapping")
        base_keys = {
            "catalog_entry_id",
            "instance_id",
            "account_id",
            "raw_model_id",
            "display_name",
            "discovery_source",
            "availability_state",
            "discovery_generation",
            "manual_override",
            "enabled_for_roles",
            "capabilities",
            "policy_limits",
            "pricing",
            "first_observed_at_utc",
            "last_observed_at_utc",
        }
        keys = set(raw.keys())
        if keys != base_keys and keys != (base_keys | {"policy_compatibility_state"}):
            raise RegistryValidationError("invalid_catalog_entry", "catalog entry has missing or unexpected fields")
        return cls(
            catalog_entry_id=raw["catalog_entry_id"],
            instance_id=raw["instance_id"],
            account_id=raw["account_id"],
            raw_model_id=raw["raw_model_id"],
            display_name=raw["display_name"],
            discovery_source=raw["discovery_source"],
            availability_state=raw["availability_state"],
            discovery_generation=raw["discovery_generation"],
            manual_override=raw["manual_override"],
            enabled_for_roles=raw["enabled_for_roles"],
            capabilities=ModelCapabilities.from_dict(raw["capabilities"]),
            policy_limits=ModelPolicyLimits.from_dict(raw["policy_limits"]),
            pricing=ModelPricing.from_dict(raw["pricing"]),
            first_observed_at_utc=raw["first_observed_at_utc"],
            last_observed_at_utc=raw["last_observed_at_utc"],
            policy_compatibility_state=raw.get("policy_compatibility_state", "compatible"),
        )


@dataclass(frozen=True)
class RegistrySnapshot:
    """Deeply immutable read snapshot of the API Provider Registry."""

    schema: str
    revision: int
    updated_at_utc: str
    instances: tuple[ProviderInstance, ...]
    accounts: tuple[ProviderAccount, ...]
    catalog: tuple[ModelCatalogEntry, ...]

    def get_instance(self, instance_id: str) -> ProviderInstance | None:
        for inst in self.instances:
            if inst.instance_id == instance_id:
                return inst
        return None

    def get_account(self, account_id: str) -> ProviderAccount | None:
        for acct in self.accounts:
            if acct.account_id == account_id:
                return acct
        return None

    def get_catalog_entry(self, catalog_entry_id: str) -> ModelCatalogEntry | None:
        for entry in self.catalog:
            if entry.catalog_entry_id == catalog_entry_id:
                return entry
        return None

    def accounts_for_instance(self, instance_id: str) -> tuple[ProviderAccount, ...]:
        return tuple(a for a in self.accounts if a.instance_id == instance_id)

    def catalog_for_account(self, instance_id: str, account_id: str) -> tuple[ModelCatalogEntry, ...]:
        """Return ONLY entries explicitly bound to `(instance_id, account_id)` (never provider-wide union)."""
        return tuple(
            e for e in self.catalog if e.instance_id == instance_id and e.account_id == account_id
        )

    def eligible_models_for_account(self, instance_id: str, account_id: str) -> tuple[ModelCatalogEntry, ...]:
        """Return enabled, non-missing catalog entries explicitly entitled to this specific account."""
        inst = self.get_instance(instance_id)
        acct = self.get_account(account_id)
        if inst is None or acct is None or acct.instance_id != inst.instance_id:
            return ()
        if not inst.enabled or not acct.enabled or acct.binding_state != "bound":
            return ()
        if acct.bound_endpoint is None or acct.bound_endpoint != inst.approved_endpoint_binding:
            return ()
        return tuple(
            e
            for e in self.catalog
            if e.instance_id == instance_id
            and e.account_id == account_id
            and e.enabled_for_roles
            and e.policy_compatibility_state == "compatible"
            and e.availability_state not in ("disabled_by_user", "missing_from_remote")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "revision": self.revision,
            "updated_at_utc": self.updated_at_utc,
            "instances": [i.to_dict() for i in self.instances],
            "accounts": [a.to_dict() for a in self.accounts],
            "catalog": [c.to_dict() for c in self.catalog],
        }


@dataclass(frozen=True)
class AdmissionReadiness:
    """Phase 1C fail-closed production run admission readiness check for a catalog entry."""

    admissible: bool
    blocking_reasons: tuple[str, ...]
    warnings: tuple[str, ...]
    effective_context_tokens: int | None
    effective_output_tokens: int | None
    safety_reserve_tokens: int = DEFAULT_SAFETY_MARGIN_TOKENS
    effective_input_budget_tokens: int | None = None


def evaluate_production_run_admission(
    entry: ModelCatalogEntry,
    instance: ProviderInstance,
    account: ProviderAccount,
    *,
    safety_reserve_tokens: int = DEFAULT_SAFETY_MARGIN_TOKENS,
) -> AdmissionReadiness:
    """Fail-closed production run admission contract for Phase 1C (Jale Correction A + FINDING-P1A-02/03).

    Unknown models can be listed and edited in the catalog, but cannot be admitted to a
    production run until capacity, output budget (< context with safety reserve), endpoint
    binding, and structured output mode are explicitly declared or verified.
    """
    _require_int(safety_reserve_tokens, "safety_reserve_tokens", minimum=0)
    blockers: list[str] = []
    warnings: list[str] = []

    if entry.instance_id != instance.instance_id or account.instance_id != instance.instance_id:
        blockers.append("instance_binding_mismatch")
    if entry.account_id != account.account_id:
        blockers.append("account_entitlement_mismatch")
    if not instance.enabled:
        blockers.append("provider_instance_disabled")
    if not account.enabled:
        blockers.append("account_disabled")
    if account.binding_state != "bound" or account.bound_origin != instance.canonical_origin:
        blockers.append("account_origin_rebind_required")
    elif account.bound_endpoint is None or account.secret_ref.bound_endpoint_sha256 is None:
        blockers.append("account_endpoint_binding_rebind_required")
    elif (
        account.bound_endpoint != instance.approved_endpoint_binding
        or account.secret_ref.bound_endpoint_sha256 != instance.approved_endpoint_binding.binding_sha256()
    ):
        blockers.append("account_endpoint_binding_mismatch")
    if not entry.enabled_for_roles:
        blockers.append("model_not_enabled_for_roles")
    if entry.availability_state == "disabled_by_user":
        blockers.append("model_disabled_by_user")
    if entry.availability_state == "missing_from_remote":
        blockers.append("model_missing_from_remote")
    if entry.policy_compatibility_state != "compatible":
        blockers.append("policy_exceeds_model_capacity")

    caps = entry.capabilities
    if caps.context_window_tokens is None or caps.context_window_provenance == "unknown":
        blockers.append("unknown_context_window_capacity")
    if caps.max_output_tokens is None or caps.max_output_provenance == "unknown":
        blockers.append("unknown_max_output_capacity")
    if caps.structured_output_mode is None or caps.structured_output_provenance in ("unknown", "unsupported"):
        blockers.append("unknown_or_unsupported_structured_output_mode")

    if (
        caps.context_window_tokens is not None
        and entry.policy_limits.max_input_tokens_policy is not None
        and entry.policy_limits.max_input_tokens_policy > caps.context_window_tokens
        and "policy_exceeds_model_capacity" not in blockers
    ):
        blockers.append("policy_exceeds_model_capacity")
    if (
        caps.max_output_tokens is not None
        and entry.policy_limits.max_output_tokens_policy is not None
        and entry.policy_limits.max_output_tokens_policy > caps.max_output_tokens
        and "policy_exceeds_model_capacity" not in blockers
    ):
        blockers.append("policy_exceeds_model_capacity")

    if caps.context_window_provenance in ("remote_declared", "user_declared"):
        warnings.append("context_window_not_probe_verified")
    if caps.structured_output_provenance in ("remote_declared", "user_declared"):
        warnings.append("structured_output_mode_not_probe_verified")
    if entry.pricing.pricing_provenance == "unknown":
        warnings.append("unknown_pricing")

    eff_ctx: int | None = None
    if caps.context_window_tokens is not None:
        eff_ctx = caps.context_window_tokens
        if entry.policy_limits.max_input_tokens_policy is not None:
            eff_ctx = min(eff_ctx, entry.policy_limits.max_input_tokens_policy)

    eff_out: int | None = None
    if caps.max_output_tokens is not None:
        eff_out = caps.max_output_tokens
        if entry.policy_limits.max_output_tokens_policy is not None:
            eff_out = min(eff_out, entry.policy_limits.max_output_tokens_policy)

    eff_input_budget: int | None = None
    if eff_ctx is not None and eff_out is not None:
        if eff_out >= eff_ctx:
            blockers.append("effective_output_exceeds_or_equals_context")
        else:
            remaining = eff_ctx - eff_out - safety_reserve_tokens
            if remaining <= 0:
                blockers.append("insufficient_input_budget_after_output_and_safety")
            else:
                eff_input_budget = remaining

    return AdmissionReadiness(
        admissible=len(blockers) == 0,
        blocking_reasons=tuple(blockers),
        warnings=tuple(warnings),
        effective_context_tokens=eff_ctx,
        effective_output_tokens=eff_out,
        safety_reserve_tokens=safety_reserve_tokens,
        effective_input_budget_tokens=eff_input_budget,
    )


def evaluate_connection_test_admission(
    entry: ModelCatalogEntry,
    instance: ProviderInstance,
    account: ProviderAccount,
    *,
    safety_reserve_tokens: int = DEFAULT_SAFETY_MARGIN_TOKENS,
) -> AdmissionReadiness:
    """Isolated admission check strictly for an explicit operator connection test (FIND-LIVE-03).

    Separates bounded connection-test readiness from `evaluate_production_run_admission`:
    - Waives ONLY `model_not_enabled_for_roles` so an operator can test connectivity/structured
      output of a registered, capability-declared model BEFORE enabling it for decision roles.
    - NEVER waives provider/account disablement, endpoint/origin rebind, `disabled_by_user`,
      `missing_from_remote`, missing/invalid capacities, unsupported structured output mode,
      or policy capacity conflicts.
    - Never mutates `entry.enabled_for_roles` or admits the model to production role runs.
    """
    prod = evaluate_production_run_admission(
        entry,
        instance,
        account,
        safety_reserve_tokens=safety_reserve_tokens,
    )
    test_blockers = tuple(r for r in prod.blocking_reasons if r != "model_not_enabled_for_roles")
    test_warnings = list(prod.warnings)
    if "model_not_enabled_for_roles" in prod.blocking_reasons:
        test_warnings.append("model_disabled_for_roles_test_only")
    return AdmissionReadiness(
        admissible=len(test_blockers) == 0,
        blocking_reasons=test_blockers,
        warnings=tuple(test_warnings),
        effective_context_tokens=prod.effective_context_tokens,
        effective_output_tokens=prod.effective_output_tokens,
        safety_reserve_tokens=prod.safety_reserve_tokens,
        effective_input_budget_tokens=prod.effective_input_budget_tokens,
    )


@dataclass(frozen=True)
class DiscoveredModelObservation:
    """Offline input record representing one model observed from a Phase 1B `GET /models` response."""

    raw_model_id: str
    display_name: str | None = None
    context_window_tokens: int | None = None
    max_output_tokens: int | None = None
    input_per_million_micros: int | None = None
    output_per_million_micros: int | None = None


# ---------------------------------------------------------------------------
# Secret-free export / import seam (Phase 1D / Phase 5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ImportAccountRequirement:
    instance_id: str
    account_id: str
    display_label: str
    canonical_origin: str
    matched_existing_instance: bool
    matched_existing_account: bool
    requires_explicit_local_secret_binding: bool


@dataclass(frozen=True)
class ImportPlan:
    schema: str
    instance_count: int
    account_slot_count: int
    catalog_entry_count: int
    account_requirements: tuple[ImportAccountRequirement, ...]
    warnings: tuple[str, ...]


def _assert_no_forbidden_secret_keys(obj: Any, path: str = "$") -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key_lower = str(k).lower()
            if key_lower in _FORBIDDEN_EXPORT_SECRET_KEYS:
                raise RegistryValidationError(
                    "secret_material_in_import_template",
                    f"Import template contains forbidden secret/credential field at {path}.{k}",
                )
            _assert_no_forbidden_secret_keys(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_forbidden_secret_keys(item, f"{path}[{idx}]")


def export_registry_template(snapshot: RegistrySnapshot) -> dict[str, Any]:
    """Export a strictly secret-free, fingerprint-free, secret-ref-free configuration template."""
    return {
        "schema": EXPORT_TEMPLATE_SCHEMA,
        "exported_at_utc": _utc_now_iso(),
        "instances": [
            {
                "instance_id": inst.instance_id,
                "display_name": inst.display_name,
                "protocol": inst.protocol,
                "base_url": inst.base_url,
                "canonical_origin": inst.canonical_origin,
                "endpoint_paths": inst.endpoint_paths.to_dict(),
                "network_policy": inst.network_policy.to_dict(),
                "enabled": inst.enabled,
                "notes": inst.notes,
            }
            for inst in snapshot.instances
        ],
        "account_slots": [
            {
                "account_id": acct.account_id,
                "instance_id": acct.instance_id,
                "display_label": acct.display_label,
                "auth_kind": acct.auth_kind,
                "bound_origin": acct.bound_origin,
                "is_default_for_instance": acct.is_default_for_instance,
                "requires_local_secret_binding": True,
            }
            for acct in snapshot.accounts
        ],
        "catalog": [
            {
                "catalog_entry_id": entry.catalog_entry_id,
                "instance_id": entry.instance_id,
                "account_id": entry.account_id,
                "raw_model_id": entry.raw_model_id,
                "display_name": entry.display_name,
                "enabled_for_roles": entry.enabled_for_roles,
                "manual_override": entry.manual_override,
                "capabilities": entry.capabilities.to_dict(),
                "policy_limits": entry.policy_limits.to_dict(),
                "pricing": entry.pricing.to_dict(),
            }
            for entry in snapshot.catalog
        ],
    }


def validate_import_template(
    document: Mapping[str, Any],
    *,
    existing_snapshot: RegistrySnapshot | None = None,
) -> ImportPlan:
    """Dry-run validate a secret-free export template and plan local credential bindings."""
    if not isinstance(document, Mapping):
        raise RegistryValidationError("invalid_import_template", "Import template must be a JSON object")
    _assert_no_forbidden_secret_keys(document)
    expected_top = {"schema", "exported_at_utc", "instances", "account_slots", "catalog"}
    if set(document.keys()) != expected_top:
        raise RegistryValidationError("invalid_import_template", "Import template has missing or unexpected fields")
    if document["schema"] != EXPORT_TEMPLATE_SCHEMA:
        raise RegistryUnsupportedVersionError(
            "unsupported_export_schema",
            f"Unsupported import template schema {document['schema']!r}",
        )
    _require_iso_utc(document["exported_at_utc"], "exported_at_utc")

    instances_raw = document["instances"]
    slots_raw = document["account_slots"]
    catalog_raw = document["catalog"]
    if not isinstance(instances_raw, list) or not isinstance(slots_raw, list) or not isinstance(catalog_raw, list):
        raise RegistryValidationError("invalid_import_template", "instances, account_slots, and catalog must be lists")
    if len(instances_raw) > MAX_PROVIDER_INSTANCES:
        raise RegistryLimitError("instance_limit_exceeded", f"Template exceeds max {MAX_PROVIDER_INSTANCES} instances")
    if len(slots_raw) > MAX_TOTAL_ACCOUNTS:
        raise RegistryLimitError("account_limit_exceeded", f"Template exceeds max {MAX_TOTAL_ACCOUNTS} accounts")
    if len(catalog_raw) > MAX_TOTAL_CATALOG_ENTRIES:
        raise RegistryLimitError("catalog_limit_exceeded", f"Template exceeds max {MAX_TOTAL_CATALOG_ENTRIES} models")

    instance_origins: dict[str, str] = {}
    for item in instances_raw:
        if not isinstance(item, Mapping):
            raise RegistryValidationError("invalid_import_template", "Instance item must be a mapping")
        req_keys = {
            "instance_id",
            "display_name",
            "protocol",
            "base_url",
            "canonical_origin",
            "endpoint_paths",
            "network_policy",
            "enabled",
            "notes",
        }
        if set(item.keys()) != req_keys:
            raise RegistryValidationError("invalid_import_template", "Instance item has missing or unexpected fields")
        inst_id = item["instance_id"]
        if not isinstance(inst_id, str) or not _INSTANCE_ID_RE.fullmatch(inst_id):
            raise RegistryValidationError("invalid_instance_id", "Template instance_id is invalid")
        if inst_id in instance_origins:
            raise RegistryConflictError("duplicate_instance_id", f"Duplicate instance_id {inst_id} in template")
        if item["protocol"] not in SUPPORTED_PROTOCOLS:
            raise RegistryValidationError("unsupported_protocol", f"Unsupported protocol {item['protocol']!r}")
        try:
            EndpointPaths.from_dict(item["endpoint_paths"])
            policy = NetworkPolicy.from_dict(item["network_policy"])
            validated = validate_base_url(item["base_url"], policy)
        except UrlPolicyError as exc:
            raise RegistryValidationError(exc.code, exc.message) from None
        if item["canonical_origin"] != validated.canonical_origin or item["base_url"] != validated.canonical_base_url:
            raise RegistryValidationError("noncanonical_endpoint_stored", "Template base_url/canonical_origin mismatch")
        instance_origins[inst_id] = validated.canonical_origin

    requirements: list[ImportAccountRequirement] = []
    seen_accounts: dict[str, str] = {}
    for slot in slots_raw:
        if not isinstance(slot, Mapping):
            raise RegistryValidationError("invalid_import_template", "Account slot must be a mapping")
        req_keys = {
            "account_id",
            "instance_id",
            "display_label",
            "auth_kind",
            "bound_origin",
            "is_default_for_instance",
            "requires_local_secret_binding",
        }
        if set(slot.keys()) != req_keys:
            raise RegistryValidationError("invalid_import_template", "Account slot has missing or unexpected fields")
        acct_id = slot["account_id"]
        inst_id = slot["instance_id"]
        if not isinstance(acct_id, str) or not _ACCOUNT_ID_RE.fullmatch(acct_id):
            raise RegistryValidationError("invalid_account_id", "Template account_id is invalid")
        if inst_id not in instance_origins:
            raise RegistryValidationError("unknown_instance_reference", "Account slot references unknown instance_id")
        if slot["bound_origin"] != instance_origins[inst_id]:
            raise RegistryValidationError("origin_mismatch", "Account slot bound_origin does not match instance origin")
        if acct_id in seen_accounts:
            raise RegistryConflictError("duplicate_account_id", f"Duplicate account_id {acct_id} in template")
        if slot["requires_local_secret_binding"] is not True:
            raise RegistryValidationError("invalid_import_template", "requires_local_secret_binding must be True")
        seen_accounts[acct_id] = inst_id

        matched_inst = existing_snapshot is not None and existing_snapshot.get_instance(inst_id) is not None
        existing_acct = existing_snapshot.get_account(acct_id) if existing_snapshot is not None else None
        matched_acct = (
            existing_acct is not None
            and existing_acct.instance_id == inst_id
            and existing_acct.bound_origin == instance_origins[inst_id]
            and existing_acct.binding_state == "bound"
        )
        requirements.append(
            ImportAccountRequirement(
                instance_id=inst_id,
                account_id=acct_id,
                display_label=_require_printable_text(
                    slot["display_label"], "display_label", min_len=1, max_len=MAX_DISPLAY_NAME_CHARS
                ),
                canonical_origin=instance_origins[inst_id],
                matched_existing_instance=matched_inst,
                matched_existing_account=matched_acct,
                requires_explicit_local_secret_binding=not matched_acct,
            )
        )

    enabled_count = 0
    for cat in catalog_raw:
        if not isinstance(cat, Mapping):
            raise RegistryValidationError("invalid_import_template", "Catalog item must be a mapping")
        req_keys = {
            "catalog_entry_id",
            "instance_id",
            "account_id",
            "raw_model_id",
            "display_name",
            "enabled_for_roles",
            "manual_override",
            "capabilities",
            "policy_limits",
            "pricing",
        }
        if set(cat.keys()) != req_keys:
            raise RegistryValidationError("invalid_import_template", "Catalog item has missing or unexpected fields")
        if cat["account_id"] not in seen_accounts or seen_accounts[cat["account_id"]] != cat["instance_id"]:
            raise RegistryValidationError("unknown_account_reference", "Catalog item references unknown account/instance")
        _require_raw_model_id(cat["raw_model_id"])
        ModelCapabilities.from_dict(cat["capabilities"])
        ModelPolicyLimits.from_dict(cat["policy_limits"])
        ModelPricing.from_dict(cat["pricing"])
        if _require_bool(cat["enabled_for_roles"], "enabled_for_roles"):
            enabled_count += 1

    if enabled_count > MAX_ENABLED_MODELS_FOR_ROLES:
        raise RegistryLimitError(
            "enabled_model_limit_exceeded",
            f"Template enables {enabled_count} models, exceeding max {MAX_ENABLED_MODELS_FOR_ROLES}",
        )

    warnings: list[str] = []
    if any(r.requires_explicit_local_secret_binding for r in requirements):
        warnings.append("explicit_local_secret_binding_required_for_unmatched_accounts")

    return ImportPlan(
        schema=EXPORT_TEMPLATE_SCHEMA,
        instance_count=len(instances_raw),
        account_slot_count=len(slots_raw),
        catalog_entry_count=len(catalog_raw),
        account_requirements=tuple(requirements),
        warnings=tuple(warnings),
    )


# ---------------------------------------------------------------------------
# Commit fault-injection seam (for deterministic crash/partial-save testing)
# ---------------------------------------------------------------------------


class CommitFaultHook(Protocol):
    """Optional hook for deterministic fault injection during atomic registry persistence."""

    def before_temp_replace(self, temp_path: Path, target_path: Path) -> None:
        ...

    def after_replace_before_dir_sync(self, target_path: Path) -> None:
        ...


# ---------------------------------------------------------------------------
# Storage & Lock Helper (reuses PosixStorage on POSIX; fail-closed checks)
# ---------------------------------------------------------------------------


def _validate_posix_directory_security(directory: Path, *, create: bool) -> None:
    """Enforce owner-only 0700 directory, no symlinks, and no unsafe world-writable parent."""
    path = Path(directory).absolute()
    parent = path.parent
    if parent.exists() or parent.is_symlink():
        try:
            pst = parent.lstat()
        except OSError as exc:
            raise RegistryCorruptError("unsafe_parent_directory", "Cannot stat registry parent directory") from exc
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            raise RegistryCorruptError("unsafe_parent_symlink", "Registry parent directory must not be a symlink")
        if (pst.st_mode & 0o002) and not (pst.st_mode & 0o1000):
            raise RegistryCorruptError(
                "unsafe_world_writable_parent",
                "Registry parent directory is world-writable without sticky bit.",
            )

    if path.is_symlink():
        raise RegistryCorruptError("unsafe_directory_symlink", "Registry directory must not be a symlink")

    if not path.exists():
        if not create:
            return
        from rea_lab_platform_posix import PosixStorage

        try:
            PosixStorage().private_directory(path)
        except (OSError, ValueError):
            raise RegistryCorruptError("unsafe_registry_directory", "Failed to create private 0700 registry directory") from None
        return

    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RegistryCorruptError("unsafe_registry_directory", "Registry path is not a regular directory")
    if st.st_uid != os.getuid():
        raise RegistryCorruptError("unsafe_directory_owner", "Registry directory is not owned by current user")
    if st.st_mode & 0o077:
        raise RegistryCorruptError(
            "unsafe_directory_permissions",
            "Registry directory permissions must be owner-only (0700); refusing group/other access.",
        )


def _read_bounded_posix_file(path: Path, *, max_bytes: int = MAX_REGISTRY_BYTES, label: str = "Registry") -> bytes:
    """Read a private 0600 file securely with O_NOFOLLOW, owner/mode/single-link check, and byte cap."""
    from rea_lab_platform_posix import PosixStorage

    storage = PosixStorage()
    try:
        fd = storage.open_file(path, os.O_RDONLY, mode=0o600, private=True, single_link=True)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if getattr(exc, "errno", None) == 40:  # ELOOP (symlink with O_NOFOLLOW)
            raise RegistryCorruptError("unsafe_file_symlink", f"{label} file must not be a symlink") from None
        raise RegistryCorruptError("registry_file_unreadable", f"Unable to open {label.lower()} file safely: {exc.strerror}") from None
    except ValueError as exc:
        raise RegistryCorruptError("unsafe_file_permissions", str(exc)) from None

    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        code = "registry_file_too_large" if label == "Registry" else "journal_file_too_large"
        raise RegistryCorruptError(
            code,
            f"{label} file exceeds maximum allowed size ({max_bytes} bytes).",
        )
    return raw


def _parse_and_validate_document(raw_bytes: bytes) -> RegistrySnapshot:
    """Parse raw JSON bytes strictly into a validated immutable `RegistrySnapshot`."""
    doc = strict_json_loads(raw_bytes, max_depth=MAX_JSON_DEPTH)

    if not isinstance(doc, dict):
        raise RegistryCorruptError("corrupt_schema", "Registry root must be a JSON object.")

    schema_val = doc.get("schema")
    if not isinstance(schema_val, str) or not schema_val:
        raise RegistryCorruptError("missing_schema", "Registry file is missing a valid 'schema' field.")
    if schema_val != REGISTRY_SCHEMA:
        if schema_val.startswith(REGISTRY_SCHEMA_PREFIX):
            raise RegistryUnsupportedVersionError(
                "unsupported_registry_version",
                f"Registry file schema {schema_val!r} is unsupported by this version (expected {REGISTRY_SCHEMA!r}); refusing to overwrite.",
            )
        raise RegistryUnsupportedVersionError(
            "unsupported_registry_schema",
            f"Unrecognized registry schema {schema_val!r}; refusing to read or overwrite.",
        )

    expected_top = {"schema", "revision", "updated_at_utc", "instances", "accounts", "catalog"}
    if set(doc.keys()) != expected_top:
        raise RegistryCorruptError("corrupt_schema", "Registry root has missing or unexpected fields.")

    try:
        revision = _require_int(doc["revision"], "revision", minimum=1)
        updated_at = _require_iso_utc(doc["updated_at_utc"], "updated_at_utc")
        assert updated_at is not None

        if not isinstance(doc["instances"], list) or not isinstance(doc["accounts"], list) or not isinstance(doc["catalog"], list):
            raise RegistryValidationError("invalid_type", "instances, accounts, and catalog must be arrays")

        instances = tuple(ProviderInstance.from_dict(item) for item in doc["instances"])
        accounts = tuple(ProviderAccount.from_dict(item) for item in doc["accounts"])
        catalog = tuple(ModelCatalogEntry.from_dict(item) for item in doc["catalog"])
        snapshot = RegistrySnapshot(
            schema=REGISTRY_SCHEMA,
            revision=revision,
            updated_at_utc=updated_at,
            instances=instances,
            accounts=accounts,
            catalog=catalog,
        )
        _validate_snapshot_invariants(snapshot)
        return snapshot
    except (RegistryValidationError, RegistryLimitError, RegistryConflictError) as exc:
        raise RegistryCorruptError("corrupt_registry_invariants", f"Registry invariants violated: {exc.message}") from None


def _validate_snapshot_invariants(snapshot: RegistrySnapshot) -> None:
    """Enforce cross-entity referential integrity, uniqueness, and bounded collection sizes."""
    if len(snapshot.instances) > MAX_PROVIDER_INSTANCES:
        raise RegistryLimitError(
            "instance_limit_exceeded",
            f"Provider instance count ({len(snapshot.instances)}) exceeds limit {MAX_PROVIDER_INSTANCES}.",
        )
    if len(snapshot.accounts) > MAX_TOTAL_ACCOUNTS:
        raise RegistryLimitError(
            "total_account_limit_exceeded",
            f"Total account count ({len(snapshot.accounts)}) exceeds limit {MAX_TOTAL_ACCOUNTS}.",
        )
    if len(snapshot.catalog) > MAX_TOTAL_CATALOG_ENTRIES:
        raise RegistryLimitError(
            "total_catalog_limit_exceeded",
            f"Total catalog entries ({len(snapshot.catalog)}) exceeds limit {MAX_TOTAL_CATALOG_ENTRIES}.",
        )

    instances_by_id: dict[str, ProviderInstance] = {}
    for inst in snapshot.instances:
        if inst.instance_id in instances_by_id:
            raise RegistryConflictError("duplicate_instance_id", f"Duplicate instance_id {inst.instance_id}")
        instances_by_id[inst.instance_id] = inst

    accounts_by_id: dict[str, ProviderAccount] = {}
    accounts_per_instance: dict[str, int] = {}
    defaults_per_instance: dict[str, int] = {}
    for acct in snapshot.accounts:
        if acct.account_id in accounts_by_id:
            raise RegistryConflictError("duplicate_account_id", f"Duplicate account_id {acct.account_id}")
        inst = instances_by_id.get(acct.instance_id)
        if inst is None:
            raise RegistryValidationError("dangling_account_instance", "Account references missing provider instance")
        if acct.binding_state == "bound" and acct.bound_origin != inst.canonical_origin:
            raise RegistryValidationError(
                "account_origin_binding_mismatch",
                "Bound account origin does not match provider instance canonical_origin",
            )
        if (
            acct.binding_state == "bound"
            and acct.bound_endpoint is not None
            and acct.bound_endpoint != inst.approved_endpoint_binding
        ):
            raise RegistryValidationError(
                "account_endpoint_binding_mismatch",
                "Bound account endpoint tuple does not match provider instance approved endpoint",
            )
        accounts_by_id[acct.account_id] = acct
        accounts_per_instance[acct.instance_id] = accounts_per_instance.get(acct.instance_id, 0) + 1
        if accounts_per_instance[acct.instance_id] > MAX_ACCOUNTS_PER_INSTANCE:
            raise RegistryLimitError(
                "accounts_per_instance_limit_exceeded",
                f"Accounts for instance exceed limit {MAX_ACCOUNTS_PER_INSTANCE}.",
            )
        if acct.is_default_for_instance:
            defaults_per_instance[acct.instance_id] = defaults_per_instance.get(acct.instance_id, 0) + 1
            if defaults_per_instance[acct.instance_id] > 1:
                raise RegistryConflictError(
                    "multiple_default_accounts",
                    "Only one default account per provider instance is permitted.",
                )

    seen_catalog_ids: set[str] = set()
    seen_composite_keys: set[tuple[str, str, str]] = set()
    catalog_per_account: dict[tuple[str, str], int] = {}
    enabled_models = 0
    for entry in snapshot.catalog:
        if entry.catalog_entry_id in seen_catalog_ids:
            raise RegistryConflictError("duplicate_catalog_entry_id", f"Duplicate catalog_entry_id {entry.catalog_entry_id}")
        seen_catalog_ids.add(entry.catalog_entry_id)
        acct = accounts_by_id.get(entry.account_id)
        if acct is None or acct.instance_id != entry.instance_id:
            raise RegistryValidationError(
                "dangling_catalog_account",
                "Catalog entry references missing or mismatched (instance_id, account_id)",
            )
        ckey = entry.composite_key
        if ckey in seen_composite_keys:
            raise RegistryConflictError(
                "duplicate_catalog_model",
                f"Duplicate raw_model_id {entry.raw_model_id!r} for same (instance_id, account_id)",
            )
        seen_composite_keys.add(ckey)
        akey = (entry.instance_id, entry.account_id)
        catalog_per_account[akey] = catalog_per_account.get(akey, 0) + 1
        if catalog_per_account[akey] > MAX_CATALOG_ENTRIES_PER_ACCOUNT:
            raise RegistryLimitError(
                "catalog_per_account_limit_exceeded",
                f"Catalog entries for account exceed limit {MAX_CATALOG_ENTRIES_PER_ACCOUNT}.",
            )
        if entry.enabled_for_roles:
            enabled_models += 1

    if enabled_models > MAX_ENABLED_MODELS_FOR_ROLES:
        raise RegistryLimitError(
            "enabled_model_limit_exceeded",
            f"Enabled models for role selection ({enabled_models}) exceed limit {MAX_ENABLED_MODELS_FOR_ROLES}.",
        )


def _parse_and_validate_journal(raw_bytes: bytes) -> tuple[ReconciliationJournalEntry, ...]:
    """Parse raw reconciliation_journal.json strictly (rejects duplicates, tampering, unknown versions)."""
    doc = strict_json_loads(raw_bytes, max_depth=MAX_JSON_DEPTH)
    if not isinstance(doc, dict):
        raise RegistryCorruptError("corrupt_journal_schema", "Reconciliation journal root must be a JSON object.")
    schema_val = doc.get("schema")
    if not isinstance(schema_val, str) or not schema_val:
        raise RegistryCorruptError("corrupt_journal_schema", "Reconciliation journal missing valid 'schema' field.")
    if schema_val != JOURNAL_SCHEMA:
        if schema_val.startswith(JOURNAL_SCHEMA_PREFIX):
            raise RegistryUnsupportedVersionError(
                "unsupported_journal_version",
                f"Reconciliation journal schema {schema_val!r} is unsupported (expected {JOURNAL_SCHEMA!r}); refusing to overwrite.",
            )
        raise RegistryUnsupportedVersionError(
            "unsupported_journal_schema",
            f"Unrecognized reconciliation journal schema {schema_val!r}; refusing to read or overwrite.",
        )
    expected_top = {"schema", "updated_at_utc", "entries"}
    if set(doc.keys()) != expected_top:
        raise RegistryCorruptError("corrupt_journal_schema", "Reconciliation journal has missing or unexpected fields.")
    try:
        _require_iso_utc(doc["updated_at_utc"], "updated_at_utc")
        raw_entries = doc["entries"]
        if not isinstance(raw_entries, list):
            raise RegistryValidationError("invalid_journal_entry", "Journal 'entries' must be a list.")
        if len(raw_entries) > MAX_JOURNAL_ENTRIES:
            raise RegistryLimitError(
                "journal_entry_limit_exceeded",
                f"Reconciliation journal entries ({len(raw_entries)}) exceed max {MAX_JOURNAL_ENTRIES}.",
            )
        seen_ops: set[str] = set()
        entries: list[ReconciliationJournalEntry] = []
        for item in raw_entries:
            entry = ReconciliationJournalEntry.from_dict(item)
            if entry.operation_id in seen_ops:
                raise RegistryConflictError("duplicate_journal_operation_id", f"Duplicate operation_id {entry.operation_id}")
            seen_ops.add(entry.operation_id)
            entries.append(entry)
        return tuple(entries)
    except (RegistryValidationError, RegistryLimitError, RegistryConflictError) as exc:
        raise RegistryCorruptError("corrupt_journal_invariants", f"Journal invariants violated: {exc.message}") from None


def _registry_references_secret(snapshot: RegistrySnapshot, identity: SecretRefIdentity) -> bool:
    for acct in snapshot.accounts:
        for ref in acct.all_secret_refs():
            if (
                ref.secret_id == identity.secret_id
                and ref.version == identity.version
                and ref.instance_id == identity.instance_id
                and ref.account_id == identity.account_id
                and ref.bound_origin == identity.bound_origin
                and ref.bound_endpoint_sha256 == identity.bound_endpoint_sha256
            ):
                return True
    return False


def _assess_journal_entry(
    entry: ReconciliationJournalEntry,
    snapshot: RegistrySnapshot,
) -> ReconciliationEntryAssessment:
    """Derive an exact, fail-closed proof classification for one journal entry against `registry.json`."""
    if entry.operation_kind in ("create_account", "rotate_account_secret"):
        new_ref = entry.new_secret_ref
        if new_ref is None:
            return ReconciliationEntryAssessment(
                entry=entry,
                proven_state="uncertain",
                proof_reason="journal_missing_new_secret_ref_identity",
                safe_for_destructive_cleanup=False,
                operator_status="manual_inspection_required",
                recommended_next_step="Inspect reconciliation_journal.json and registry.json manually; do not delete any keyring entry automatically.",
            )
        if _registry_references_secret(snapshot, new_ref):
            return ReconciliationEntryAssessment(
                entry=entry,
                proven_state="confirmed_committed",
                proof_reason="new_secret_ref_present_in_registry_snapshot",
                safe_for_destructive_cleanup=False,
                operator_status="committed_journal_finalization_pending",
                recommended_next_step="Run reconcile_journal() to finalize and clear the committed journal entry without deleting any secret.",
            )
        # new_ref is NOT present in registry.json
        if entry.phase == "registry_replace_ambiguous":
            return ReconciliationEntryAssessment(
                entry=entry,
                proven_state="uncertain",
                proof_reason="ambiguous_post_replace_registry_lacks_new_ref",
                safe_for_destructive_cleanup=False,
                operator_status="uncertain_ambiguous_commit_manual_review_required",
                recommended_next_step="Commit outcome after os.replace was ambiguous and registry.json does not reference the new secret; verify filesystem/backup state and active runs before manual reconciliation.",
            )
        if entry.phase == "secret_write_failed" and entry.commit_certainty == "uncertain":
            return ReconciliationEntryAssessment(
                entry=entry,
                proven_state="uncertain",
                proof_reason="secret_backend_write_outcome_uncertain",
                safe_for_destructive_cleanup=False,
                operator_status="uncertain_secret_backend_state",
                recommended_next_step="Keyring write timed out or failed ambiguously before registry commit; verify keyring state and authoritative run references before cleanup.",
            )
        # Verify whether registry state proves uncommitted cleanly:
        if entry.operation_kind == "create_account":
            acct_present = entry.account_id is not None and snapshot.get_account(entry.account_id) is not None
            if not acct_present:
                return ReconciliationEntryAssessment(
                    entry=entry,
                    proven_state="known_uncommitted",
                    proof_reason="create_account_not_in_registry_snapshot",
                    safe_for_destructive_cleanup=True,
                    operator_status="uncommitted_potential_orphan_secret",
                    recommended_next_step="Run reconcile_journal(purge_uncommitted_orphans=True) with an authoritative SecretReferenceGuard to clean up the uncommitted version if present in keyring.",
                )
            return ReconciliationEntryAssessment(
                entry=entry,
                proven_state="uncertain",
                proof_reason="account_id_present_with_different_secret_ref",
                safe_for_destructive_cleanup=False,
                operator_status="uncertain_concurrent_account_state",
                recommended_next_step="Account exists with a different secret_ref than recorded in journal; inspect manually before any secret deletion.",
            )
        # rotate_account_secret
        acct = snapshot.get_account(entry.account_id) if entry.account_id is not None else None
        if (
            acct is not None
            and entry.old_secret_ref is not None
            and _registry_references_secret(snapshot, entry.old_secret_ref)
            and acct.secret_ref.version < new_ref.version
            and snapshot.revision == entry.expected_revision
        ):
            return ReconciliationEntryAssessment(
                entry=entry,
                proven_state="known_uncommitted",
                proof_reason="rotation_not_committed_registry_at_expected_revision",
                safe_for_destructive_cleanup=True,
                operator_status="uncommitted_rotation_potential_orphan_secret",
                recommended_next_step="Existing prior secret remains intact; run reconcile_journal(purge_uncommitted_orphans=True) with an authoritative SecretReferenceGuard or retry rotation.",
            )
        return ReconciliationEntryAssessment(
            entry=entry,
            proven_state="uncertain",
            proof_reason="registry_diverged_after_rotation_intent",
            safe_for_destructive_cleanup=False,
            operator_status="uncertain_concurrent_or_diverged_rotation",
            recommended_next_step="Registry revision or account state diverged from the rotation intent (e.g. subsequent rotation or deletion); inspect manually and do not auto-delete.",
        )

    # delete_secret_cleanup / purge_retained_secret
    still_referenced = [ref for ref in entry.delete_secret_refs if _registry_references_secret(snapshot, ref)]
    if still_referenced:
        return ReconciliationEntryAssessment(
            entry=entry,
            proven_state="uncertain",
            proof_reason="delete_cleanup_target_still_referenced_in_registry",
            safe_for_destructive_cleanup=False,
            operator_status="uncertain_delete_target_still_active",
            recommended_next_step="Registry still references one or more secrets scheduled for deletion; refusing destructive cleanup until inspected.",
        )
    if entry.phase in ("pending_secret_delete", "cleanup_failed") and entry.commit_certainty == "confirmed_committed":
        return ReconciliationEntryAssessment(
            entry=entry,
            proven_state="known_uncommitted",
            proof_reason="registry_committed_without_deleted_refs_keyring_cleanup_pending",
            safe_for_destructive_cleanup=True,
            operator_status="pending_post_delete_keyring_cleanup",
            recommended_next_step="Run reconcile_journal(retry_pending_deletes=True) with an authoritative SecretReferenceGuard once keyring is unlocked.",
        )
    return ReconciliationEntryAssessment(
        entry=entry,
        proven_state="uncertain",
        proof_reason="delete_cleanup_commit_certainty_unproven",
        safe_for_destructive_cleanup=False,
        operator_status="uncertain_delete_cleanup_state",
        recommended_next_step="Inspect registry and keyring state manually before retrying secret deletion.",
    )


# ---------------------------------------------------------------------------
# Main Registry Manager
# ---------------------------------------------------------------------------


class ApiProviderRegistry:
    """Atomic, locked, versioned dynamic API provider registry (`ankare.api-provider-registry/1`)."""

    def __init__(
        self,
        *,
        directory: Path | str | None = None,
        secret_store: SecretStore | None = None,
        reference_guard: SecretReferenceGuard | None = None,
        lock_timeout_seconds: float = 10.0,
        clock: Callable[[], str] = _utc_now_iso,
        commit_fault_hook: CommitFaultHook | None = None,
    ):
        # Resolve dynamically if not explicitly provided; zero disk I/O during __init__
        self._directory = Path(directory) if directory is not None else default_registry_dir()
        self._registry_path = self._directory / REGISTRY_FILE_NAME
        self._journal_path = self._directory / JOURNAL_FILE_NAME
        self._lock_path = self._directory / REGISTRY_LOCK_NAME
        self._secret_store = secret_store
        self._reference_guard: SecretReferenceGuard = (
            reference_guard if reference_guard is not None else DefaultUnverifiedReferenceGuard()
        )
        self._lock_timeout_seconds = max(0.05, float(lock_timeout_seconds))
        self._clock = clock
        self._commit_fault_hook = commit_fault_hook

    @property
    def directory(self) -> Path:
        return self._directory

    @property
    def registry_path(self) -> Path:
        return self._registry_path

    @property
    def journal_path(self) -> Path:
        return self._journal_path

    def _require_secret_store(self) -> SecretStore:
        if self._secret_store is None:
            raise RegistryValidationError(
                "secret_store_not_configured",
                "This operation requires a configured SecretStore.",
            )
        return self._secret_store

    def _empty_snapshot(self) -> RegistrySnapshot:
        return RegistrySnapshot(
            schema=REGISTRY_SCHEMA,
            revision=0,
            updated_at_utc=self._clock(),
            instances=(),
            accounts=(),
            catalog=(),
        )

    @contextmanager
    def _locked(self) -> Iterator[None]:
        if not sys.platform.startswith("linux") and os.name != "posix":
            raise RegistryError(
                "unsupported_storage_platform",
                f"Atomic POSIX registry locking is not implemented on platform {sys.platform!r} in Phase 1A.",
            )
        _validate_posix_directory_security(self._directory, create=True)
        from rea_lab_platform_posix import PosixStorage

        storage = PosixStorage()
        deadline = time.monotonic() + self._lock_timeout_seconds
        handle: int | None = None
        while True:
            try:
                handle = storage.acquire_lock(self._lock_path, blocking=False)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RegistryLockedError(
                        "registry_locked",
                        "API provider registry is locked by another process; retry shortly.",
                    ) from None
                time.sleep(0.02)
            except (OSError, ValueError) as exc:
                raise RegistryCorruptError(
                    "unsafe_lock_file",
                    f"Cannot acquire registry lock safely: {exc}",
                ) from None
        try:
            yield
        finally:
            if handle is not None:
                storage.release_lock(handle)

    def _read_current_unlocked(self) -> tuple[RegistrySnapshot, bool]:
        """Read registry.json if present. Returns `(snapshot, file_existed)`."""
        _validate_posix_directory_security(self._directory, create=False)
        if not self._directory.exists():
            return self._empty_snapshot(), False
        if self._registry_path.is_symlink():
            raise RegistryCorruptError("unsafe_file_symlink", "Registry file must not be a symlink")
        if not self._registry_path.exists():
            return self._empty_snapshot(), False
        raw = _read_bounded_posix_file(self._registry_path, max_bytes=MAX_REGISTRY_BYTES, label="Registry")
        return _parse_and_validate_document(raw), True

    def _read_journal_unlocked(self) -> tuple[tuple[ReconciliationJournalEntry, ...], bool]:
        """Read reconciliation_journal.json if present without creating any files."""
        _validate_posix_directory_security(self._directory, create=False)
        if not self._directory.exists():
            return (), False
        if self._journal_path.is_symlink():
            raise RegistryCorruptError("unsafe_file_symlink", "Reconciliation journal file must not be a symlink")
        if not self._journal_path.exists():
            return (), False
        raw = _read_bounded_posix_file(self._journal_path, max_bytes=MAX_JOURNAL_BYTES, label="Journal")
        return _parse_and_validate_journal(raw), True

    def _atomic_write_journal_unlocked(self, entries: Sequence[ReconciliationJournalEntry]) -> None:
        """Atomically persist the secret-free reconciliation journal (mode 0600, fsync, replace, dir fsync)."""
        from rea_lab_platform_posix import PosixStorage

        storage = PosixStorage()
        _validate_posix_directory_security(self._directory, create=True)
        if self._journal_path.exists() or self._journal_path.is_symlink():
            self._read_journal_unlocked()
        if len(entries) > MAX_JOURNAL_ENTRIES:
            raise RegistryLimitError(
                "journal_entry_limit_exceeded",
                f"Reconciliation journal entries ({len(entries)}) exceed max {MAX_JOURNAL_ENTRIES}.",
            )
        doc = {
            "schema": JOURNAL_SCHEMA,
            "updated_at_utc": self._clock(),
            "entries": [e.to_dict() for e in entries],
        }
        serialized = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if len(serialized) > MAX_JOURNAL_BYTES:
            raise RegistryLimitError(
                "journal_size_limit_exceeded",
                f"Serialized reconciliation journal ({len(serialized)} bytes) exceeds {MAX_JOURNAL_BYTES}-byte budget.",
            )
        temp_path = self._directory / f".journal-{secrets.token_hex(12)}.tmp"
        try:
            fd = os.open(str(temp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(serialized)
                storage.flush_file(stream)
            storage.atomic_replace(temp_path, self._journal_path)
            storage.flush_directory(self._directory)
        finally:
            try:
                if temp_path.exists() and not temp_path.is_symlink():
                    temp_path.unlink()
            except OSError:
                pass

    def _upsert_journal_entry_unlocked(self, entry: ReconciliationJournalEntry) -> None:
        existing, _ = self._read_journal_unlocked()
        replaced = False
        updated: list[ReconciliationJournalEntry] = []
        for item in existing:
            if item.operation_id == entry.operation_id:
                updated.append(entry)
                replaced = True
            else:
                updated.append(item)
        if not replaced:
            updated.append(entry)
        self._atomic_write_journal_unlocked(updated)

    def _remove_journal_entry_unlocked(self, operation_id: str) -> None:
        existing, existed = self._read_journal_unlocked()
        if not existed:
            return
        remaining = [item for item in existing if item.operation_id != operation_id]
        if len(remaining) == len(existing):
            return
        self._atomic_write_journal_unlocked(remaining)

    def _invoke_optional_hook(self, hook_name: str, *args: Any) -> None:
        if self._commit_fault_hook is None:
            return
        fn = getattr(self._commit_fault_hook, hook_name, None)
        if callable(fn):
            fn(*args)

    def _atomic_commit_unlocked(
        self,
        snapshot: RegistrySnapshot,
        *,
        pre_replace_sentinel: list[str] | None = None,
        check: Callable[[], None] | None = None,
    ) -> None:
        """Atomically persist `snapshot` using private 0600 temp + fsync + os.replace + dir fsync.

        Records exact commit phase in `pre_replace_sentinel` ('before_replace' -> 'replaced' -> 'synced')
        so coordinated secret mutations can distinguish definite pre-replace failures from ambiguous
        post-replace failures.
        """
        from rea_lab_platform_posix import PosixStorage

        storage = PosixStorage()
        _validate_snapshot_invariants(snapshot)
        _validate_posix_directory_security(self._directory, create=True)

        # Guard against overwriting an existing future-version file
        if self._registry_path.exists() or self._registry_path.is_symlink():
            self._read_current_unlocked()

        serialized = (json.dumps(snapshot.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
        if len(serialized) > MAX_REGISTRY_BYTES:
            raise RegistryLimitError(
                "registry_size_limit_exceeded",
                f"Serialized registry ({len(serialized)} bytes) exceeds {MAX_REGISTRY_BYTES}-byte budget.",
            )

        temp_path = self._directory / f".registry-{secrets.token_hex(12)}.tmp"
        if pre_replace_sentinel is not None:
            pre_replace_sentinel[:] = ["before_replace"]

        try:
            fd = os.open(str(temp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(serialized)
                storage.flush_file(stream)

            self._invoke_optional_hook("before_temp_replace", temp_path, self._registry_path)
            if check is not None:
                check()

            storage.atomic_replace(temp_path, self._registry_path)
            if pre_replace_sentinel is not None:
                pre_replace_sentinel[:] = ["replaced"]

            self._invoke_optional_hook("after_replace_before_dir_sync", self._registry_path)

            storage.flush_directory(self._directory)
            if pre_replace_sentinel is not None:
                pre_replace_sentinel[:] = ["synced"]
        finally:
            try:
                if temp_path.exists() and not temp_path.is_symlink():
                    temp_path.unlink()
            except OSError:
                pass

    def _check_expected_revision(self, current: RegistrySnapshot, expected_revision: int | None) -> None:
        if expected_revision is not None:
            _require_int(expected_revision, "expected_revision", minimum=0)
            if current.revision != expected_revision:
                raise RegistryStaleRevisionError(
                    expected_revision=expected_revision,
                    actual_revision=current.revision,
                )

    def _next_snapshot(
        self,
        current: RegistrySnapshot,
        *,
        instances: tuple[ProviderInstance, ...] | None = None,
        accounts: tuple[ProviderAccount, ...] | None = None,
        catalog: tuple[ModelCatalogEntry, ...] | None = None,
    ) -> RegistrySnapshot:
        return RegistrySnapshot(
            schema=REGISTRY_SCHEMA,
            revision=current.revision + 1,
            updated_at_utc=self._clock(),
            instances=current.instances if instances is None else instances,
            accounts=current.accounts if accounts is None else accounts,
            catalog=current.catalog if catalog is None else catalog,
        )

    # -----------------------------------------------------------------------
    # Public Read API (returns immutable snapshots; zero creation side effects)
    # -----------------------------------------------------------------------

    def load_snapshot(self) -> RegistrySnapshot:
        """Load an immutable snapshot. Missing registry returns empty revision-0 snapshot without disk writes."""
        snapshot, _ = self._read_current_unlocked()
        return snapshot

    def inspect_reconciliation_status(self) -> ReconciliationReport:
        """Strictly READ-ONLY Phase 1D diagnostics inspecting durable journal vs registry.json.

        Performs zero disk writes and zero OS keyring calls. Distinguishes `confirmed_committed`,
        `known_uncommitted`, and `uncertain` entries with explicit operator next steps.
        """
        snapshot, _ = self._read_current_unlocked()
        entries, journal_exists = self._read_journal_unlocked()
        assessments = tuple(_assess_journal_entry(entry, snapshot) for entry in entries)
        confirmed = sum(1 for a in assessments if a.proven_state == "confirmed_committed")
        uncommitted = sum(1 for a in assessments if a.proven_state == "known_uncommitted")
        uncertain = sum(1 for a in assessments if a.proven_state == "uncertain")
        all_clean = len(assessments) == 0
        if all_clean:
            summary = "clean_no_pending_reconciliation"
        elif uncertain > 0:
            summary = f"uncertain_manual_review_required(uncertain={uncertain},uncommitted={uncommitted},confirmed={confirmed})"
        else:
            summary = f"reconciliation_pending(uncommitted={uncommitted},confirmed={confirmed})"
        return ReconciliationReport(
            schema=JOURNAL_SCHEMA,
            journal_exists=journal_exists,
            registry_revision=snapshot.revision,
            entries=assessments,
            confirmed_committed_count=confirmed,
            known_uncommitted_count=uncommitted,
            uncertain_count=uncertain,
            all_clean=all_clean,
            operator_summary=summary,
        )

    def reconcile_journal(
        self,
        *,
        purge_uncommitted_orphans: bool = False,
        retry_pending_deletes: bool = False,
    ) -> ReconciliationOutcome:
        """Safe, idempotent journal reconciliation.

        - Finalizes `confirmed_committed` entries without deleting any secrets.
        - NEVER deletes secrets for `uncertain` entries and NEVER claims `recovery_complete=True`
          while any uncertain, blocked, failed, or unpurged entry remains.
        - Refuses destructive cleanup of uncommitted/deleted refs unless an authoritative
          `SecretReferenceGuard` confirms `verified=True, in_use=False`.
        - Never enumerates unknown keyring items or auto-deletes legacy keys.
        """
        _require_bool(purge_uncommitted_orphans, "purge_uncommitted_orphans")
        _require_bool(retry_pending_deletes, "retry_pending_deletes")
        with self._locked():
            snapshot, _ = self._read_current_unlocked()
            entries, journal_exists = self._read_journal_unlocked()
            if not journal_exists or not entries:
                return ReconciliationOutcome(recovery_complete=True, operator_summary="clean_no_pending_reconciliation")

            finalized_ids: list[str] = []
            purged_uncommitted: list[SecretRefIdentity] = []
            purged_deleted: list[SecretRefIdentity] = []
            blocked_ids: list[str] = []
            uncertain_ids: list[str] = []
            failed_ids: list[str] = []
            kept_entries: list[ReconciliationJournalEntry] = []
            now = self._clock()

            for entry in entries:
                assessment = _assess_journal_entry(entry, snapshot)
                if assessment.proven_state == "confirmed_committed":
                    finalized_ids.append(entry.operation_id)
                    continue

                if assessment.proven_state == "uncertain":
                    uncertain_ids.append(entry.operation_id)
                    kept_entries.append(entry)
                    continue

                # known_uncommitted
                if entry.operation_kind in ("create_account", "rotate_account_secret"):
                    if not purge_uncommitted_orphans or entry.new_secret_ref is None:
                        kept_entries.append(entry)
                        continue
                    target = entry.new_secret_ref
                    ver_check = self._reference_guard.is_secret_version_in_use(target.secret_id, target.version)
                    if not ver_check.verified or ver_check.in_use:
                        blocked_ids.append(entry.operation_id)
                        kept_entries.append(entry)
                        continue
                    store = self._require_secret_store()
                    try:
                        store.delete_secret_by_identity(
                            target,
                            expected_instance_id=target.instance_id,
                            expected_account_id=target.account_id,
                            expected_origin=target.bound_origin,
                            expected_endpoint_sha256=target.bound_endpoint_sha256,
                        )
                        purged_uncommitted.append(target)
                    except SecretStoreError as exc:
                        failed_ids.append(entry.operation_id)
                        kept_entries.append(
                            ReconciliationJournalEntry(
                                operation_id=entry.operation_id,
                                operation_kind=entry.operation_kind,
                                expected_revision=entry.expected_revision,
                                target_revision=entry.target_revision,
                                instance_id=entry.instance_id,
                                account_id=entry.account_id,
                                bound_origin=entry.bound_origin,
                                bound_endpoint_sha256=entry.bound_endpoint_sha256,
                                old_secret_ref=entry.old_secret_ref,
                                new_secret_ref=entry.new_secret_ref,
                                delete_secret_refs=entry.delete_secret_refs,
                                phase="compensation_failed",
                                commit_certainty="known_uncommitted",
                                created_at_utc=entry.created_at_utc,
                                updated_at_utc=now,
                                last_error_code=exc.code,
                            )
                        )
                    continue

                # Pending post-delete secret cleanup
                if not (retry_pending_deletes or purge_uncommitted_orphans):
                    kept_entries.append(entry)
                    continue
                store = self._require_secret_store()
                remaining_del_refs: list[SecretRefIdentity] = []
                entry_blocked = False
                entry_failed_code: str | None = None
                for target in entry.delete_secret_refs:
                    ver_check = self._reference_guard.is_secret_version_in_use(target.secret_id, target.version)
                    if not ver_check.verified or ver_check.in_use:
                        entry_blocked = True
                        remaining_del_refs.append(target)
                        continue
                    try:
                        store.delete_secret_by_identity(
                            target,
                            expected_instance_id=target.instance_id,
                            expected_account_id=target.account_id,
                            expected_origin=target.bound_origin,
                            expected_endpoint_sha256=target.bound_endpoint_sha256,
                        )
                        purged_deleted.append(target)
                    except SecretStoreError as exc:
                        entry_failed_code = exc.code
                        remaining_del_refs.append(target)
                if remaining_del_refs:
                    if entry_blocked:
                        blocked_ids.append(entry.operation_id)
                    if entry_failed_code is not None:
                        failed_ids.append(entry.operation_id)
                    kept_entries.append(
                        ReconciliationJournalEntry(
                            operation_id=entry.operation_id,
                            operation_kind=entry.operation_kind,
                            expected_revision=entry.expected_revision,
                            target_revision=entry.target_revision,
                            instance_id=entry.instance_id,
                            account_id=entry.account_id,
                            bound_origin=entry.bound_origin,
                            bound_endpoint_sha256=entry.bound_endpoint_sha256,
                            old_secret_ref=entry.old_secret_ref,
                            new_secret_ref=entry.new_secret_ref,
                            delete_secret_refs=tuple(remaining_del_refs),
                            phase="cleanup_failed" if entry_failed_code is not None else "pending_secret_delete",
                            commit_certainty=entry.commit_certainty,
                            created_at_utc=entry.created_at_utc,
                            updated_at_utc=now,
                            last_error_code=entry_failed_code or entry.last_error_code,
                        )
                    )

            if len(kept_entries) != len(entries) or kept_entries != list(entries):
                self._atomic_write_journal_unlocked(kept_entries)

            remaining_assessments = tuple(_assess_journal_entry(e, snapshot) for e in kept_entries)
            recovery_complete = len(remaining_assessments) == 0
            if recovery_complete:
                summary = "reconciliation_complete_all_entries_resolved"
            elif uncertain_ids:
                summary = "reconciliation_incomplete_uncertain_entries_require_manual_review"
            elif blocked_ids:
                summary = "reconciliation_incomplete_authoritative_reference_guard_required"
            elif failed_ids:
                summary = "reconciliation_incomplete_keyring_cleanup_failed"
            else:
                summary = "reconciliation_incomplete_uncommitted_entries_awaiting_explicit_purge"
            return ReconciliationOutcome(
                finalized_committed_ids=tuple(finalized_ids),
                purged_uncommitted_refs=tuple(purged_uncommitted),
                purged_deleted_refs=tuple(purged_deleted),
                blocked_by_reference_guard_ids=tuple(blocked_ids),
                uncertain_entry_ids=tuple(uncertain_ids),
                failed_cleanup_ids=tuple(failed_ids),
                remaining_entries=remaining_assessments,
                recovery_complete=recovery_complete,
                operator_summary=summary,
            )

    # -----------------------------------------------------------------------
    # Provider Instance CRUD
    # -----------------------------------------------------------------------

    def create_provider_instance(
        self,
        *,
        display_name: str,
        base_url: str,
        protocol: str = PROTOCOL_OPENAI_CHAT_COMPLETIONS,
        endpoint_paths: EndpointPaths | None = None,
        network_policy: NetworkPolicy | None = None,
        enabled: bool = True,
        notes: str = "",
        expected_revision: int | None = None,
    ) -> tuple[ProviderInstance, RegistrySnapshot]:
        policy = network_policy if network_policy is not None else NetworkPolicy()
        paths = endpoint_paths if endpoint_paths is not None else EndpointPaths()
        try:
            validated: ValidatedEndpoint = validate_base_url(base_url, policy)
        except UrlPolicyError as exc:
            raise RegistryValidationError(exc.code, exc.message) from None

        now = self._clock()
        instance = ProviderInstance(
            instance_id=f"prov_{secrets.token_hex(16)}",
            display_name=display_name,
            protocol=protocol,
            base_url=validated.canonical_base_url,
            canonical_origin=validated.canonical_origin,
            endpoint_paths=paths,
            network_policy=policy,
            enabled=enabled,
            notes=notes,
            created_at_utc=now,
            updated_at_utc=now,
        )
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            if len(current.instances) >= MAX_PROVIDER_INSTANCES:
                raise RegistryLimitError(
                    "instance_limit_exceeded",
                    f"Cannot add provider instance: limit of {MAX_PROVIDER_INSTANCES} instances reached.",
                )
            nxt = self._next_snapshot(current, instances=(*current.instances, instance))
            self._atomic_commit_unlocked(nxt)
            return instance, nxt

    def update_provider_instance(
        self,
        instance_id: str,
        *,
        display_name: str | None = None,
        base_url: str | None = None,
        endpoint_paths: EndpointPaths | None = None,
        network_policy: NetworkPolicy | None = None,
        enabled: bool | None = None,
        notes: str | None = None,
        allow_origin_change_invalidating_bindings: bool = False,
        allow_endpoint_change_invalidating_bindings: bool = False,
        expected_revision: int | None = None,
    ) -> tuple[ProviderInstance, RegistrySnapshot]:
        """Update provider instance while preserving opaque `instance_id`.

        Approved endpoint tuple binding protection (Jale Correction C + FINDING-P1A-02):
        Changing ANY part of `(canonical_origin, base_path, endpoint_paths, network_policy)`
        when accounts exist is REFUSED unless explicit invalidation is authorized. When
        explicitly allowed, all existing accounts on the instance are disabled and marked
        `binding_state='rebind_required'` so old credentials can NEVER be silently sent to
        a new origin, tenant base_path, endpoint path, or network scope. Old keys are NOT
        deleted.
        """
        _require_bool(allow_origin_change_invalidating_bindings, "allow_origin_change_invalidating_bindings")
        _require_bool(allow_endpoint_change_invalidating_bindings, "allow_endpoint_change_invalidating_bindings")
        if enabled is not None:
            _require_bool(enabled, "enabled")
        rebind_invalidation_authorized = bool(
            allow_origin_change_invalidating_bindings or allow_endpoint_change_invalidating_bindings
        )
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            existing = current.get_instance(instance_id)
            if existing is None:
                raise RegistryNotFoundError("instance_not_found", f"Provider instance {instance_id!r} not found.")

            new_policy = existing.network_policy if network_policy is None else network_policy
            new_paths = existing.endpoint_paths if endpoint_paths is None else endpoint_paths
            raw_url = existing.base_url if base_url is None else base_url
            try:
                validated = validate_base_url(raw_url, new_policy)
                new_binding = ApprovedEndpointBinding.from_validated(
                    validated,
                    endpoint_paths=new_paths,
                    network_policy=new_policy,
                )
            except UrlPolicyError as exc:
                raise RegistryValidationError(exc.code, exc.message) from None

            origin_changed = validated.canonical_origin != existing.canonical_origin
            endpoint_changed = new_binding != existing.approved_endpoint_binding
            inst_accounts = current.accounts_for_instance(instance_id)
            if endpoint_changed and inst_accounts and not rebind_invalidation_authorized:
                if origin_changed:
                    raise RegistryConflictError(
                        "origin_change_requires_explicit_rebind",
                        "Changing base_url origin with bound accounts requires explicit allow_origin_change_invalidating_bindings=True and credential rebinding.",
                    )
                raise RegistryConflictError(
                    "endpoint_binding_change_requires_explicit_rebind",
                    "Changing base_path, endpoint_paths, or network_policy with bound accounts requires explicit allow_endpoint_change_invalidating_bindings=True and credential rebinding.",
                )

            now = self._clock()
            updated = ProviderInstance(
                instance_id=existing.instance_id,
                display_name=existing.display_name if display_name is None else display_name,
                protocol=existing.protocol,
                base_url=validated.canonical_base_url,
                canonical_origin=validated.canonical_origin,
                endpoint_paths=new_paths,
                network_policy=new_policy,
                enabled=existing.enabled if enabled is None else enabled,
                notes=existing.notes if notes is None else notes,
                created_at_utc=existing.created_at_utc,
                updated_at_utc=now,
            )

            new_instances = tuple(updated if i.instance_id == instance_id else i for i in current.instances)
            new_accounts: list[ProviderAccount] = []
            for acct in current.accounts:
                if acct.instance_id == instance_id and endpoint_changed:
                    new_accounts.append(
                        ProviderAccount(
                            account_id=acct.account_id,
                            instance_id=acct.instance_id,
                            display_label=acct.display_label,
                            auth_kind=acct.auth_kind,
                            bound_origin=acct.bound_origin,
                            bound_endpoint=acct.bound_endpoint,
                            binding_state="rebind_required",
                            secret_ref=acct.secret_ref,
                            retained_secret_refs=acct.retained_secret_refs,
                            enabled=False,
                            is_default_for_instance=acct.is_default_for_instance,
                            health_status=AccountHealthStatus(
                                state="origin_rebind_required" if origin_changed else "endpoint_rebind_required",
                                last_checked_at_utc=now,
                                last_error_code=(
                                    "origin_changed_rebind_required"
                                    if origin_changed
                                    else "endpoint_binding_changed_rebind_required"
                                ),
                                cooldown_until_utc=None,
                            ),
                            catalog_refresh_state=acct.catalog_refresh_state,
                            created_at_utc=acct.created_at_utc,
                            updated_at_utc=now,
                        )
                    )
                else:
                    new_accounts.append(acct)

            nxt = self._next_snapshot(current, instances=new_instances, accounts=tuple(new_accounts))
            self._atomic_commit_unlocked(nxt)
            return updated, nxt

    def delete_provider_instance(
        self,
        instance_id: str,
        *,
        purge_secrets: bool = False,
        expected_revision: int | None = None,
    ) -> tuple[CleanupOutcome, RegistrySnapshot]:
        """Delete a provider instance, its accounts, and its catalog entries.

        Refuses deletion if `reference_guard` reports an active/retained run using the instance.
        Refuses destructive OS keyring deletion (`purge_secrets=True`) unless `reference_guard`
        authoritatively confirms `verified=True, in_use=False`.
        Holds `registry.lock` across reference verification, registry commit, and secret cleanup
        to prevent cross-process new-run pin races (GATE-1C-03).
        """
        from contextlib import nullcontext
        scope_fn = getattr(self._reference_guard, "deleting_scope", None)
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            existing = current.get_instance(instance_id)
            if existing is None:
                raise RegistryNotFoundError("instance_not_found", f"Provider instance {instance_id!r} not found.")

            ref_check = self._reference_guard.is_instance_in_use(instance_id)
            if ref_check.in_use:
                raise RegistryActiveReferenceError(
                    "instance_in_use_by_run",
                    "Cannot delete provider instance while referenced by an active or retained run.",
                    active_run_ids=ref_check.active_run_ids,
                    retained_run_ids=ref_check.retained_run_ids,
                )

            inst_accounts = current.accounts_for_instance(instance_id)
            all_refs: list[SecretRef] = []
            for acct in inst_accounts:
                acct_check = self._reference_guard.is_account_in_use(instance_id, acct.account_id)
                if acct_check.in_use:
                    raise RegistryActiveReferenceError(
                        "account_in_use_by_run",
                        "Cannot delete provider instance: an attached account is in use by a run.",
                        active_run_ids=acct_check.active_run_ids,
                        retained_run_ids=acct_check.retained_run_ids,
                    )
                all_refs.extend(acct.all_secret_refs())

            if purge_secrets and all_refs:
                self._require_secret_store()
                if not ref_check.verified:
                    raise RegistryActiveReferenceError(
                        "unverified_reference_guard",
                        "Destructive secret cleanup requires an authoritative verified reference guard.",
                    )
                with (scope_fn(instance_id=instance_id) if callable(scope_fn) else nullcontext()):
                    for ref in all_refs:
                        ver_check = self._reference_guard.is_secret_version_in_use(ref.secret_id, ref.version)
                        if not ver_check.verified or ver_check.in_use:
                            raise RegistryActiveReferenceError(
                                "secret_version_in_use_or_unverified",
                                "Cannot purge secret version without verified non-use check.",
                                active_run_ids=ver_check.active_run_ids,
                                retained_run_ids=ver_check.retained_run_ids,
                            )

            nxt = self._next_snapshot(
                current,
                instances=tuple(i for i in current.instances if i.instance_id != instance_id),
                accounts=tuple(a for a in current.accounts if a.instance_id != instance_id),
                catalog=tuple(c for c in current.catalog if c.instance_id != instance_id),
            )
            self._atomic_commit_unlocked(nxt)
            cleanup_op_id: str | None = None
            if purge_secrets and all_refs:
                cleanup_op_id = self._record_pending_delete_journal_unlocked(
                    operation_kind="delete_secret_cleanup",
                    expected_revision=current.revision,
                    target_revision=nxt.revision,
                    instance_id=instance_id,
                    account_id=None,
                    bound_origin=existing.canonical_origin,
                    bound_endpoint_sha256=existing.approved_endpoint_binding.binding_sha256(),
                    refs=tuple(all_refs),
                )
            outcome = self._execute_post_delete_cleanup_unlocked(
                tuple(all_refs),
                purge_secrets=purge_secrets,
                cleanup_op_id=cleanup_op_id,
            )
        return outcome, nxt

    # -----------------------------------------------------------------------
    # Provider Account & Secret Lifecycle (with Partial-Save Fault Handling)
    # -----------------------------------------------------------------------

    def _coordinated_secret_commit(
        self,
        *,
        operation_kind: str,
        instance_id: str,
        account_id: str,
        bound_origin: str,
        bound_endpoint_sha256: str | None,
        old_secret_ref: SecretRef | None,
        prepare_new_secret_fn: Callable[[], PreparedSecretWrite],
        build_next_snapshot_fn: Callable[[RegistrySnapshot, SecretRef], RegistrySnapshot],
        current: RegistrySnapshot,
    ) -> tuple[SecretRef, RegistrySnapshot]:
        """Crash-consistent secret write + durable reconciliation journal + atomic registry commit.

        Crash-consistent ordering under `registry.lock` (FINDING-P1A-05):
        1. Stage `new_ref` metadata in memory (zero keyring I/O yet) & validate `nxt` snapshot invariants.
        2. Persist secret-free durable journal intent (`phase='intent_recorded'`, `commit_certainty='known_uncommitted'`).
        3. Commit `prepared` secret to OS keyring; update journal to `phase='secret_written'`.
        4. Atomically write + fsync + `os.replace` + dir fsync `registry.json`.
        5. Finalize/remove committed journal entry.
        - Definite pre-replace failure: compensates ONLY the brand-new orphan secret version
          (never touches `old_secret_ref`), updates/clears journal accordingly.
        - Ambiguous post-replace failure: NEVER blindly deletes the new secret; records
          `phase='registry_replace_ambiguous'`, `commit_certainty='uncertain'` durably in journal.
        """
        store = self._require_secret_store()
        prepared = prepare_new_secret_fn()
        new_ref = prepared.secret_ref
        nxt = build_next_snapshot_fn(current, new_ref)
        _validate_snapshot_invariants(nxt)

        op_id = f"op_{secrets.token_hex(16)}"
        now = self._clock()
        intent_entry = ReconciliationJournalEntry(
            operation_id=op_id,
            operation_kind=operation_kind,
            expected_revision=current.revision,
            target_revision=nxt.revision,
            instance_id=instance_id,
            account_id=account_id,
            bound_origin=bound_origin,
            bound_endpoint_sha256=bound_endpoint_sha256,
            old_secret_ref=None if old_secret_ref is None else old_secret_ref.to_identity(),
            new_secret_ref=new_ref.to_identity(),
            delete_secret_refs=(),
            phase="intent_recorded",
            commit_certainty="known_uncommitted",
            created_at_utc=now,
            updated_at_utc=now,
            last_error_code=None,
        )
        self._upsert_journal_entry_unlocked(intent_entry)
        self._invoke_optional_hook("after_journal_intent_before_secret_write", intent_entry)

        try:
            store.commit_prepared_secret(prepared)
        except SecretStoreError as sec_exc:
            prepared.discard()
            # Timeouts/runner failures have uncertain keyring write state; definite pre-write failures do not.
            uncertain_backend = sec_exc.code in ("backend_timeout", "backend_runner_error")
            failed_entry = ReconciliationJournalEntry(
                operation_id=op_id,
                operation_kind=operation_kind,
                expected_revision=current.revision,
                target_revision=nxt.revision,
                instance_id=instance_id,
                account_id=account_id,
                bound_origin=bound_origin,
                bound_endpoint_sha256=bound_endpoint_sha256,
                old_secret_ref=intent_entry.old_secret_ref,
                new_secret_ref=intent_entry.new_secret_ref,
                delete_secret_refs=(),
                phase="secret_write_failed",
                commit_certainty="uncertain" if uncertain_backend else "known_uncommitted",
                created_at_utc=now,
                updated_at_utc=self._clock(),
                last_error_code=sec_exc.code,
            )
            if uncertain_backend:
                self._upsert_journal_entry_unlocked(failed_entry)
            else:
                self._remove_journal_entry_unlocked(op_id)
            raise
        except BaseException:
            prepared.discard()
            raise

        self._invoke_optional_hook("after_secret_write_before_journal_update", intent_entry)
        written_entry = ReconciliationJournalEntry(
            operation_id=op_id,
            operation_kind=operation_kind,
            expected_revision=current.revision,
            target_revision=nxt.revision,
            instance_id=instance_id,
            account_id=account_id,
            bound_origin=bound_origin,
            bound_endpoint_sha256=bound_endpoint_sha256,
            old_secret_ref=intent_entry.old_secret_ref,
            new_secret_ref=intent_entry.new_secret_ref,
            delete_secret_refs=(),
            phase="secret_written",
            commit_certainty="known_uncommitted",
            created_at_utc=now,
            updated_at_utc=self._clock(),
            last_error_code=None,
        )
        self._upsert_journal_entry_unlocked(written_entry)

        phase: list[str] = ["before_replace"]
        try:
            self._atomic_commit_unlocked(nxt, pre_replace_sentinel=phase)
            self._invoke_optional_hook("after_registry_sync_before_journal_finalize", written_entry)
            self._remove_journal_entry_unlocked(op_id)
            return new_ref, nxt
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            commit_phase = phase[0] if phase else "before_replace"
            if commit_phase == "before_replace":
                # Registry file was definitely NOT replaced; compensate ONLY the newly created orphan
                try:
                    store.delete_secret_version(
                        new_ref,
                        expected_instance_id=new_ref.instance_id,
                        expected_account_id=new_ref.account_id,
                        expected_origin=new_ref.bound_origin,
                        expected_endpoint_sha256=new_ref.bound_endpoint_sha256,
                    )
                    self._remove_journal_entry_unlocked(op_id)
                    raise RegistryCommitError(
                        "commit_failed_pre_replace_compensated",
                        "Registry commit failed before replace; newly created orphan secret version was safely removed.",
                        commit_outcome="not_committed",
                        orphan_compensated=True,
                        pending_reconciliation=(),
                    ) from None
                except RegistryCommitError:
                    raise
                except SecretStoreError as comp_exc:
                    comp_failed_entry = ReconciliationJournalEntry(
                        operation_id=op_id,
                        operation_kind=operation_kind,
                        expected_revision=current.revision,
                        target_revision=nxt.revision,
                        instance_id=instance_id,
                        account_id=account_id,
                        bound_origin=bound_origin,
                        bound_endpoint_sha256=bound_endpoint_sha256,
                        old_secret_ref=intent_entry.old_secret_ref,
                        new_secret_ref=intent_entry.new_secret_ref,
                        delete_secret_refs=(),
                        phase="compensation_failed",
                        commit_certainty="known_uncommitted",
                        created_at_utc=now,
                        updated_at_utc=self._clock(),
                        last_error_code=comp_exc.code,
                    )
                    self._upsert_journal_entry_unlocked(comp_failed_entry)
                    raise RegistryCommitError(
                        "commit_failed_pre_replace_orphan_uncompensated",
                        "Registry commit failed before replace and orphan secret compensation failed; reconciliation required.",
                        commit_outcome="not_committed",
                        orphan_compensated=False,
                        pending_reconciliation=(
                            PendingSecretReconciliation(
                                secret_ref=new_ref,
                                reason="orphan_secret_compensation_failed",
                                error_code=comp_exc.code,
                                operation_id=op_id,
                            ),
                        ),
                    ) from None
            # Commit outcome is ambiguous (replace happened or indeterminate); NEVER blindly delete new secret!
            err_code = _require_error_code(
                getattr(exc, "code", None) or re.sub(r"[^a-z0-9._-]", "_", type(exc).__name__.lower())[:64] or "commit_error",
                "error_code",
            )
            ambig_entry = ReconciliationJournalEntry(
                operation_id=op_id,
                operation_kind=operation_kind,
                expected_revision=current.revision,
                target_revision=nxt.revision,
                instance_id=instance_id,
                account_id=account_id,
                bound_origin=bound_origin,
                bound_endpoint_sha256=bound_endpoint_sha256,
                old_secret_ref=intent_entry.old_secret_ref,
                new_secret_ref=intent_entry.new_secret_ref,
                delete_secret_refs=(),
                phase="registry_replace_ambiguous",
                commit_certainty="uncertain",
                created_at_utc=now,
                updated_at_utc=self._clock(),
                last_error_code=err_code,
            )
            self._upsert_journal_entry_unlocked(ambig_entry)
            raise RegistryCommitError(
                "commit_outcome_ambiguous",
                "Registry commit failed with ambiguous post-replace durability outcome; secret was NOT blindly deleted.",
                commit_outcome="ambiguous",
                orphan_compensated=False,
                pending_reconciliation=(
                    PendingSecretReconciliation(
                        secret_ref=new_ref,
                        reason="ambiguous_post_replace_commit",
                        error_code=err_code,
                        operation_id=op_id,
                    ),
                ),
            ) from None

    def create_account(
        self,
        *,
        instance_id: str,
        display_label: str,
        raw_secret: str,
        auth_kind: str = AUTH_KIND_BEARER_API_KEY,
        enabled: bool = True,
        is_default_for_instance: bool | None = None,
        expected_revision: int | None = None,
    ) -> tuple[ProviderAccount, RegistrySnapshot]:
        store = self._require_secret_store()
        validate_secret_value(raw_secret)
        _require_printable_text(display_label, "display_label", min_len=1, max_len=MAX_DISPLAY_NAME_CHARS)
        _require_bool(enabled, "enabled")
        if is_default_for_instance is not None:
            _require_bool(is_default_for_instance, "is_default_for_instance")
        if auth_kind not in SUPPORTED_AUTH_KINDS:
            raise RegistryValidationError("unsupported_auth_kind", f"Unsupported auth_kind {auth_kind!r}")

        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            instance = current.get_instance(instance_id)
            if instance is None:
                raise RegistryNotFoundError("instance_not_found", f"Provider instance {instance_id!r} not found.")
            if len(current.accounts) >= MAX_TOTAL_ACCOUNTS:
                raise RegistryLimitError(
                    "total_account_limit_exceeded",
                    f"Total account limit ({MAX_TOTAL_ACCOUNTS}) reached.",
                )
            existing_for_inst = current.accounts_for_instance(instance_id)
            if len(existing_for_inst) >= MAX_ACCOUNTS_PER_INSTANCE:
                raise RegistryLimitError(
                    "accounts_per_instance_limit_exceeded",
                    f"Per-instance account limit ({MAX_ACCOUNTS_PER_INSTANCE}) reached.",
                )

            account_id = f"acct_{secrets.token_hex(16)}"
            make_default = (len(existing_for_inst) == 0) if is_default_for_instance is None else is_default_for_instance
            now = self._clock()
            binding = instance.approved_endpoint_binding
            created_account_holder: list[ProviderAccount] = []

            def _prepare_secret() -> PreparedSecretWrite:
                return store.prepare_secret_create(
                    instance_id=instance.instance_id,
                    account_id=account_id,
                    bound_origin=instance.canonical_origin,
                    bound_endpoint=binding,
                    raw_secret=raw_secret,
                )

            def _build_next(cur: RegistrySnapshot, sec_ref: SecretRef) -> RegistrySnapshot:
                acct = ProviderAccount(
                    account_id=account_id,
                    instance_id=instance.instance_id,
                    display_label=display_label,
                    auth_kind=auth_kind,
                    bound_origin=instance.canonical_origin,
                    bound_endpoint=binding,
                    binding_state="bound",
                    secret_ref=sec_ref,
                    retained_secret_refs=(),
                    enabled=enabled,
                    is_default_for_instance=make_default,
                    health_status=AccountHealthStatus(),
                    catalog_refresh_state=CatalogRefreshState(),
                    created_at_utc=now,
                    updated_at_utc=now,
                )
                created_account_holder[:] = [acct]
                updated_accounts: list[ProviderAccount] = []
                for existing_acct in cur.accounts:
                    if make_default and existing_acct.instance_id == instance_id and existing_acct.is_default_for_instance:
                        updated_accounts.append(
                            ProviderAccount(
                                account_id=existing_acct.account_id,
                                instance_id=existing_acct.instance_id,
                                display_label=existing_acct.display_label,
                                auth_kind=existing_acct.auth_kind,
                                bound_origin=existing_acct.bound_origin,
                                bound_endpoint=existing_acct.bound_endpoint,
                                binding_state=existing_acct.binding_state,
                                secret_ref=existing_acct.secret_ref,
                                retained_secret_refs=existing_acct.retained_secret_refs,
                                enabled=existing_acct.enabled,
                                is_default_for_instance=False,
                                health_status=existing_acct.health_status,
                                catalog_refresh_state=existing_acct.catalog_refresh_state,
                                created_at_utc=existing_acct.created_at_utc,
                                updated_at_utc=now,
                            )
                        )
                    else:
                        updated_accounts.append(existing_acct)
                updated_accounts.append(acct)
                return self._next_snapshot(cur, accounts=tuple(updated_accounts))

            _, nxt = self._coordinated_secret_commit(
                operation_kind="create_account",
                instance_id=instance.instance_id,
                account_id=account_id,
                bound_origin=instance.canonical_origin,
                bound_endpoint_sha256=binding.binding_sha256(),
                old_secret_ref=None,
                prepare_new_secret_fn=_prepare_secret,
                build_next_snapshot_fn=_build_next,
                current=current,
            )
            return created_account_holder[0], nxt

    def update_account_metadata(
        self,
        account_id: str,
        *,
        display_label: str | None = None,
        enabled: bool | None = None,
        is_default_for_instance: bool | None = None,
        health_status: AccountHealthStatus | None = None,
        expected_revision: int | None = None,
    ) -> tuple[ProviderAccount, RegistrySnapshot]:
        """Update non-secret account fields without changing `account_id` or deleting any secret version."""
        if enabled is not None:
            _require_bool(enabled, "enabled")
        if is_default_for_instance is not None:
            _require_bool(is_default_for_instance, "is_default_for_instance")
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            existing = current.get_account(account_id)
            if existing is None:
                raise RegistryNotFoundError("account_not_found", f"Account {account_id!r} not found.")

            now = self._clock()
            new_default = existing.is_default_for_instance if is_default_for_instance is None else is_default_for_instance
            updated = ProviderAccount(
                account_id=existing.account_id,
                instance_id=existing.instance_id,
                display_label=existing.display_label if display_label is None else display_label,
                auth_kind=existing.auth_kind,
                bound_origin=existing.bound_origin,
                bound_endpoint=existing.bound_endpoint,
                binding_state=existing.binding_state,
                secret_ref=existing.secret_ref,
                retained_secret_refs=existing.retained_secret_refs,
                enabled=existing.enabled if enabled is None else enabled,
                is_default_for_instance=new_default,
                health_status=existing.health_status if health_status is None else health_status,
                catalog_refresh_state=existing.catalog_refresh_state,
                created_at_utc=existing.created_at_utc,
                updated_at_utc=now,
            )
            new_accounts: list[ProviderAccount] = []
            for acct in current.accounts:
                if acct.account_id == account_id:
                    new_accounts.append(updated)
                elif new_default and acct.instance_id == existing.instance_id and acct.is_default_for_instance:
                    new_accounts.append(
                        ProviderAccount(
                            account_id=acct.account_id,
                            instance_id=acct.instance_id,
                            display_label=acct.display_label,
                            auth_kind=acct.auth_kind,
                            bound_origin=acct.bound_origin,
                            bound_endpoint=acct.bound_endpoint,
                            binding_state=acct.binding_state,
                            secret_ref=acct.secret_ref,
                            retained_secret_refs=acct.retained_secret_refs,
                            enabled=acct.enabled,
                            is_default_for_instance=False,
                            health_status=acct.health_status,
                            catalog_refresh_state=acct.catalog_refresh_state,
                            created_at_utc=acct.created_at_utc,
                            updated_at_utc=now,
                        )
                    )
                else:
                    new_accounts.append(acct)

            nxt = self._next_snapshot(current, accounts=tuple(new_accounts))
            self._atomic_commit_unlocked(nxt)
            return updated, nxt

    def rotate_account_secret(
        self,
        account_id: str,
        *,
        new_raw_secret: str,
        allow_origin_rebind: bool = False,
        allow_endpoint_rebind: bool = False,
        enable_after_rebind: bool = False,
        expected_revision: int | None = None,
    ) -> tuple[ProviderAccount, RegistrySnapshot]:
        """Rotate an account's API key to a new immutable version (`version + 1`).

        - NEVER deletes the previous secret version automatically (previous ref moves to
          `retained_secret_refs` so active/retained Phase 1C runs remain resolvable).
        - If the instance's `canonical_origin` or approved endpoint tuple changed (or
          upgrading a legacy Phase 1A account lacking `bound_endpoint`), requires explicit
          `allow_origin_rebind=True` or `allow_endpoint_rebind=True`.
        """
        store = self._require_secret_store()
        validate_secret_value(new_raw_secret)
        _require_bool(allow_origin_rebind, "allow_origin_rebind")
        _require_bool(allow_endpoint_rebind, "allow_endpoint_rebind")
        _require_bool(enable_after_rebind, "enable_after_rebind")
        rebind_authorized = bool(allow_origin_rebind or allow_endpoint_rebind)

        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            existing = current.get_account(account_id)
            if existing is None:
                raise RegistryNotFoundError("account_not_found", f"Account {account_id!r} not found.")
            instance = current.get_instance(existing.instance_id)
            if instance is None:
                raise RegistryCorruptError("dangling_account_instance", "Account's provider instance is missing.")

            binding = instance.approved_endpoint_binding
            origin_differs = existing.bound_origin != instance.canonical_origin
            endpoint_differs = (
                existing.bound_endpoint != binding
                or existing.secret_ref.bound_endpoint_sha256 != binding.binding_sha256()
            )
            if origin_differs and not rebind_authorized:
                raise RegistryConflictError(
                    "origin_rebind_not_authorized",
                    "Account bound_origin differs from instance canonical_origin; pass allow_origin_rebind=True explicitly.",
                )
            if endpoint_differs and not rebind_authorized:
                raise RegistryConflictError(
                    "endpoint_rebind_not_authorized",
                    "Account approved endpoint binding differs from instance endpoint tuple; pass allow_endpoint_rebind=True explicitly.",
                )
            if len(existing.retained_secret_refs) >= MAX_RETAINED_SECRET_VERSIONS_PER_ACCOUNT:
                raise RegistryLimitError(
                    "retained_secret_version_limit_exceeded",
                    f"Account already has {MAX_RETAINED_SECRET_VERSIONS_PER_ACCOUNT} retained secret versions; purge unreferenced versions first.",
                )

            now = self._clock()
            updated_holder: list[ProviderAccount] = []

            def _prepare_rotate() -> PreparedSecretWrite:
                return store.prepare_secret_rotate(
                    previous_ref=existing.secret_ref,
                    expected_instance_id=instance.instance_id,
                    expected_account_id=existing.account_id,
                    bound_origin=instance.canonical_origin,
                    bound_endpoint=binding,
                    new_raw_secret=new_raw_secret,
                    allow_origin_rebind=allow_origin_rebind,
                    allow_endpoint_rebind=allow_endpoint_rebind,
                )

            def _build_next(cur: RegistrySnapshot, new_ref: SecretRef) -> RegistrySnapshot:
                new_enabled = True if (rebind_authorized and enable_after_rebind) else existing.enabled
                updated = ProviderAccount(
                    account_id=existing.account_id,
                    instance_id=existing.instance_id,
                    display_label=existing.display_label,
                    auth_kind=existing.auth_kind,
                    bound_origin=instance.canonical_origin,
                    bound_endpoint=binding,
                    binding_state="bound",
                    secret_ref=new_ref,
                    retained_secret_refs=(*existing.retained_secret_refs, existing.secret_ref),
                    enabled=new_enabled,
                    is_default_for_instance=existing.is_default_for_instance,
                    health_status=AccountHealthStatus(
                        state="untested",
                        last_checked_at_utc=None,
                        last_error_code=None,
                        cooldown_until_utc=None,
                    ),
                    catalog_refresh_state=existing.catalog_refresh_state,
                    created_at_utc=existing.created_at_utc,
                    updated_at_utc=now,
                )
                updated_holder[:] = [updated]
                new_accounts = tuple(updated if a.account_id == account_id else a for a in cur.accounts)
                return self._next_snapshot(cur, accounts=new_accounts)

            _, nxt = self._coordinated_secret_commit(
                operation_kind="rotate_account_secret",
                instance_id=instance.instance_id,
                account_id=existing.account_id,
                bound_origin=instance.canonical_origin,
                bound_endpoint_sha256=binding.binding_sha256(),
                old_secret_ref=existing.secret_ref,
                prepare_new_secret_fn=_prepare_rotate,
                build_next_snapshot_fn=_build_next,
                current=current,
            )
            return updated_holder[0], nxt

    def delete_account(
        self,
        account_id: str,
        *,
        purge_secrets: bool = False,
        expected_revision: int | None = None,
    ) -> tuple[CleanupOutcome, RegistrySnapshot]:
        """Delete an account and its account-scoped catalog entries.

        - Blocked if `reference_guard` reports active/retained run usage.
        - Does NOT destructively delete OS keyring secrets unless `purge_secrets=True` AND
          an authoritative `reference_guard` confirms `verified=True, in_use=False`.
        - Holds `registry.lock` across reference verification, registry commit, and secret cleanup
          to prevent cross-process new-run pin races (GATE-1C-03).
        """
        from contextlib import nullcontext
        scope_fn = getattr(self._reference_guard, "deleting_scope", None)
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            existing = current.get_account(account_id)
            if existing is None:
                raise RegistryNotFoundError("account_not_found", f"Account {account_id!r} not found.")

            acct_check = self._reference_guard.is_account_in_use(existing.instance_id, account_id)
            if acct_check.in_use:
                raise RegistryActiveReferenceError(
                    "account_in_use_by_run",
                    "Cannot delete account while referenced by an active or retained run.",
                    active_run_ids=acct_check.active_run_ids,
                    retained_run_ids=acct_check.retained_run_ids,
                )

            all_refs = existing.all_secret_refs()
            if purge_secrets and all_refs:
                self._require_secret_store()
                if not acct_check.verified:
                    raise RegistryActiveReferenceError(
                        "unverified_reference_guard",
                        "Destructive secret cleanup requires an authoritative verified reference guard.",
                    )
                with (scope_fn(instance_id=existing.instance_id, account_id=account_id) if callable(scope_fn) else nullcontext()):
                    for ref in all_refs:
                        ver_check = self._reference_guard.is_secret_version_in_use(ref.secret_id, ref.version)
                        if not ver_check.verified or ver_check.in_use:
                            raise RegistryActiveReferenceError(
                                "secret_version_in_use_or_unverified",
                                "Cannot purge secret version without verified non-use check.",
                                active_run_ids=ver_check.active_run_ids,
                                retained_run_ids=ver_check.retained_run_ids,
                            )

            nxt = self._next_snapshot(
                current,
                accounts=tuple(a for a in current.accounts if a.account_id != account_id),
                catalog=tuple(c for c in current.catalog if c.account_id != account_id),
            )
            self._atomic_commit_unlocked(nxt)
            cleanup_op_id: str | None = None
            if purge_secrets and all_refs:
                cleanup_op_id = self._record_pending_delete_journal_unlocked(
                    operation_kind="delete_secret_cleanup",
                    expected_revision=current.revision,
                    target_revision=nxt.revision,
                    instance_id=existing.instance_id,
                    account_id=existing.account_id,
                    bound_origin=existing.bound_origin,
                    bound_endpoint_sha256=existing.secret_ref.bound_endpoint_sha256,
                    refs=all_refs,
                )
            outcome = self._execute_post_delete_cleanup_unlocked(
                all_refs,
                purge_secrets=purge_secrets,
                cleanup_op_id=cleanup_op_id,
            )
        return outcome, nxt

    def purge_retained_secret_version(
        self,
        account_id: str,
        *,
        secret_id: str,
        version: int,
        expected_revision: int | None = None,
    ) -> tuple[CleanupOutcome, RegistrySnapshot]:
        """Explicitly purge ONE retained (non-active) secret version after authoritative reference check.

        Holds `registry.lock` across reference verification, registry commit, and secret deletion
        to prevent cross-process concurrent run pinning races (GATE-1C-03).
        """
        store = self._require_secret_store()
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            existing = current.get_account(account_id)
            if existing is None:
                raise RegistryNotFoundError("account_not_found", f"Account {account_id!r} not found.")
            if existing.secret_ref.secret_id == secret_id and existing.secret_ref.version == version:
                raise RegistryConflictError("cannot_purge_active_secret_version", "Cannot purge active secret version.")
            target_ref = next(
                (r for r in existing.retained_secret_refs if r.secret_id == secret_id and r.version == version),
                None,
            )
            if target_ref is None:
                raise RegistryNotFoundError("retained_secret_not_found", "Retained secret version not found on account.")

            ver_check = self._reference_guard.is_secret_version_in_use(secret_id, version)
            if not ver_check.verified or ver_check.in_use:
                raise RegistryActiveReferenceError(
                    "secret_version_in_use_or_unverified",
                    "Cannot purge retained secret version while referenced or without verified reference guard.",
                    active_run_ids=ver_check.active_run_ids,
                    retained_run_ids=ver_check.retained_run_ids,
                )

            now = self._clock()
            updated = ProviderAccount(
                account_id=existing.account_id,
                instance_id=existing.instance_id,
                display_label=existing.display_label,
                auth_kind=existing.auth_kind,
                bound_origin=existing.bound_origin,
                bound_endpoint=existing.bound_endpoint,
                binding_state=existing.binding_state,
                secret_ref=existing.secret_ref,
                retained_secret_refs=tuple(
                    r for r in existing.retained_secret_refs if not (r.secret_id == secret_id and r.version == version)
                ),
                enabled=existing.enabled,
                is_default_for_instance=existing.is_default_for_instance,
                health_status=existing.health_status,
                catalog_refresh_state=existing.catalog_refresh_state,
                created_at_utc=existing.created_at_utc,
                updated_at_utc=now,
            )
            nxt = self._next_snapshot(
                current,
                accounts=tuple(updated if a.account_id == account_id else a for a in current.accounts),
            )
            self._atomic_commit_unlocked(nxt)
            cleanup_op_id = self._record_pending_delete_journal_unlocked(
                operation_kind="purge_retained_secret",
                expected_revision=current.revision,
                target_revision=nxt.revision,
                instance_id=target_ref.instance_id,
                account_id=target_ref.account_id,
                bound_origin=target_ref.bound_origin,
                bound_endpoint_sha256=target_ref.bound_endpoint_sha256,
                refs=(target_ref,),
            )

            # Delete ONLY this exact bound version from SecretStore while still holding registry.lock
            try:
                store.delete_secret_version(
                    target_ref,
                    expected_instance_id=target_ref.instance_id,
                    expected_account_id=target_ref.account_id,
                    expected_origin=target_ref.bound_origin,
                    expected_endpoint_sha256=target_ref.bound_endpoint_sha256,
                )
                self._remove_journal_entry_unlocked(cleanup_op_id)
                return CleanupOutcome(status="purged", purged_refs=(target_ref,)), nxt
            except SecretStoreError as exc:
                self._mark_delete_journal_failed_unlocked(
                    cleanup_op_id,
                    remaining_refs=(target_ref,),
                    error_code=exc.code,
                )
                return (
                    CleanupOutcome(
                        status="cleanup_failed_reconciliation_required",
                        pending_reconciliation=(
                            PendingSecretReconciliation(
                                secret_ref=target_ref,
                                reason="secret_delete_failed_after_registry_commit",
                                error_code=exc.code,
                                operation_id=cleanup_op_id,
                            ),
                        ),
                    ),
                    nxt,
                )

    def _record_pending_delete_journal_unlocked(
        self,
        *,
        operation_kind: str,
        expected_revision: int,
        target_revision: int,
        instance_id: str,
        account_id: str | None,
        bound_origin: str | None,
        bound_endpoint_sha256: str | None,
        refs: tuple[SecretRef, ...],
    ) -> str:
        op_id = f"op_{secrets.token_hex(16)}"
        now = self._clock()
        entry = ReconciliationJournalEntry(
            operation_id=op_id,
            operation_kind=operation_kind,
            expected_revision=expected_revision,
            target_revision=target_revision,
            instance_id=instance_id,
            account_id=account_id,
            bound_origin=bound_origin,
            bound_endpoint_sha256=bound_endpoint_sha256,
            old_secret_ref=None,
            new_secret_ref=None,
            delete_secret_refs=tuple(r.to_identity() for r in refs),
            phase="pending_secret_delete",
            commit_certainty="confirmed_committed",
            created_at_utc=now,
            updated_at_utc=now,
            last_error_code=None,
        )
        self._upsert_journal_entry_unlocked(entry)
        return op_id

    def _mark_delete_journal_failed_unlocked(
        self,
        operation_id: str,
        *,
        remaining_refs: tuple[SecretRef, ...],
        error_code: str,
    ) -> None:
        existing, _ = self._read_journal_unlocked()
        target = next((e for e in existing if e.operation_id == operation_id), None)
        if target is None:
            return
        updated = ReconciliationJournalEntry(
            operation_id=target.operation_id,
            operation_kind=target.operation_kind,
            expected_revision=target.expected_revision,
            target_revision=target.target_revision,
            instance_id=target.instance_id,
            account_id=target.account_id,
            bound_origin=target.bound_origin,
            bound_endpoint_sha256=target.bound_endpoint_sha256,
            old_secret_ref=None,
            new_secret_ref=None,
            delete_secret_refs=tuple(r.to_identity() for r in remaining_refs),
            phase="cleanup_failed",
            commit_certainty=target.commit_certainty,
            created_at_utc=target.created_at_utc,
            updated_at_utc=self._clock(),
            last_error_code=error_code,
        )
        self._upsert_journal_entry_unlocked(updated)

    def _mark_delete_journal_failed(
        self,
        operation_id: str,
        *,
        remaining_refs: tuple[SecretRef, ...],
        error_code: str,
    ) -> None:
        with self._locked():
            self._mark_delete_journal_failed_unlocked(
                operation_id,
                remaining_refs=remaining_refs,
                error_code=error_code,
            )

    def _execute_post_delete_cleanup_unlocked(
        self,
        refs: tuple[SecretRef, ...],
        *,
        purge_secrets: bool,
        cleanup_op_id: str | None = None,
    ) -> CleanupOutcome:
        if not refs:
            return CleanupOutcome(status="purged")
        if not purge_secrets:
            return CleanupOutcome(status="deferred_by_caller", deferred_refs=refs)
        store = self._require_secret_store()
        purged: list[SecretRef] = []
        pending: list[PendingSecretReconciliation] = []
        remaining_refs: list[SecretRef] = []
        last_error_code: str | None = None
        for ref in refs:
            try:
                store.delete_secret_version(
                    ref,
                    expected_instance_id=ref.instance_id,
                    expected_account_id=ref.account_id,
                    expected_origin=ref.bound_origin,
                    expected_endpoint_sha256=ref.bound_endpoint_sha256,
                )
                purged.append(ref)
            except SecretStoreError as exc:
                last_error_code = exc.code
                remaining_refs.append(ref)
                pending.append(
                    PendingSecretReconciliation(
                        secret_ref=ref,
                        reason="post_delete_secret_cleanup_failed",
                        error_code=exc.code,
                        operation_id=cleanup_op_id,
                    )
                )
        if pending:
            if cleanup_op_id is not None and last_error_code is not None:
                self._mark_delete_journal_failed_unlocked(
                    cleanup_op_id,
                    remaining_refs=tuple(remaining_refs),
                    error_code=last_error_code,
                )
            return CleanupOutcome(
                status="cleanup_failed_reconciliation_required",
                purged_refs=tuple(purged),
                pending_reconciliation=tuple(pending),
            )
        if cleanup_op_id is not None:
            self._remove_journal_entry_unlocked(cleanup_op_id)
        return CleanupOutcome(status="purged", purged_refs=tuple(purged))

    def _execute_post_delete_cleanup(
        self,
        refs: tuple[SecretRef, ...],
        *,
        purge_secrets: bool,
        cleanup_op_id: str | None = None,
    ) -> CleanupOutcome:
        with self._locked():
            return self._execute_post_delete_cleanup_unlocked(
                refs,
                purge_secrets=purge_secrets,
                cleanup_op_id=cleanup_op_id,
            )

    def resolve_account_secret(
        self,
        *,
        instance_id: str,
        account_id: str,
        expected_origin: str | None = None,
        expected_endpoint: ApprovedEndpointBinding | None = None,
        snapshot: RegistrySnapshot | None = None,
    ) -> SecretLease:
        """Resolve an active account's secret ONLY after strict instance/account/endpoint-tuple verification."""
        store = self._require_secret_store()
        snap = snapshot if snapshot is not None else self.load_snapshot()
        instance = snap.get_instance(instance_id)
        if instance is None:
            raise RegistryNotFoundError("instance_not_found", f"Provider instance {instance_id!r} not found.")
        account = snap.get_account(account_id)
        if account is None or account.instance_id != instance.instance_id:
            raise SecretBindingMismatchError(
                "account_instance_mismatch",
                "Account does not belong to the requested provider instance.",
            )
        if account.binding_state != "bound" or account.bound_origin != instance.canonical_origin:
            raise SecretBindingMismatchError(
                "account_origin_rebind_required",
                "Account credential is not bound to the instance's current origin; explicit rebind required.",
            )
        inst_binding = instance.approved_endpoint_binding
        if account.bound_endpoint is None or account.secret_ref.bound_endpoint_sha256 is None:
            raise SecretBindingMismatchError(
                "account_endpoint_binding_rebind_required",
                "Legacy account credential lacks full approved endpoint tuple binding; explicit rebind required.",
            )
        if (
            account.bound_endpoint != inst_binding
            or account.secret_ref.bound_endpoint_sha256 != inst_binding.binding_sha256()
        ):
            raise SecretBindingMismatchError(
                "account_endpoint_binding_mismatch",
                "Account credential binding does not match instance approved endpoint tuple; explicit rebind required.",
            )
        target_origin = instance.canonical_origin if expected_origin is None else expected_origin
        if target_origin != instance.canonical_origin:
            raise SecretBindingMismatchError(
                "origin_mismatch",
                "Requested origin does not match provider instance canonical_origin.",
            )
        target_endpoint = inst_binding if expected_endpoint is None else expected_endpoint
        if target_endpoint != inst_binding:
            raise SecretBindingMismatchError(
                "endpoint_binding_mismatch",
                "Requested approved endpoint binding does not match provider instance endpoint tuple.",
            )
        return store.lookup_secret(
            account.secret_ref,
            expected_instance_id=instance.instance_id,
            expected_account_id=account.account_id,
            expected_origin=target_origin,
            expected_endpoint=target_endpoint,
            expected_version=account.secret_ref.version,
        )

    def resolve_pinned_secret_version(
        self,
        *,
        instance_id: str,
        account_id: str,
        secret_id: str,
        version: int,
        pinned_origin: str,
        pinned_endpoint: ApprovedEndpointBinding | None = None,
        pinned_endpoint_sha256: str | None = None,
        snapshot: RegistrySnapshot | None = None,
    ) -> SecretLease:
        """Phase 1C contract: resolve a specific pinned secret version (active or retained) for its exact endpoint."""
        store = self._require_secret_store()
        snap = snapshot if snapshot is not None else self.load_snapshot()
        account = snap.get_account(account_id)
        if account is None or account.instance_id != instance_id:
            raise SecretBindingMismatchError(
                "account_instance_mismatch",
                "Pinned account does not belong to the requested provider instance.",
            )
        ref = account.find_secret_ref(secret_id=secret_id, version=version)
        if ref is None:
            raise RegistryNotFoundError(
                "pinned_secret_ref_not_found",
                "Requested pinned secret version is not present on this account.",
            )
        return store.lookup_secret(
            ref,
            expected_instance_id=instance_id,
            expected_account_id=account_id,
            expected_origin=pinned_origin,
            expected_endpoint=pinned_endpoint,
            expected_endpoint_sha256=pinned_endpoint_sha256,
            expected_version=version,
        )

    # -----------------------------------------------------------------------
    # Model Catalog CRUD & Offline Discovery Merge Contract (for Phase 1B)
    # -----------------------------------------------------------------------

    def add_manual_model(
        self,
        *,
        instance_id: str,
        account_id: str,
        raw_model_id: str,
        display_name: str | None = None,
        enabled_for_roles: bool = False,
        capabilities: ModelCapabilities | None = None,
        policy_limits: ModelPolicyLimits | None = None,
        pricing: ModelPricing | None = None,
        expected_revision: int | None = None,
    ) -> tuple[ModelCatalogEntry, RegistrySnapshot]:
        """Add an exact case-sensitive manual model ID for a specific `(instance_id, account_id)`."""
        exact_id = _require_raw_model_id(raw_model_id)
        eff_name = exact_id[:MAX_MODEL_DISPLAY_NAME_CHARS] if display_name is None else display_name
        caps = capabilities if capabilities is not None else ModelCapabilities()
        pol = policy_limits if policy_limits is not None else ModelPolicyLimits()
        prc = pricing if pricing is not None else ModelPricing()

        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            acct = current.get_account(account_id)
            if acct is None or acct.instance_id != instance_id:
                raise RegistryNotFoundError("account_not_found", "Account not found under specified provider instance.")
            if any(e.composite_key == (instance_id, account_id, exact_id) for e in current.catalog):
                raise RegistryConflictError(
                    "duplicate_catalog_model",
                    f"Model {exact_id!r} already exists for this instance and account.",
                )
            now = self._clock()
            entry = ModelCatalogEntry(
                catalog_entry_id=f"cat_{secrets.token_hex(16)}",
                instance_id=instance_id,
                account_id=account_id,
                raw_model_id=exact_id,
                display_name=eff_name,
                discovery_source="manual_exact_id",
                availability_state="manual_unverified",
                discovery_generation=0,
                manual_override=True,
                enabled_for_roles=enabled_for_roles,
                capabilities=caps,
                policy_limits=pol,
                pricing=prc,
                first_observed_at_utc=now,
                last_observed_at_utc=None,
            )
            nxt = self._next_snapshot(current, catalog=(*current.catalog, entry))
            self._atomic_commit_unlocked(nxt)
            return entry, nxt

    def update_catalog_entry(
        self,
        catalog_entry_id: str,
        *,
        display_name: str | None = None,
        enabled_for_roles: bool | None = None,
        availability_state: str | None = None,
        capabilities: ModelCapabilities | None = None,
        policy_limits: ModelPolicyLimits | None = None,
        pricing: ModelPricing | None = None,
        manual_override: bool | None = None,
        expected_revision: int | None = None,
    ) -> tuple[ModelCatalogEntry, RegistrySnapshot]:
        """Update display name, role enablement, or explicit user capability/pricing declarations."""
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            existing = current.get_catalog_entry(catalog_entry_id)
            if existing is None:
                raise RegistryNotFoundError("catalog_entry_not_found", f"Catalog entry {catalog_entry_id!r} not found.")

            new_override = existing.manual_override
            if manual_override is not None:
                new_override = manual_override
            elif capabilities is not None or policy_limits is not None or pricing is not None or display_name is not None:
                new_override = True

            new_caps = existing.capabilities if capabilities is None else capabilities
            new_policy = existing.policy_limits if policy_limits is None else policy_limits
            if capabilities is None and policy_limits is None:
                next_compat = existing.policy_compatibility_state
            else:
                next_compat = "compatible"

            updated = ModelCatalogEntry(
                catalog_entry_id=existing.catalog_entry_id,
                instance_id=existing.instance_id,
                account_id=existing.account_id,
                raw_model_id=existing.raw_model_id,
                display_name=existing.display_name if display_name is None else display_name,
                discovery_source=existing.discovery_source,
                availability_state=existing.availability_state if availability_state is None else availability_state,
                discovery_generation=existing.discovery_generation,
                manual_override=new_override,
                enabled_for_roles=existing.enabled_for_roles if enabled_for_roles is None else enabled_for_roles,
                capabilities=new_caps,
                policy_limits=new_policy,
                pricing=existing.pricing if pricing is None else pricing,
                first_observed_at_utc=existing.first_observed_at_utc,
                last_observed_at_utc=existing.last_observed_at_utc,
                policy_compatibility_state=next_compat,
            )
            nxt = self._next_snapshot(
                current,
                catalog=tuple(updated if e.catalog_entry_id == catalog_entry_id else e for e in current.catalog),
            )
            self._atomic_commit_unlocked(nxt)
            return updated, nxt

    def delete_catalog_entry(
        self,
        catalog_entry_id: str,
        *,
        expected_revision: int | None = None,
    ) -> RegistrySnapshot:
        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            if current.get_catalog_entry(catalog_entry_id) is None:
                raise RegistryNotFoundError("catalog_entry_not_found", f"Catalog entry {catalog_entry_id!r} not found.")
            nxt = self._next_snapshot(
                current,
                catalog=tuple(e for e in current.catalog if e.catalog_entry_id != catalog_entry_id),
            )
            self._atomic_commit_unlocked(nxt)
            return nxt

    def apply_discovery_snapshot(
        self,
        *,
        instance_id: str,
        account_id: str,
        observations: Sequence[DiscoveredModelObservation],
        observed_at_utc: str | None = None,
        catalog_complete: bool = True,
        expected_revision: int | None = None,
        check: Callable[[], None] | None = None,
    ) -> RegistrySnapshot:
        """Offline merge contract for Phase 1B `GET /models` discovery results (scoped to one account).

        Invariants:
        - Preserves exact case-sensitive `raw_model_id` (NEVER truncated or case-folded).
        - Sanitizes & bounds remote `display_name` safely to `MAX_MODEL_DISPLAY_NAME_CHARS`.
        - Never auto-populates fake 16384/1024 capacities or 0 pricing when omitted by remote.
        - Preserves `user_declared` / `probe_verified` capabilities, `manual_override`, and user
          `policy_limits` across refreshes: if remote lowers a capability limit below an existing
          policy limit, does NOT fail the entire catalog batch or silently mutate user policy;
          stores the lowered remote limit + `policy_compatibility_state='policy_exceeds_remote_capacity'`
          so production admission fails closed.
        - When `catalog_complete=True`, marks previously discovered models absent from `observations`
          as `missing_from_remote` without deleting or auto-replacing them. When `catalog_complete=False`
          (e.g. unsupported/truncated pagination), preserves existing models without marking them missing.
        - Leaves `manual_exact_id` entries untouched by remote absence.
        """
        _require_bool(catalog_complete, "catalog_complete")
        ts = self._clock() if observed_at_utc is None else observed_at_utc
        _require_iso_utc(ts, "observed_at_utc")
        assert ts is not None

        deduped: dict[str, DiscoveredModelObservation] = {}
        for obs in observations:
            if not isinstance(obs, DiscoveredModelObservation):
                raise RegistryValidationError("invalid_observation", "Expected DiscoveredModelObservation")
            exact_id = _require_raw_model_id(obs.raw_model_id)
            if exact_id not in deduped:
                deduped[exact_id] = obs

        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            acct = current.get_account(account_id)
            if acct is None or acct.instance_id != instance_id:
                raise RegistryNotFoundError("account_not_found", "Account not found under specified provider instance.")

            new_gen = acct.catalog_refresh_state.last_generation + 1
            updated_acct = ProviderAccount(
                account_id=acct.account_id,
                instance_id=acct.instance_id,
                display_label=acct.display_label,
                auth_kind=acct.auth_kind,
                bound_origin=acct.bound_origin,
                bound_endpoint=acct.bound_endpoint,
                binding_state=acct.binding_state,
                secret_ref=acct.secret_ref,
                retained_secret_refs=acct.retained_secret_refs,
                enabled=acct.enabled,
                is_default_for_instance=acct.is_default_for_instance,
                health_status=acct.health_status,
                catalog_refresh_state=CatalogRefreshState(
                    last_attempt_at_utc=ts,
                    last_success_at_utc=ts,
                    last_generation=new_gen,
                    last_error_code=None,
                    last_catalog_complete=catalog_complete,
                ),
                created_at_utc=acct.created_at_utc,
                updated_at_utc=ts,
            )

            existing_for_acct = {
                e.raw_model_id: e for e in current.catalog if e.instance_id == instance_id and e.account_id == account_id
            }
            new_catalog: list[ModelCatalogEntry] = []

            for entry in current.catalog:
                if entry.instance_id != instance_id or entry.account_id != account_id:
                    new_catalog.append(entry)
                    continue
                obs = deduped.get(entry.raw_model_id)
                if obs is not None:
                    merged_caps = _merge_remote_capabilities(entry.capabilities, obs)
                    merged_pricing = _merge_remote_pricing(entry.pricing, obs)
                    next_avail = entry.availability_state
                    if next_avail in ("missing_from_remote", "manual_unverified"):
                        next_avail = "discovered_live"
                    next_compat = _compute_policy_compatibility_state(merged_caps, entry.policy_limits)
                    safe_display_name = (
                        entry.display_name
                        if entry.manual_override or not obs.display_name
                        else _sanitize_remote_display_name(obs.display_name, fallback_raw_model_id=entry.raw_model_id)
                    )
                    new_catalog.append(
                        ModelCatalogEntry(
                            catalog_entry_id=entry.catalog_entry_id,
                            instance_id=entry.instance_id,
                            account_id=entry.account_id,
                            raw_model_id=entry.raw_model_id,
                            display_name=safe_display_name,
                            discovery_source=entry.discovery_source,
                            availability_state=next_avail,
                            discovery_generation=new_gen,
                            manual_override=entry.manual_override,
                            enabled_for_roles=entry.enabled_for_roles,
                            capabilities=merged_caps,
                            policy_limits=entry.policy_limits,
                            pricing=merged_pricing,
                            first_observed_at_utc=entry.first_observed_at_utc,
                            last_observed_at_utc=ts,
                            policy_compatibility_state=next_compat,
                        )
                    )
                else:
                    # Absent from remote refresh: NEVER auto-delete or auto-replace!
                    # Only mark missing_from_remote when the remote catalog snapshot was complete.
                    next_avail = entry.availability_state
                    if (
                        catalog_complete
                        and entry.discovery_source == "remote_models_endpoint"
                        and next_avail not in ("disabled_by_user", "missing_from_remote")
                    ):
                        next_avail = "missing_from_remote"
                    new_catalog.append(
                        ModelCatalogEntry(
                            catalog_entry_id=entry.catalog_entry_id,
                            instance_id=entry.instance_id,
                            account_id=entry.account_id,
                            raw_model_id=entry.raw_model_id,
                            display_name=entry.display_name,
                            discovery_source=entry.discovery_source,
                            availability_state=next_avail,
                            discovery_generation=entry.discovery_generation,
                            manual_override=entry.manual_override,
                            enabled_for_roles=entry.enabled_for_roles,
                            capabilities=entry.capabilities,
                            policy_limits=entry.policy_limits,
                            pricing=entry.pricing,
                            first_observed_at_utc=entry.first_observed_at_utc,
                            last_observed_at_utc=entry.last_observed_at_utc,
                            policy_compatibility_state=entry.policy_compatibility_state,
                        )
                    )

            for raw_id, obs in deduped.items():
                if raw_id in existing_for_acct:
                    continue
                caps = _merge_remote_capabilities(ModelCapabilities(), obs)
                prc = _merge_remote_pricing(ModelPricing(), obs)
                safe_display_name = _sanitize_remote_display_name(obs.display_name, fallback_raw_model_id=raw_id)
                new_catalog.append(
                    ModelCatalogEntry(
                        catalog_entry_id=f"cat_{secrets.token_hex(16)}",
                        instance_id=instance_id,
                        account_id=account_id,
                        raw_model_id=raw_id,
                        display_name=safe_display_name,
                        discovery_source="remote_models_endpoint",
                        availability_state="discovered_live",
                        discovery_generation=new_gen,
                        manual_override=False,
                        enabled_for_roles=False,
                        capabilities=caps,
                        policy_limits=ModelPolicyLimits(),
                        pricing=prc,
                        first_observed_at_utc=ts,
                        last_observed_at_utc=ts,
                    )
                )

            nxt = self._next_snapshot(
                current,
                accounts=tuple(updated_acct if a.account_id == account_id else a for a in current.accounts),
                catalog=tuple(new_catalog),
            )
            self._atomic_commit_unlocked(nxt, check=check)
            return nxt

    def record_discovery_failure(
        self,
        *,
        instance_id: str,
        account_id: str,
        error_code: str,
        failed_at_utc: str | None = None,
        expected_revision: int | None = None,
        check: Callable[[], None] | None = None,
    ) -> RegistrySnapshot:
        """Record a failed discovery attempt while strictly preserving last-known-good catalog."""
        ts = self._clock() if failed_at_utc is None else failed_at_utc
        _require_iso_utc(ts, "failed_at_utc")
        assert ts is not None
        safe_code = _require_error_code(error_code, "error_code")
        if safe_code is None:
            raise RegistryValidationError("invalid_error_code", "error_code must not be None")

        with self._locked():
            current, _ = self._read_current_unlocked()
            self._check_expected_revision(current, expected_revision)
            acct = current.get_account(account_id)
            if acct is None or acct.instance_id != instance_id:
                raise RegistryNotFoundError("account_not_found", "Account not found under specified provider instance.")

            updated_acct = ProviderAccount(
                account_id=acct.account_id,
                instance_id=acct.instance_id,
                display_label=acct.display_label,
                auth_kind=acct.auth_kind,
                bound_origin=acct.bound_origin,
                bound_endpoint=acct.bound_endpoint,
                binding_state=acct.binding_state,
                secret_ref=acct.secret_ref,
                retained_secret_refs=acct.retained_secret_refs,
                enabled=acct.enabled,
                is_default_for_instance=acct.is_default_for_instance,
                health_status=acct.health_status,
                catalog_refresh_state=CatalogRefreshState(
                    last_attempt_at_utc=ts,
                    last_success_at_utc=acct.catalog_refresh_state.last_success_at_utc,
                    last_generation=acct.catalog_refresh_state.last_generation,
                    last_error_code=safe_code,
                    last_catalog_complete=acct.catalog_refresh_state.last_catalog_complete,
                ),
                created_at_utc=acct.created_at_utc,
                updated_at_utc=ts,
            )
            nxt = self._next_snapshot(
                current,
                accounts=tuple(updated_acct if a.account_id == account_id else a for a in current.accounts),
            )
            self._atomic_commit_unlocked(nxt, check=check)
            return nxt


def _compute_policy_compatibility_state(caps: ModelCapabilities, policy: ModelPolicyLimits) -> str:
    if (
        caps.context_window_tokens is not None
        and policy.max_input_tokens_policy is not None
        and policy.max_input_tokens_policy > caps.context_window_tokens
    ):
        return "policy_exceeds_remote_capacity"
    if (
        caps.max_output_tokens is not None
        and policy.max_output_tokens_policy is not None
        and policy.max_output_tokens_policy > caps.max_output_tokens
    ):
        return "policy_exceeds_remote_capacity"
    return "compatible"


def _merge_remote_capabilities(existing: ModelCapabilities, obs: DiscoveredModelObservation) -> ModelCapabilities:
    """Apply remote-declared limits ONLY when existing provenance is weaker ('unknown' or 'remote_declared').

    Ignores invalid/contradictory remote optional capacity fields (keeping existing/unknown safely)
    instead of letting one malformed remote metadata value abort the entire discovery batch.
    """
    ctx = existing.context_window_tokens
    ctx_prov = existing.context_window_provenance
    if (
        type(obs.context_window_tokens) is int
        and MIN_CONTEXT_TOKENS <= obs.context_window_tokens <= MAX_CONTEXT_TOKENS
        and ctx_prov in ("unknown", "remote_declared")
    ):
        ctx = obs.context_window_tokens
        ctx_prov = "remote_declared"

    out = existing.max_output_tokens
    out_prov = existing.max_output_provenance
    if (
        type(obs.max_output_tokens) is int
        and MIN_OUTPUT_TOKENS <= obs.max_output_tokens <= MAX_OUTPUT_TOKENS
        and out_prov in ("unknown", "remote_declared")
    ):
        out = obs.max_output_tokens
        out_prov = "remote_declared"

    # If remote metadata produces contradictory output >= context, do not trust the contradictory remote value.
    if ctx is not None and out is not None and out >= ctx:
        if out_prov == "remote_declared":
            out = existing.max_output_tokens if existing.max_output_provenance != "remote_declared" else None
            out_prov = existing.max_output_provenance if out is not None else "unknown"
        if ctx is not None and out is not None and out >= ctx and ctx_prov == "remote_declared":
            ctx = existing.context_window_tokens if existing.context_window_provenance != "remote_declared" else None
            ctx_prov = existing.context_window_provenance if ctx is not None else "unknown"

    return ModelCapabilities(
        context_window_tokens=ctx,
        context_window_provenance=ctx_prov,
        max_output_tokens=out,
        max_output_provenance=out_prov,
        structured_output_mode=existing.structured_output_mode,
        structured_output_provenance=existing.structured_output_provenance,
        reasoning_mode=existing.reasoning_mode,
        reasoning_provenance=existing.reasoning_provenance,
        reasoning_allowed_efforts=existing.reasoning_allowed_efforts,
        temperature_supported=existing.temperature_supported,
        streaming_supported=existing.streaming_supported,
        usage_reporting=existing.usage_reporting,
    )


def _merge_remote_pricing(existing: ModelPricing, obs: DiscoveredModelObservation) -> ModelPricing:
    """Apply remote-declared pricing ONLY when existing provenance is 'unknown' or 'remote_declared'."""
    if existing.pricing_provenance not in ("unknown", "remote_declared"):
        return existing
    in_p = obs.input_per_million_micros if (type(obs.input_per_million_micros) is int and obs.input_per_million_micros >= 0) else None
    out_p = obs.output_per_million_micros if (type(obs.output_per_million_micros) is int and obs.output_per_million_micros >= 0) else None
    if in_p is None and out_p is None:
        return existing
    return ModelPricing(
        pricing_provenance="remote_declared",
        currency="USD",
        input_per_million_micros=in_p,
        output_per_million_micros=out_p,
        cache_read_per_million_micros=existing.cache_read_per_million_micros,
        reasoning_per_million_micros=existing.reasoning_per_million_micros,
    )
