"""Vendor-neutral OpenAI-compatible Chat Completions discovery & decision adapter (Phase 1B).

Scope and hard boundaries:
- Strictly generic & vendor-neutral (zero Refuseless/Kimi/vendor-specific constants or heuristics).
- Phase 1B ONLY: provides hardened model discovery (`GET /models`), registry sync helper,
  frozen endpoint/account/version pin (`ApiProviderEndpointPin`), and non-streaming decision
  completion adapter (`OpenAICompatibleApiAdapter`) with typed Phase 1C interface seams.
- Does NOT wire `rea_role_policy.py`, `RoleModels`, `AssistantEngineerGateway`, `RolePanel`,
  or GUI settings (those belong to Phases 1C and 1D).
- Does NOT claim durable SQLite/coordinator commit or fencing acceptance from adapter-only tests;
  exposes `identity`, `observing(callback)`, `_dispatch_seq`, `unresolved`, `last_receipt`, and
  `complete(...)` so Phase 1C integrates cleanly with `RunCoordinator` and `rea_inference_receipts.py`.
- Reuses `CloudConsent.project()`, `rea_model_adapter.validate()`, `ModelOutputError`,
  `InferenceNotSent`, `InferenceUnresolved`, `ProviderRejected`, and Phase 1A registry/secret/URL
  security contracts without modifying any legacy adapter or the 14848 cloud reference boundary.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import re
import secrets
import threading
import time
from typing import Any, Callable, Mapping, Sequence

from rea_api_provider_registry import (
    AccountHealthStatus,
    ApiProviderRegistry,
    DEFAULT_SAFETY_MARGIN_TOKENS,
    DiscoveredModelObservation,
    MAX_CATALOG_ENTRIES_PER_ACCOUNT,
    MAX_CONTEXT_TOKENS,
    MAX_MODEL_DISPLAY_NAME_CHARS,
    MAX_OUTPUT_TOKENS,
    MAX_RAW_MODEL_ID_CHARS,
    MIN_CONTEXT_TOKENS,
    MIN_OUTPUT_TOKENS,
    ModelCapabilities,
    ModelCatalogEntry,
    ModelPricing,
    PROTOCOL_OPENAI_CHAT_COMPLETIONS,
    ProviderAccount,
    ProviderInstance,
    RegistryCorruptError,
    RegistrySnapshot,
    RegistryValidationError,
    VALID_REASONING_EFFORTS,
    VALID_STRUCTURED_OUTPUT_MODES,
    evaluate_production_run_admission,
    strict_json_loads,
)
from rea_api_secrets import SecretLease, SecretStoreError, redact_text
from rea_api_transport import (
    HardenedApiTransport,
    HttpTransportResponse,
    SecretResolverFn,
    TransportPostSendUnresolvedError,
    TransportPreSendError,
    TransportRedirectError,
    TransportSecretError,
)
from rea_api_url_policy import ApprovedEndpointBinding
from rea_cloud_adapter import CloudConsent
from rea_inference import InferenceNotSent, InferenceUnresolved, ProviderRejected
from rea_model_adapter import ModelOutputError, validate

RECEIPT_SCHEMA = "ankare.api-provider-receipt/1"
TRANSPORT_ID = "openai_chat_completions"

MAX_DISCOVERY_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_COMPLETION_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_DISCOVERY_TIMEOUT_SECONDS = 15.0
DEFAULT_COMPLETION_TIMEOUT_SECONDS = 120.0
MAX_DISCOVERY_PAGES = 5
MAX_DISCOVERY_SAFE_GET_RETRIES = 2
MAX_JSON_DEPTH = 64

# Dedicated conservative ceiling for single-call connection readiness probes (AUD-LIVE-R1-02).
# Never alters saved model capabilities or normal production output_tokens.
CONNECTION_TEST_MAX_OUTPUT_TOKENS = 256
CONNECTION_TEST_REASONING_EFFORT_ORDER: tuple[str, ...] = (
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
)


def resolve_connection_test_output_cap(
    effective_output_tokens: int,
    *,
    ceiling: int = CONNECTION_TEST_MAX_OUTPUT_TOKENS,
) -> int:
    """Compute bounded wire max_tokens for a single ready=true connection test probe.

    Clamps high-output models (e.g., 131072) down to `ceiling` (default 256), while
    honoring lower model/policy effective output limits (e.g., 128 -> 128).
    """
    if type(effective_output_tokens) is not int or effective_output_tokens < 1:
        raise ValueError("effective_output_tokens must be a positive integer")
    if type(ceiling) is not int or not (1 <= ceiling <= CONNECTION_TEST_MAX_OUTPUT_TOKENS):
        raise ValueError(f"connection test output ceiling must be an integer in 1..{CONNECTION_TEST_MAX_OUTPUT_TOKENS}")
    return min(effective_output_tokens, ceiling)


def resolve_connection_test_reasoning_effort(
    reasoning_mode: str | None,
    allowed_efforts: Sequence[str] | None,
) -> str | None:
    """Select the lowest explicitly declared/supported reasoning effort for a probe, or None.

    Never invents an undeclared or unsupported effort value.
    """
    if reasoning_mode != "openai_reasoning_effort" or not allowed_efforts:
        return None
    allowed_set = {str(e) for e in allowed_efforts if isinstance(e, str)}
    for candidate in CONNECTION_TEST_REASONING_EFFORT_ORDER:
        if candidate in allowed_set:
            return candidate
    return None

_SAFE_CURSOR_RE = re.compile(r"^[A-Za-z0-9._:/~-]{1,200}$")
_MARKDOWN_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\r?\n(.*?)\r?\n\s*```\s*$", re.DOTALL | re.IGNORECASE)
_JSON_CT_RE = re.compile(r"^application/(?:[a-z0-9.+-]+\+)?json$", re.IGNORECASE)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_json_content_type(content_type: str) -> bool:
    media_type = content_type.split(";", 1)[0].strip().lower()
    return bool(_JSON_CT_RE.fullmatch(media_type))


def _extract_safe_upstream_error_info(resp: HttpTransportResponse) -> tuple[str | None, str | None, str | None]:
    """Extract ONLY safe, bounded, machine-readable error metadata from an HTTP error JSON body.

    NEVER returns raw upstream error text verbatim (it may echo keys or sensitive prompts).
    Returns `(error_type, error_code, error_param)` — each sanitized to short safe tokens or None.
    """
    if not resp.body_bytes or not _is_json_content_type(resp.content_type):
        return None, None, None
    try:
        parsed = strict_json_loads(resp.body_bytes, max_depth=16)
    except RegistryCorruptError:
        return None, None, None
    if not isinstance(parsed, dict):
        return None, None, None
    err_obj = parsed.get("error")
    if not isinstance(err_obj, dict):
        err_obj = parsed

    def _safe_token(val: Any) -> str | None:
        if not isinstance(val, str):
            return None
        cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", val.strip().lower())[:64]
        return cleaned or None

    return (
        _safe_token(err_obj.get("type")),
        _safe_token(err_obj.get("code")),
        _safe_token(err_obj.get("param")),
    )


def _error_body_proves_model_missing(resp: HttpTransportResponse) -> bool:
    """Prove whether an HTTP 404 specifically indicates missing model rather than wrong endpoint URL."""
    err_type, err_code, err_param = _extract_safe_upstream_error_info(resp)
    if err_code in ("model_not_found", "no_such_model"):
        return True
    if err_param == "model" and err_type in ("invalid_request_error", "not_found_error"):
        return True
    if not resp.body_bytes or not _is_json_content_type(resp.content_type):
        return False
    try:
        parsed = strict_json_loads(resp.body_bytes, max_depth=16)
    except RegistryCorruptError:
        return False
    err_obj = parsed.get("error") if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict) else None
    if not isinstance(err_obj, dict):
        return False
    msg = err_obj.get("message")
    if isinstance(msg, str):
        low = msg.lower()
        if "model" in low and any(tok in low for tok in ("does not exist", "not found", "no such model", "unknown model")):
            return True
    return False


def _error_body_indicates_structured_output_or_context(resp: HttpTransportResponse) -> str:
    err_type, err_code, err_param = _extract_safe_upstream_error_info(resp)
    if err_code in ("context_length_exceeded", "max_tokens_exceeded"):
        return "context_length_exceeded"
    if err_param == "response_format" or err_code in ("response_format_unsupported", "unsupported_response_format"):
        return "structured_output_unsupported"
    if resp.body_bytes and _is_json_content_type(resp.content_type):
        try:
            parsed = strict_json_loads(resp.body_bytes, max_depth=16)
            err_obj = parsed.get("error") if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict) else None
            msg = err_obj.get("message", "") if isinstance(err_obj, dict) else ""
            if isinstance(msg, str):
                low = msg.lower()
                if "response_format" in low or "json_schema" in low:
                    return "structured_output_unsupported"
                if "context length" in low or "maximum context" in low or "too many tokens" in low:
                    return "context_length_exceeded"
        except RegistryCorruptError:
            pass
    return f"invalid_request_{resp.status}"


def _bounded_optional_int(val: Any, *, minimum: int, maximum: int) -> int | None:
    if type(val) is int and minimum <= val <= maximum:
        return val
    return None


def _sanitize_discovery_display_name(raw: Any, fallback_id: str) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = "".join(" " if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        return None
    return cleaned[:MAX_MODEL_DISPLAY_NAME_CHARS]


# ---------------------------------------------------------------------------
# Frozen Immutable Endpoint & Account Pin (Phase 1B -> Phase 1C Interface Seam)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApiProviderEndpointPin:
    """Immutable run/request pin freezing provider, account, secret version, endpoint, and model config.

    Once constructed, mutations to `registry.json` CANNOT affect in-flight or pinned requests.
    """

    instance_id: str
    account_id: str
    secret_id: str
    secret_ref_version: int
    approved_binding: ApprovedEndpointBinding
    raw_model_id: str
    structured_output_mode: str
    context: int
    output_tokens: int
    safety_reserve_tokens: int = DEFAULT_SAFETY_MARGIN_TOKENS
    temperature: float | None = None
    temperature_supported: bool | None = None
    reasoning_mode: str | None = None
    reasoning_effort: str | None = None
    reasoning_allowed_efforts: tuple[str, ...] = ()
    pricing: ModelPricing = ModelPricing()
    strict_model_id_match: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.approved_binding, ApprovedEndpointBinding):
            raise ValueError("approved_binding must be an ApprovedEndpointBinding")
        if not isinstance(self.raw_model_id, str) or not self.raw_model_id or len(self.raw_model_id) > MAX_RAW_MODEL_ID_CHARS:
            raise ValueError("Invalid raw_model_id")
        if self.raw_model_id != self.raw_model_id.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in self.raw_model_id):
            raise ValueError("raw_model_id contains leading/trailing whitespace or control characters")
        if self.structured_output_mode not in VALID_STRUCTURED_OUTPUT_MODES:
            raise ValueError(f"Unsupported structured_output_mode {self.structured_output_mode!r}")
        if type(self.secret_ref_version) is not int or self.secret_ref_version < 1:
            raise ValueError("secret_ref_version must be an integer >= 1")
        if type(self.context) is not int or not (MIN_CONTEXT_TOKENS <= self.context <= MAX_CONTEXT_TOKENS):
            raise ValueError("context must be an integer within valid bounds")
        if type(self.output_tokens) is not int or not (MIN_OUTPUT_TOKENS <= self.output_tokens <= MAX_OUTPUT_TOKENS):
            raise ValueError("output_tokens must be an integer within valid bounds")
        if type(self.safety_reserve_tokens) is not int or self.safety_reserve_tokens < 0:
            raise ValueError("safety_reserve_tokens must be a non-negative integer")
        if self.output_tokens >= self.context:
            raise ValueError("output_tokens must be strictly less than context")
        if self.context - self.output_tokens - self.safety_reserve_tokens <= 0:
            raise ValueError("input budget (context - output_tokens - safety_reserve_tokens) must be > 0")
        if self.temperature is not None:
            if type(self.temperature) is bool or not isinstance(self.temperature, (int, float)):
                raise ValueError("temperature must be a finite number or None")
            if not math.isfinite(float(self.temperature)) or not (0.0 <= float(self.temperature) <= 2.0):
                raise ValueError("temperature must be between 0.0 and 2.0")
            if self.temperature_supported is False:
                raise ValueError("temperature requested on model with temperature_supported=False")
        efforts = tuple(self.reasoning_allowed_efforts)
        object.__setattr__(self, "reasoning_allowed_efforts", efforts)
        if self.reasoning_effort is not None:
            if self.reasoning_mode != "openai_reasoning_effort":
                raise ValueError(
                    "reasoning_effort cannot be sent unless reasoning_mode is explicitly 'openai_reasoning_effort'"
                )
            if self.reasoning_effort not in VALID_REASONING_EFFORTS or self.reasoning_effort not in efforts:
                raise ValueError(
                    f"reasoning_effort {self.reasoning_effort!r} is not in explicitly allowed efforts {efforts!r}"
                )
        if not isinstance(self.pricing, ModelPricing):
            raise ValueError("pricing must be a ModelPricing instance")
        if type(self.strict_model_id_match) is not bool:
            raise ValueError("strict_model_id_match must be a boolean")

    @property
    def canonical_origin(self) -> str:
        return self.approved_binding.canonical_origin

    @property
    def base_url(self) -> str:
        return self.approved_binding.canonical_base_url

    @property
    def input_budget_tokens(self) -> int:
        return self.context - self.output_tokens - self.safety_reserve_tokens

    @classmethod
    def from_registry_snapshot(
        cls,
        snapshot: RegistrySnapshot,
        *,
        instance_id: str,
        account_id: str,
        raw_model_id: str,
        temperature: float | None = None,
        reasoning_effort: str | None = None,
        safety_reserve_tokens: int = DEFAULT_SAFETY_MARGIN_TOKENS,
        strict_model_id_match: bool = True,
        _allow_disabled_for_roles_test_only: bool = False,
    ) -> "ApiProviderEndpointPin":
        """Freeze a validated, admission-checked pin from an immutable `RegistrySnapshot`."""
        inst = snapshot.get_instance(instance_id)
        if inst is None:
            raise ValueError(f"Provider instance {instance_id!r} not found in snapshot")
        if inst.protocol != PROTOCOL_OPENAI_CHAT_COMPLETIONS:
            raise ValueError(f"Unsupported protocol {inst.protocol!r}")
        acct = snapshot.get_account(account_id)
        if acct is None or acct.instance_id != inst.instance_id:
            raise ValueError("Account not found under provider instance")
        entry = next(
            (e for e in snapshot.catalog_for_account(instance_id, account_id) if e.raw_model_id == raw_model_id),
            None,
        )
        if entry is None:
            raise ValueError(f"Model {raw_model_id!r} not found in account-scoped catalog")

        if _allow_disabled_for_roles_test_only:
            from rea_api_provider_registry import evaluate_connection_test_admission
            readiness = evaluate_connection_test_admission(
                entry,
                inst,
                acct,
                safety_reserve_tokens=safety_reserve_tokens,
            )
        else:
            readiness = evaluate_production_run_admission(
                entry,
                inst,
                acct,
                safety_reserve_tokens=safety_reserve_tokens,
            )
        if not readiness.admissible:
            raise ValueError(
                "Model failed fail-closed admission readiness: " + ", ".join(readiness.blocking_reasons)
            )
        assert readiness.effective_context_tokens is not None
        assert readiness.effective_output_tokens is not None
        assert entry.capabilities.structured_output_mode is not None

        return cls(
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            secret_id=acct.secret_ref.secret_id,
            secret_ref_version=acct.secret_ref.version,
            approved_binding=inst.approved_endpoint_binding,
            raw_model_id=entry.raw_model_id,
            structured_output_mode=entry.capabilities.structured_output_mode,
            context=readiness.effective_context_tokens,
            output_tokens=readiness.effective_output_tokens,
            safety_reserve_tokens=safety_reserve_tokens,
            temperature=temperature,
            temperature_supported=entry.capabilities.temperature_supported,
            reasoning_mode=entry.capabilities.reasoning_mode,
            reasoning_effort=reasoning_effort,
            reasoning_allowed_efforts=entry.capabilities.reasoning_allowed_efforts,
            pricing=entry.pricing,
            strict_model_id_match=strict_model_id_match,
        )


# ---------------------------------------------------------------------------
# Discovery Client (`GET /models`, non-inference, bounded, account-scoped)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DiscoveryResult:
    """Typed non-inference `GET /models` discovery outcome for registry sync and Phase 1D UI."""

    ok: bool
    status: str  # "discovered" | "unsupported_discovery" | "auth_failed" | "rate_limited" | "malformed_catalog_response" | "connection_failed" | "transport_unresolved" | "redirect_not_allowed" | "upstream_server_error" | "secret_unavailable"
    instance_id: str
    account_id: str
    observations: tuple[DiscoveredModelObservation, ...] = ()
    catalog_complete: bool = True
    completeness_reason: str = "complete"
    duplicate_ids_skipped: int = 0
    pages_fetched: int = 0
    http_status: int | None = None
    error_code: str | None = None
    retry_after_seconds: int | None = None
    response_sha256: str | None = None
    elapsed_seconds: float = 0.0
    observed_at_utc: str = ""


def _parse_models_page(
    resp: HttpTransportResponse,
) -> tuple[list[DiscoveredModelObservation], int, str | None, str]:
    """Parse one `GET /models` JSON page strictly.

    Returns `(observations, duplicate_count, next_cursor, completeness_status)`.
    NEVER infers capabilities from vendor model ID strings!
    """
    if not _is_json_content_type(resp.content_type):
        raise ValueError("non_json_content_type")
    try:
        doc = strict_json_loads(resp.body_bytes, max_depth=MAX_JSON_DEPTH)
    except RegistryCorruptError as exc:
        raise ValueError(exc.code) from None

    if not isinstance(doc, dict):
        raise ValueError("catalog_root_not_object")
    data = doc.get("data")
    if not isinstance(data, list):
        raise ValueError("catalog_missing_data_array")
    if len(data) > MAX_CATALOG_ENTRIES_PER_ACCOUNT:
        raise ValueError("catalog_model_count_exceeded")

    observations: list[DiscoveredModelObservation] = []
    seen_ids: set[str] = set()
    dup_count = 0
    for item in data:
        if not isinstance(item, dict):
            raise ValueError("catalog_item_not_object")
        raw_id = item.get("id")
        if (
            not isinstance(raw_id, str)
            or not raw_id
            or len(raw_id) > MAX_RAW_MODEL_ID_CHARS
            or raw_id != raw_id.strip()
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_id)
        ):
            raise ValueError("catalog_invalid_raw_model_id")
        if raw_id in seen_ids:
            dup_count += 1
            continue
        seen_ids.add(raw_id)

        display_name = _sanitize_discovery_display_name(
            item.get("display_name") or item.get("name"),
            raw_id,
        )
        # Only accept explicit validated integer metadata fields; NEVER guess from model ID string!
        raw_ctx = item.get("context_window")
        if raw_ctx is None:
            raw_ctx = item.get("context_length")
        ctx_tokens = _bounded_optional_int(raw_ctx, minimum=MIN_CONTEXT_TOKENS, maximum=MAX_CONTEXT_TOKENS)
        out_tokens = _bounded_optional_int(
            item.get("max_output_tokens"), minimum=MIN_OUTPUT_TOKENS, maximum=MAX_OUTPUT_TOKENS
        )
        if ctx_tokens is not None and out_tokens is not None and out_tokens >= ctx_tokens:
            out_tokens = None

        observations.append(
            DiscoveredModelObservation(
                raw_model_id=raw_id,
                display_name=display_name,
                context_window_tokens=ctx_tokens,
                max_output_tokens=out_tokens,
            )
        )

    # Pagination detection: NEVER follow arbitrary next URLs!
    has_more = doc.get("has_more") is True
    unsupported_next = any(
        isinstance(doc.get(k), str) and bool(doc.get(k))
        for k in ("next", "next_url", "next_page_url", "nextPageToken")
    )
    has_link_next = bool(resp.link_header and 'rel="next"' in resp.link_header.lower())
    next_cursor: str | None = None
    if has_more and not unsupported_next and not has_link_next:
        candidate = doc.get("last_id") or doc.get("next_cursor")
        if isinstance(candidate, str) and _SAFE_CURSOR_RE.fullmatch(candidate):
            next_cursor = candidate
            return observations, dup_count, next_cursor, "has_supported_cursor"
        return observations, dup_count, None, "partial_pagination_unsupported"
    if unsupported_next or has_link_next:
        return observations, dup_count, None, "partial_pagination_unsupported"
    return observations, dup_count, None, "complete"


def discover_models(
    *,
    instance_id: str,
    account_id: str,
    approved_binding: ApprovedEndpointBinding,
    secret_resolver: SecretResolverFn,
    transport: HardenedApiTransport | None = None,
    timeout_seconds: float = DEFAULT_DISCOVERY_TIMEOUT_SECONDS,
    max_response_bytes: int = MAX_DISCOVERY_RESPONSE_BYTES,
    allow_pagination: bool = False,
    max_pages: int = MAX_DISCOVERY_PAGES,
    max_retries: int = 0,
    check: Callable[[], None] = lambda: None,
) -> DiscoveryResult:
    """Execute non-inference `GET <base_url><models_path>` model discovery safely.

    - Default `max_retries=0` (no implicit retry); explicit opt-in bounded GET retry capped at 2.
    - Never falls back to completion/test prompt or arbitrary cross-origin next URL.
    - Distinguishes 404/405 (`unsupported_discovery` -> manual model ID seam), 401/403 (`auth_failed`),
      429 (`rate_limited`), malformed JSON (`malformed_catalog_response`), and connection failures.
    """
    if type(max_retries) is not int or not (0 <= max_retries <= MAX_DISCOVERY_SAFE_GET_RETRIES):
        raise ValueError(f"max_retries must be an integer in 0..{MAX_DISCOVERY_SAFE_GET_RETRIES}")
    if type(max_pages) is not int or not (1 <= max_pages <= MAX_DISCOVERY_PAGES):
        raise ValueError(f"max_pages must be an integer in 1..{MAX_DISCOVERY_PAGES}")

    eff_transport = transport if transport is not None else HardenedApiTransport()
    started = time.monotonic()
    deadline = started + max(0.05, float(timeout_seconds))
    now_iso = _utc_now_iso()

    all_observations: list[DiscoveredModelObservation] = []
    seen_ids: set[str] = set()
    total_dups = 0
    pages_fetched = 0
    cursor: str | None = None
    last_sha: str | None = None
    catalog_complete = True
    completeness_reason = "complete"

    while True:
        query = {"after": cursor} if cursor is not None else None
        resp: HttpTransportResponse | None = None
        last_pre_send_err: TransportPreSendError | None = None

        for attempt in range(max_retries + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return DiscoveryResult(
                    ok=False,
                    status="connection_failed",
                    instance_id=instance_id,
                    account_id=account_id,
                    error_code="discovery_deadline_expired",
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    observed_at_utc=now_iso,
                )
            try:
                resp = eff_transport.request(
                    method="GET",
                    binding=approved_binding,
                    endpoint_path=approved_binding.endpoint_paths.models_path,
                    body_bytes=None,
                    query_params=query,
                    secret_resolver=secret_resolver,
                    max_response_bytes=max_response_bytes,
                    timeout_seconds=remaining,
                    check=check,
                )
                last_pre_send_err = None
                break
            except TransportSecretError as exc:
                return DiscoveryResult(
                    ok=False,
                    status="secret_unavailable",
                    instance_id=instance_id,
                    account_id=account_id,
                    error_code=exc.secret_error_code,
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    observed_at_utc=now_iso,
                )
            except TransportRedirectError as exc:
                return DiscoveryResult(
                    ok=False,
                    status="redirect_not_allowed",
                    instance_id=instance_id,
                    account_id=account_id,
                    http_status=exc.http_status,
                    error_code="redirect_not_allowed",
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    observed_at_utc=now_iso,
                )
            except TransportPreSendError as exc:
                last_pre_send_err = exc
                # Retry ONLY on transient connect failures when explicitly opted in, never on policy/TLS/peer violations!
                if attempt < max_retries and exc.code in ("transport_connect_failed", "transport_connect_timeout"):
                    continue
                return DiscoveryResult(
                    ok=False,
                    status="connection_failed",
                    instance_id=instance_id,
                    account_id=account_id,
                    error_code=exc.code,
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    observed_at_utc=now_iso,
                )
            except TransportPostSendUnresolvedError as exc:
                return DiscoveryResult(
                    ok=False,
                    status="transport_unresolved",
                    instance_id=instance_id,
                    account_id=account_id,
                    error_code=exc.code,
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    observed_at_utc=now_iso,
                )

        assert resp is not None and last_pre_send_err is None
        last_sha = resp.body_sha256

        if resp.status in (404, 405):
            return DiscoveryResult(
                ok=False,
                status="unsupported_discovery",
                instance_id=instance_id,
                account_id=account_id,
                http_status=resp.status,
                error_code=f"discovery_unsupported_http_{resp.status}",
                response_sha256=last_sha,
                elapsed_seconds=round(time.monotonic() - started, 3),
                observed_at_utc=now_iso,
            )
        if resp.status in (401, 403):
            return DiscoveryResult(
                ok=False,
                status="auth_failed",
                instance_id=instance_id,
                account_id=account_id,
                http_status=resp.status,
                error_code="auth_rejected_401" if resp.status == 401 else "auth_forbidden_403",
                response_sha256=last_sha,
                elapsed_seconds=round(time.monotonic() - started, 3),
                observed_at_utc=now_iso,
            )
        if resp.status == 429:
            return DiscoveryResult(
                ok=False,
                status="rate_limited",
                instance_id=instance_id,
                account_id=account_id,
                http_status=429,
                error_code="rate_limited_429",
                retry_after_seconds=resp.retry_after_seconds,
                response_sha256=last_sha,
                elapsed_seconds=round(time.monotonic() - started, 3),
                observed_at_utc=now_iso,
            )
        if resp.status != 200:
            code = "upstream_server_error_5xx" if 500 <= resp.status <= 599 else f"discovery_http_{resp.status}"
            return DiscoveryResult(
                ok=False,
                status="upstream_server_error" if 500 <= resp.status <= 599 else "malformed_catalog_response",
                instance_id=instance_id,
                account_id=account_id,
                http_status=resp.status,
                error_code=code,
                response_sha256=last_sha,
                elapsed_seconds=round(time.monotonic() - started, 3),
                observed_at_utc=now_iso,
            )

        try:
            page_obs, page_dups, next_cursor, page_completeness = _parse_models_page(resp)
        except ValueError as exc:
            return DiscoveryResult(
                ok=False,
                status="malformed_catalog_response",
                instance_id=instance_id,
                account_id=account_id,
                http_status=200,
                error_code=f"malformed_catalog_{str(exc)[:40]}",
                response_sha256=last_sha,
                elapsed_seconds=round(time.monotonic() - started, 3),
                observed_at_utc=now_iso,
            )

        pages_fetched += 1
        total_dups += page_dups
        for obs in page_obs:
            if obs.raw_model_id in seen_ids:
                total_dups += 1
                continue
            if len(all_observations) >= MAX_CATALOG_ENTRIES_PER_ACCOUNT:
                catalog_complete = False
                completeness_reason = "partial_model_limit_reached"
                break
            seen_ids.add(obs.raw_model_id)
            all_observations.append(obs)

        if not catalog_complete:
            break
        if page_completeness == "partial_pagination_unsupported":
            catalog_complete = False
            completeness_reason = "partial_pagination_unsupported"
            break
        if page_completeness == "has_supported_cursor":
            if not allow_pagination:
                catalog_complete = False
                completeness_reason = "partial_pagination_disabled"
                break
            if pages_fetched >= max_pages or next_cursor == cursor:
                catalog_complete = False
                completeness_reason = "partial_page_limit_reached"
                break
            cursor = next_cursor
            continue
        break

    return DiscoveryResult(
        ok=True,
        status="discovered",
        instance_id=instance_id,
        account_id=account_id,
        observations=tuple(all_observations),
        catalog_complete=catalog_complete,
        completeness_reason=completeness_reason,
        duplicate_ids_skipped=total_dups,
        pages_fetched=pages_fetched,
        http_status=200,
        error_code=None,
        response_sha256=last_sha,
        elapsed_seconds=round(time.monotonic() - started, 3),
        observed_at_utc=now_iso,
    )


def sync_account_catalog(
    registry: ApiProviderRegistry,
    *,
    instance_id: str,
    account_id: str,
    transport: HardenedApiTransport | None = None,
    timeout_seconds: float = DEFAULT_DISCOVERY_TIMEOUT_SECONDS,
    allow_pagination: bool = False,
    expected_revision: int | None = None,
    check: Callable[[], None] = lambda: None,
) -> tuple[DiscoveryResult, RegistrySnapshot]:
    """Run account-scoped discovery against a frozen snapshot and apply result/failure with CAS."""
    snap = registry.load_snapshot()
    if expected_revision is not None and snap.revision != expected_revision:
        # Delegate to registry CAS check cleanly via record/apply or raise immediately
        from rea_api_provider_registry import RegistryStaleRevisionError

        raise RegistryStaleRevisionError(expected_revision=expected_revision, actual_revision=snap.revision)
    inst = snap.get_instance(instance_id)
    if inst is None:
        raise ValueError(f"Provider instance {instance_id!r} not found")
    acct = snap.get_account(account_id)
    if acct is None or acct.instance_id != inst.instance_id:
        raise ValueError("Account not found under provider instance")
    if acct.binding_state != "bound" or acct.bound_endpoint != inst.approved_endpoint_binding:
        raise ValueError("Account credential requires explicit endpoint rebind before discovery")

    frozen_binding = inst.approved_endpoint_binding
    frozen_secret_id = acct.secret_ref.secret_id
    frozen_secret_ver = acct.secret_ref.version

    def _resolve() -> SecretLease:
        return registry.resolve_pinned_secret_version(
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            secret_id=frozen_secret_id,
            version=frozen_secret_ver,
            pinned_origin=frozen_binding.canonical_origin,
            pinned_endpoint=frozen_binding,
            snapshot=snap,
        )

    result = discover_models(
        instance_id=inst.instance_id,
        account_id=acct.account_id,
        approved_binding=frozen_binding,
        secret_resolver=_resolve,
        transport=transport,
        timeout_seconds=timeout_seconds,
        allow_pagination=allow_pagination,
        check=check,
    )

    check()
    if result.ok:
        updated_snap = registry.apply_discovery_snapshot(
            instance_id=inst.instance_id,
            account_id=acct.account_id,
            observations=result.observations,
            observed_at_utc=result.observed_at_utc,
            catalog_complete=result.catalog_complete,
            expected_revision=snap.revision,
            check=check,
        )
        return result, updated_snap

    safe_err = result.error_code or result.status
    updated_snap = registry.record_discovery_failure(
        instance_id=inst.instance_id,
        account_id=acct.account_id,
        error_code=safe_err,
        failed_at_utc=result.observed_at_utc,
        expected_revision=snap.revision,
        check=check,
    )
    return result, updated_snap


# ---------------------------------------------------------------------------
# Honest Usage, Cost & Receipt Evidence (Phase 1B -> Phase 1C Interface)
# ---------------------------------------------------------------------------


def _parse_provider_usage(raw_usage: Any) -> dict[str, Any]:
    """Extract honest tri-state usage (`reported` | `partial` | `missing`); never fabricate 0!"""
    if not isinstance(raw_usage, dict):
        return {
            "usage_status": "missing",
            "prompt_tokens": None,
            "completion_tokens": None,
            "total_tokens": None,
            "reasoning_tokens": None,
            "reasoning_tokens_state": "unavailable",
            "cached_input_tokens": None,
            "cached_input_tokens_state": "unavailable",
        }

    def _nonneg_int(v: Any) -> int | None:
        return v if (type(v) is int and v >= 0) else None

    prompt = _nonneg_int(raw_usage.get("prompt_tokens"))
    completion = _nonneg_int(raw_usage.get("completion_tokens"))
    total = _nonneg_int(raw_usage.get("total_tokens"))
    if prompt is not None and completion is not None and total is not None and prompt + completion != total:
        # Contradictory total cannot be trusted as complete
        total = None

    # Proven submeasures ONLY (thinking/reasoning & cache read)
    reasoning: int | None = None
    reasoning_state = "unavailable"
    comp_details = raw_usage.get("completion_tokens_details")
    if isinstance(comp_details, dict):
        cand_r = _nonneg_int(comp_details.get("reasoning_tokens"))
        if cand_r is not None and (completion is None or cand_r <= completion):
            reasoning = cand_r
            reasoning_state = "provider_reported"

    cached: int | None = None
    cached_state = "unavailable"
    prompt_details = raw_usage.get("prompt_tokens_details")
    if isinstance(prompt_details, dict):
        cand_c = _nonneg_int(prompt_details.get("cached_tokens"))
        if cand_c is not None and (prompt is None or cand_c <= prompt):
            cached = cand_c
            cached_state = "provider_reported"

    if prompt is not None and completion is not None and total is not None:
        status = "reported"
    elif prompt is not None or completion is not None or total is not None:
        status = "partial"
    else:
        status = "missing"

    return {
        "usage_status": status,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
        "reasoning_tokens": reasoning,
        "reasoning_tokens_state": reasoning_state,
        "cached_input_tokens": cached,
        "cached_input_tokens_state": cached_state,
    }


def _compute_honest_cost(pricing: ModelPricing, usage: Mapping[str, Any]) -> dict[str, Any]:
    """Compute honest tri-state cost (`computed` | `unknown_pricing` | `unknown_usage`); absent cost is None, NEVER 0."""
    if pricing.pricing_provenance == "unknown":
        return {
            "cost_status": "unknown_pricing",
            "cost_usd_micros": None,
            "currency": pricing.currency,
            "pricing_provenance": pricing.pricing_provenance,
        }
    prompt = usage.get("prompt_tokens")
    completion = usage.get("completion_tokens")
    if type(prompt) is not int or type(completion) is not int:
        return {
            "cost_status": "unknown_usage",
            "cost_usd_micros": None,
            "currency": pricing.currency,
            "pricing_provenance": pricing.pricing_provenance,
        }
    if pricing.input_per_million_micros is None or pricing.output_per_million_micros is None:
        return {
            "cost_status": "unknown_pricing",
            "cost_usd_micros": None,
            "currency": pricing.currency,
            "pricing_provenance": pricing.pricing_provenance,
        }

    cached = usage.get("cached_input_tokens")
    if type(cached) is int and pricing.cache_read_per_million_micros is not None and cached <= prompt:
        non_cached_prompt = prompt - cached
        input_cost_num = (
            non_cached_prompt * pricing.input_per_million_micros
            + cached * pricing.cache_read_per_million_micros
        )
    else:
        input_cost_num = prompt * pricing.input_per_million_micros

    reasoning = usage.get("reasoning_tokens")
    if type(reasoning) is int and pricing.reasoning_per_million_micros is not None and reasoning <= completion:
        non_reasoning_out = completion - reasoning
        output_cost_num = (
            non_reasoning_out * pricing.output_per_million_micros
            + reasoning * pricing.reasoning_per_million_micros
        )
    else:
        output_cost_num = completion * pricing.output_per_million_micros

    # Integer micro-USD rounding (exact ceiling for positive cost, 0 only if explicitly declared free or 0 tokens)
    total_num = input_cost_num + output_cost_num
    cost_micros = (total_num + 999_999) // 1_000_000 if total_num > 0 else 0
    return {
        "cost_status": "computed",
        "cost_usd_micros": cost_micros,
        "currency": pricing.currency,
        "pricing_provenance": pricing.pricing_provenance,
    }


def _extract_deterministic_json_content(content: str, *, structured_output_mode: str) -> Any:
    """Strictly parse JSON content; bounded markdown fence extraction ONLY in `prompt_only_strict_parse`.

    NEVER calls a model for repair, NEVER rewrites invalid JSON, rejects duplicate keys and NaN/Infinity.
    """
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Empty model decision content")
    candidate = content
    if structured_output_mode == "prompt_only_strict_parse":
        stripped = content.strip()
        if not stripped.startswith("{"):
            match = _MARKDOWN_FENCE_RE.fullmatch(content)
            if not match:
                raise ValueError("Unrecognized non-JSON output in prompt_only_strict_parse mode")
            candidate = match.group(1)
    try:
        parsed = strict_json_loads(candidate, max_depth=MAX_JSON_DEPTH)
    except RegistryCorruptError as exc:
        raise ValueError(f"Invalid decision JSON ({exc.code})") from None
    if not isinstance(parsed, dict):
        raise ValueError("Model decision JSON root must be an object")
    return parsed


def _prompt_guided_schema_instruction(schema: Mapping[str, Any]) -> str:
    compact = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return (
        "\nReturn ONLY a single valid JSON object matching this exact JSON Schema "
        "(no prose, no extra keys, no tool calls):\n" + compact
    )


# ---------------------------------------------------------------------------
# OpenAI-Compatible Non-Streaming Decision Adapter
# ---------------------------------------------------------------------------


class OpenAICompatibleApiAdapter:
    """Generic, vendor-neutral OpenAI-compatible Chat Completions decision adapter (Phase 1B).

    - Frozen immutable `ApiProviderEndpointPin` isolates in-flight/pinned calls from registry edits.
    - Enforces `CloudConsent.project()`, `rea_model_adapter.validate()`, zero tools, no silent
      schema/effort/model downgrades, no auto-retry, no auto-fallback, and complete secret redaction.
    - Exposes Phase 1C integration seams (`identity`, `observing`, `_dispatch_seq`, `unresolved`,
      `last_receipt`, `complete`) while keeping coordinator/DB/fencing integration in Phase 1C.
    """

    provider = "api_provider"

    def __init__(
        self,
        *,
        pin: ApiProviderEndpointPin,
        consent: CloudConsent,
        registry: ApiProviderRegistry | None = None,
        secret_resolver: SecretResolverFn | None = None,
        transport: HardenedApiTransport | None = None,
        max_calls: int = 12,
        request_timeout: float = DEFAULT_COMPLETION_TIMEOUT_SECONDS,
        decision_binding: Mapping[str, Any] | None = None,
        clock: Callable[[], str] = _utc_now_iso,
        receipt_v2: bool = False,
        connection_test_only: bool = False,
        connection_test_mode: bool = False,
        connection_test_max_output_tokens: int | None = None,
        allow_disabled_for_roles_test_only: bool = False,
    ):
        if not isinstance(pin, ApiProviderEndpointPin):
            raise ValueError("pin must be an ApiProviderEndpointPin")
        if not isinstance(consent, CloudConsent):
            raise ValueError("Explicit CloudConsent is required for external API provider")
        if secret_resolver is None and registry is None:
            raise ValueError("Either registry or secret_resolver must be provided")
        if type(max_calls) is not int or not (1 <= max_calls <= 24):
            raise ValueError("max_calls must be an integer in 1..24")
        if type(request_timeout) is bool or not isinstance(request_timeout, (int, float)) or request_timeout <= 0:
            raise ValueError("request_timeout must be a positive number")
        if type(receipt_v2) is not bool:
            raise ValueError("receipt_v2 must be a boolean")
        if type(connection_test_only) is not bool:
            raise ValueError("connection_test_only must be a boolean")
        if type(connection_test_mode) is not bool:
            raise ValueError("connection_test_mode must be a boolean")
        if type(allow_disabled_for_roles_test_only) is not bool:
            raise ValueError("allow_disabled_for_roles_test_only must be a boolean")

        # Explicitly separate bounded probe request caps (`connection_test_mode`) from
        # the role-disabled admission waiver (`allow_disabled_for_roles_test_only`).
        # Legacy `connection_test_only=True` enables both strictly for single-call probes.
        eff_test_mode = connection_test_mode or connection_test_only
        eff_role_waiver = allow_disabled_for_roles_test_only or connection_test_only
        if eff_role_waiver and not eff_test_mode:
            raise ValueError("Role-disabled admission is only valid in bounded connection test mode")
        if eff_test_mode and max_calls != 1:
            raise ValueError("connection_test_mode adapter must be strictly bounded to max_calls=1")
        if connection_test_max_output_tokens is not None and not eff_test_mode:
            raise ValueError("connection_test_max_output_tokens is only valid when connection_test_mode=True")

        self.pin = pin
        self.model = pin.raw_model_id
        self.consent = consent
        self._registry = registry
        self._secret_resolver = secret_resolver
        self._transport = transport if transport is not None else HardenedApiTransport()
        self._clock = clock
        self._receipt_v2 = receipt_v2
        self._connection_test_mode = eff_test_mode
        self._allow_disabled_for_roles_test_only = eff_role_waiver
        self.context = pin.context
        # Preserve original model/policy output_tokens untouched (never mutate saved capacity).
        self.output_tokens = pin.output_tokens
        if eff_test_mode:
            cap_ceiling = (
                CONNECTION_TEST_MAX_OUTPUT_TOKENS
                if connection_test_max_output_tokens is None
                else connection_test_max_output_tokens
            )
            self._wire_max_output_tokens = resolve_connection_test_output_cap(
                pin.output_tokens,
                ceiling=cap_ceiling,
            )
            self._probe_reasoning_effort = resolve_connection_test_reasoning_effort(
                pin.reasoning_mode,
                pin.reasoning_allowed_efforts,
            )
        else:
            self._wire_max_output_tokens = pin.output_tokens
            self._probe_reasoning_effort = None
        self.safety_reserve_tokens = pin.safety_reserve_tokens
        self.max_calls = max_calls
        self.request_timeout = float(request_timeout)
        self.decision_binding = copy.deepcopy(decision_binding) if decision_binding is not None else None

        self.calls = 0
        self._dispatch_seq = 0
        self.unresolved: dict[str, Any] | None = None
        self.last_receipt: dict[str, Any] | None = None
        self.observation = threading.local()
        self.lock = threading.Lock()
        self.gate = threading.BoundedSemaphore(1)

    def prepare(self, *, check: Callable[[], None] = lambda: None) -> dict[str, Any]:
        """Read-only pre-dispatch authorization check against the live registry (zero network, zero secret lookup)."""
        check()
        if self.unresolved is not None:
            raise InferenceUnresolved("Previous API provider inference is unresolved", self.unresolved)
        if self._registry is not None:
            from rea_api_provider_runtime import verify_pinned_api_provider_continuation
            return verify_pinned_api_provider_continuation(
                self.pin,
                self._registry,
                allow_disabled_for_roles_test_only=self._allow_disabled_for_roles_test_only,
            )
        return {
            "state": "pinned_api_provider_ready",
            "instance_id": self.pin.instance_id,
            "account_id": self.pin.account_id,
            "secret_ref_id": self.pin.secret_id,
            "secret_ref_version": self.pin.secret_ref_version,
            "model": self.pin.raw_model_id,
        }

    def _resolve_pinned_secret(self) -> SecretLease:
        if self._secret_resolver is not None:
            return self._secret_resolver()
        assert self._registry is not None
        return self._registry.resolve_pinned_secret_version(
            instance_id=self.pin.instance_id,
            account_id=self.pin.account_id,
            secret_id=self.pin.secret_id,
            version=self.pin.secret_ref_version,
            pinned_origin=self.pin.canonical_origin,
            pinned_endpoint=self.pin.approved_binding,
        )

    @contextmanager
    def observing(self, callback: Callable[[dict[str, Any]], None]):
        prior = getattr(self.observation, "callback", None)
        self.observation.callback = callback
        try:
            yield
        finally:
            self.observation.callback = prior

    def _emit(self, event: Mapping[str, Any]) -> None:
        cb = getattr(self.observation, "callback", None)
        if cb:
            cb(copy.deepcopy(dict(event)))

    @property
    def identity(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "provider": self.provider,
            "protocol": PROTOCOL_OPENAI_CHAT_COMPLETIONS,
            "transport": TRANSPORT_ID,
            "instance_id": self.pin.instance_id,
            "account_id": self.pin.account_id,
            "secret_ref_id": self.pin.secret_id,
            "secret_ref_version": self.pin.secret_ref_version,
            "origin": self.pin.canonical_origin,
            "endpoint_path": self.pin.approved_binding.base_path + self.pin.approved_binding.endpoint_paths.chat_completions_path,
            "endpoint_binding_sha256": self.pin.approved_binding.binding_sha256(),
            "model": self.pin.raw_model_id,
            "structured_output_mode": self.pin.structured_output_mode,
            "authentication": "bound_bearer_api_key_ref",
            "reasoning_requested": self.pin.reasoning_effort,
            "input_context_budget": self.context,
            "output_token_limit": self.output_tokens,
            "safety_reserve_tokens": self.safety_reserve_tokens,
            "transfer": {
                "target_sha256": self.consent.target_sha256,
                "goal": self.consent.allow_goal,
                "task_scope": self.consent.allow_task_scope,
                "evidence_excerpts": self.consent.allow_excerpts,
            },
        }
        if self.decision_binding is not None:
            value["decision_binding"] = copy.deepcopy(self.decision_binding)
        if self._receipt_v2:
            value["receipt_schema"] = "rea.inference-outcome/2"
            value["definite_provider_rejection_receipt"] = True
        return value

    def _build_v2_terminal_receipt(self, receipt: Mapping[str, Any]) -> dict[str, Any]:
        """Project an `ankare.api-provider-receipt/1` into a `rea.inference-outcome/2` terminal witness."""
        pu = receipt.get("provider_reported_usage") if isinstance(receipt.get("provider_reported_usage"), Mapping) else {}
        in_tok = pu.get("prompt_tokens")
        out_tok = pu.get("completion_tokens")
        tot_tok = pu.get("total_tokens")
        r_tok = pu.get("reasoning_tokens")
        c_tok = pu.get("cached_input_tokens")
        usage = {
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "total_tokens": tot_tok,
            "output_tokens_details": {"reasoning_tokens": r_tok},
            "cached_input_tokens": c_tok,
        }
        usage_measurement = {
            "schema": "rea.usage-measurement/1",
            "input": "provider_reported" if type(in_tok) is int else "unavailable",
            "output": "provider_reported" if type(out_tok) is int else "unavailable",
            "total": "provider_reported" if type(tot_tok) is int else "unavailable",
            "reasoning": {
                "state": "exact" if type(r_tok) is int else "unavailable",
                "value": r_tok if type(r_tok) is int else None,
                "source": "openai_chat_completions.usage" if type(r_tok) is int else None,
            },
        }
        return {
            "schema": "rea.inference-outcome/2",
            "model": self.pin.raw_model_id,
            "provider": self.provider,
            "protocol": PROTOCOL_OPENAI_CHAT_COMPLETIONS,
            "provider_instance_id": receipt["provider_instance_id"],
            "account_id": receipt["account_id"],
            "secret_ref_id": receipt["secret_ref_id"],
            "secret_ref_version": receipt["secret_ref_version"],
            "canonical_origin": receipt["canonical_origin"],
            "endpoint_path": receipt["endpoint_path"],
            "endpoint_binding_sha256": receipt["endpoint_binding_sha256"],
            "structured_output_mode": receipt["structured_output_mode"],
            "requested_model": receipt["requested_model"],
            "response_observed_model": receipt["response_observed_model"],
            "model_id_matched": receipt["model_id_matched"],
            "attested_model": None,
            "actual_model_verified": False,
            "account_identity_attestation": receipt["account_identity_attestation"],
            "account_cryptographically_attested": False,
            "request_sha256": receipt["request_sha256"],
            "response_sha256": receipt["response_sha256"],
            "response_id": receipt["response_id"],
            "finish_reason": receipt["finish_reason"],
            "http_status": receipt["http_status"],
            "dispatch_stage": receipt["dispatch_stage"],
            "error_code": receipt["error_code"],
            "pinned_ip": receipt["pinned_ip"],
            "elapsed_seconds": receipt["elapsed_seconds"],
            "coordinator_reserved_tokens": receipt["coordinator_reserved_tokens"],
            "usage_status": pu.get("usage_status", "missing"),
            "usage": usage,
            "usage_measurement": usage_measurement,
            "cost": copy.deepcopy(receipt["cost"]),
            "api_provider_receipt": copy.deepcopy(dict(receipt)),
        }

    def _emit_v2_terminal(self, receipt: Mapping[str, Any]) -> dict[str, Any] | None:
        if not self._receipt_v2:
            return None
        terminal = self._build_v2_terminal_receipt(receipt)
        self._emit({"phase": "terminal_verified", "terminal_receipt": terminal})
        return terminal

    def _build_request_payload(
        self,
        projected_messages: list[dict[str, Any]],
        schema: Mapping[str, Any],
    ) -> dict[str, Any]:
        sys_content = projected_messages[0]["content"]
        if self.pin.structured_output_mode in ("json_object_prompt_guided", "prompt_only_strict_parse"):
            sys_content = sys_content + _prompt_guided_schema_instruction(schema)

        wire_messages = [
            {"role": "system", "content": sys_content},
            {"role": "user", "content": projected_messages[1]["content"]},
        ]

        payload: dict[str, Any] = {
            "model": self.pin.raw_model_id,
            "messages": wire_messages,
            "stream": False,
            "max_tokens": self._wire_max_output_tokens,
        }
        if self.pin.temperature is not None:
            payload["temperature"] = float(self.pin.temperature)
        eff_effort = self._probe_reasoning_effort if self._connection_test_mode else self.pin.reasoning_effort
        if eff_effort is not None:
            payload["reasoning_effort"] = eff_effort

        if self.pin.structured_output_mode == "json_schema_strict":
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "rea_decision",
                    "strict": True,
                    "schema": schema,
                },
            }
        elif self.pin.structured_output_mode == "json_object_prompt_guided":
            payload["response_format"] = {"type": "json_object"}
        # prompt_only_strict_parse intentionally omits response_format!

        return payload

    def describe_decision_request(self, messages, schema):
        projected = self.consent.project(list(messages), schema)
        payload = self._build_request_payload(projected, schema)
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > self.pin.input_budget_tokens:
            raise ValueError(
                f"API provider input budget exceeded ({len(body)} > {self.pin.input_budget_tokens})"
            )
        return body, payload["max_tokens"], self.safety_reserve_tokens

    def _build_receipt(
        self,
        *,
        attempt_id: str,
        call_ordinal: int,
        request_sha256: str,
        response_sha256: str | None,
        http_status: int | None,
        dispatch_stage: str,
        elapsed_seconds: float,
        response_id: str | None = None,
        response_observed_model: str | None = None,
        finish_reason: str | None = None,
        usage_info: Mapping[str, Any] | None = None,
        error_code: str | None = None,
        retry_after_seconds: int | None = None,
        pinned_ip: str | None = None,
        has_separate_reasoning_text: bool = False,
        model_not_found_proven: bool | None = None,
    ) -> dict[str, Any]:
        usage_dict = dict(usage_info) if usage_info is not None else _parse_provider_usage(None)
        cost_dict = _compute_honest_cost(self.pin.pricing, usage_dict)
        model_matched: bool | None = None
        if response_observed_model is not None:
            model_matched = response_observed_model == self.pin.raw_model_id
        receipt: dict[str, Any] = {
            "schema": RECEIPT_SCHEMA,
            "attempt_id": attempt_id,
            "call": call_ordinal,
            "observed_at_utc": self._clock(),
            "provider": self.provider,
            "protocol": PROTOCOL_OPENAI_CHAT_COMPLETIONS,
            "provider_instance_id": self.pin.instance_id,
            "account_id": self.pin.account_id,
            "secret_ref_id": self.pin.secret_id,
            "secret_ref_version": self.pin.secret_ref_version,
            "canonical_origin": self.pin.canonical_origin,
            "endpoint_path": self.pin.approved_binding.base_path + self.pin.approved_binding.endpoint_paths.chat_completions_path,
            "endpoint_binding_sha256": self.pin.approved_binding.binding_sha256(),
            "structured_output_mode": self.pin.structured_output_mode,
            "requested_model": self.pin.raw_model_id,
            "response_observed_model": response_observed_model,
            "model_id_matched": model_matched,
            "attested_model": None,
            "actual_model_verified": False,
            "account_identity_attestation": "bearer_key_ref_observed",
            "account_cryptographically_attested": False,
            "request_sha256": request_sha256,
            "response_sha256": response_sha256,
            "response_id": response_id,
            "finish_reason": finish_reason,
            "http_status": http_status,
            "dispatch_stage": dispatch_stage,
            "error_code": error_code,
            "retry_after_seconds": retry_after_seconds,
            "pinned_ip": pinned_ip,
            "elapsed_seconds": elapsed_seconds,
            "coordinator_reserved_tokens": None if self._connection_test_mode else self.context + self.output_tokens,
            "provider_reported_usage": usage_dict,
            "cost": cost_dict,
            "has_separate_reasoning_text": has_separate_reasoning_text,
        }
        from rea_request_budget import wire_reservation
        reservation = wire_reservation(request_sha256, self.provider)
        if reservation is not None:
            receipt["coordinator_reserved_tokens"] = reservation["tokens"]
            receipt["requested_max_output_tokens"] = reservation["requested_output_tokens"]
            receipt["budget_reservation"] = dict(reservation)
        if self._connection_test_mode:
            receipt["connection_test_mode"] = True
            receipt["requested_max_output_tokens"] = self._wire_max_output_tokens
            receipt["connection_test_output_cap_tokens"] = self._wire_max_output_tokens
            receipt["connection_test_role_waiver"] = self._allow_disabled_for_roles_test_only
            receipt["connection_test_reasoning_effort"] = self._probe_reasoning_effort
        if model_not_found_proven is not None:
            receipt["model_not_found_proven"] = model_not_found_proven
        self.last_receipt = copy.deepcopy(receipt)
        return receipt

    def complete(
        self,
        messages: Sequence[Mapping[str, Any]],
        schema: Mapping[str, Any] | None = None,
        *,
        tools: Any = None,
        check: Callable[[], None] = lambda: None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Execute ONE non-streaming schema-constrained decision completion.

        No retries, no silent fallback, no silent schema downgrade, and no tool execution.
        """
        if tools is not None or not isinstance(schema, Mapping):
            raise ValueError("OpenAICompatibleApiAdapter accepts one schema-constrained decision with tools=None only")
        started = time.monotonic()
        eff_timeout = self.request_timeout if timeout is None else float(timeout)
        if eff_timeout <= 0:
            raise ValueError("timeout must be positive")
        check()

        # Project strictly through existing CloudConsent boundary (never forwards arbitrary messages)
        raw_body, _, _ = self.describe_decision_request(messages, schema)
        request_sha256 = hashlib.sha256(raw_body).hexdigest()

        from rea_request_budget import wire_reservation
        wire_reservation(request_sha256, self.provider)

        while not self.gate.acquire(timeout=0.05):
            check()
            if time.monotonic() - started >= eff_timeout:
                raise TimeoutError("API provider queue deadline expired")

        try:
            check()
            if self.unresolved is not None:
                raise InferenceUnresolved("Previous API provider inference is unresolved", self.unresolved)

            with self.lock:
                if self.calls >= self.max_calls:
                    raise InferenceNotSent("API provider model call budget exhausted")
                self.calls += 1
                ordinal = self.calls

            attempt_id = f"att_{secrets.token_hex(16)}"
            self._emit(
                {
                    "phase": "prepared",
                    "attempt_id": attempt_id,
                    "call": ordinal,
                    "requested_model": self.pin.raw_model_id,
                    "request_sha256": request_sha256,
                }
            )

            dispatched = False

            def _on_before_send(pinned_ip: str, peer_port: int) -> None:
                nonlocal dispatched
                with self.lock:
                    self._dispatch_seq += 1
                dispatched = True
                self._emit(
                    {
                        "phase": "dispatch_started",
                        "attempt_id": attempt_id,
                        "call": ordinal,
                        "pinned_ip": pinned_ip,
                        "peer_port": peer_port,
                        "request_sha256": request_sha256,
                    }
                )

            try:
                remaining = eff_timeout - (time.monotonic() - started)
                resp = self._transport.request(
                    method="POST",
                    binding=self.pin.approved_binding,
                    endpoint_path=self.pin.approved_binding.endpoint_paths.chat_completions_path,
                    body_bytes=raw_body,
                    secret_resolver=self._resolve_pinned_secret,
                    max_response_bytes=MAX_COMPLETION_RESPONSE_BYTES,
                    timeout_seconds=max(0.05, remaining),
                    check=check,
                    before_send=_on_before_send,
                )
            except TransportSecretError as exc:
                # Proven pre-send credential failure (non-fallback, matches GeminiAdapter)
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=None,
                    http_status=401,
                    dispatch_stage="pre_send_secret_error",
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    error_code=exc.secret_error_code,
                )
                prov = {
                    "phase": "prepared",
                    "http_status": 401,
                    "error_code": "secret_unavailable",
                    "secret_error_code": exc.secret_error_code,
                    "request_sent": False,
                    "model": self.pin.raw_model_id,
                    "receipt": receipt,
                }
                self._emit(prov)
                raise ProviderRejected(
                    f"API provider bound credential unavailable before dispatch ({exc.secret_error_code})",
                    prov,
                ) from None
            except TransportPreSendError as exc:
                self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=None,
                    http_status=None,
                    dispatch_stage="pre_send_not_sent",
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    error_code=exc.code,
                )
                raise InferenceNotSent(f"API provider request not sent ({exc.code}): {exc.message}") from None
            except TransportRedirectError as exc:
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=None,
                    http_status=exc.http_status,
                    dispatch_stage="post_send_definite_rejection",
                    elapsed_seconds=exc.elapsed_seconds,
                    error_code="redirect_not_allowed",
                    pinned_ip=exc.pinned_ip,
                )
                prov = {
                    "phase": "rejected",
                    "http_status": exc.http_status,
                    "error_code": "redirect_not_allowed",
                    "model": self.pin.raw_model_id,
                    "receipt": receipt,
                }
                self._emit(prov)
                raise ProviderRejected(
                    f"API provider returned forbidden HTTP {exc.http_status} redirect",
                    prov,
                ) from None
            except TransportPostSendUnresolvedError as exc:
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=None,
                    http_status=exc.details.get("http_status"),
                    dispatch_stage="post_send_unresolved",
                    elapsed_seconds=round(time.monotonic() - started, 3),
                    error_code=exc.code,
                    pinned_ip=exc.details.get("pinned_ip"),
                )
                prov = {
                    "phase": "unresolved",
                    "error_code": exc.code,
                    "model": self.pin.raw_model_id,
                    "receipt": receipt,
                }
                self.unresolved = copy.deepcopy(prov)
                self._emit(prov)
                raise InferenceUnresolved(
                    f"API provider outcome unknown after dispatch ({exc.code})",
                    prov,
                ) from None
            except BaseException:
                if not dispatched:
                    with self.lock:
                        if self.calls == ordinal:
                            self.calls -= 1
                raise

            # HTTP response received (status is NOT 3xx)
            elapsed = round(time.monotonic() - started, 3)
            self._emit(
                {
                    "phase": "http_response",
                    "attempt_id": attempt_id,
                    "http_status": resp.status,
                    "response_sha256": resp.body_sha256,
                }
            )

            if resp.status != 200:
                self._handle_non_200_response(
                    resp=resp,
                    attempt_id=attempt_id,
                    ordinal=ordinal,
                    request_sha256=request_sha256,
                    elapsed=elapsed,
                )

            # Status 200: strict Content-Type & strict JSON parse
            if not _is_json_content_type(resp.content_type):
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    error_code="invalid_response_content_type",
                    pinned_ip=resp.pinned_ip,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "API provider returned non-JSON Content-Type on HTTP 200",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            try:
                data = strict_json_loads(resp.body_bytes, max_depth=MAX_JSON_DEPTH)
            except RegistryCorruptError as exc:
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    error_code=f"malformed_response_json_{exc.code}",
                    pinned_ip=resp.pinned_ip,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    f"API provider returned malformed JSON ({exc.code})",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                ) from None

            if not isinstance(data, dict):
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    error_code="invalid_response_envelope",
                    pinned_ip=resp.pinned_ip,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "API provider response root must be a JSON object",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            raw_resp_id = data.get("id")
            response_id = raw_resp_id[:128] if isinstance(raw_resp_id, str) and raw_resp_id else None
            raw_obs_model = data.get("model")
            observed_model = raw_obs_model if isinstance(raw_obs_model, str) and raw_obs_model else None
            usage_info = _parse_provider_usage(data.get("usage"))

            choices = data.get("choices")
            if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    usage_info=usage_info,
                    error_code="ambiguous_or_missing_choices",
                    pinned_ip=resp.pinned_ip,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "API provider response must contain exactly one choice",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            choice = choices[0]
            finish_reason = choice.get("finish_reason") if isinstance(choice.get("finish_reason"), str) else None
            message = choice.get("message")
            if not isinstance(message, dict):
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="missing_choice_message",
                    pinned_ip=resp.pinned_ip,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "API provider choice is missing message object",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            has_separate_reasoning = bool(
                message.get("reasoning_content") or message.get("reasoning") or message.get("thinking")
            )

            # Reject unexpected tool_calls / function_call (NEVER execute!)
            if message.get("tool_calls") or message.get("function_call") or finish_reason in ("tool_calls", "function_call"):
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="unexpected_tool_call_in_decision_role",
                    pinned_ip=resp.pinned_ip,
                    has_separate_reasoning_text=has_separate_reasoning,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "unexpected_tool_call_in_decision_role",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            # Reject explicit refusal or content_filter
            if message.get("refusal") or finish_reason == "content_filter":
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="model_refusal",
                    pinned_ip=resp.pinned_ip,
                    has_separate_reasoning_text=has_separate_reasoning,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "model_refusal",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            # Reject truncated output (finish_reason == 'length')
            if finish_reason == "length":
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="output_truncated_length",
                    pinned_ip=resp.pinned_ip,
                    has_separate_reasoning_text=has_separate_reasoning,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "output_truncated_length",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            if finish_reason != "stop":
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="unexpected_finish_reason",
                    pinned_ip=resp.pinned_ip,
                    has_separate_reasoning_text=has_separate_reasoning,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    f"Unexpected finish_reason {finish_reason!r}",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            # Model identity mismatch policy (fail closed by default; optional explicit alias recording)
            if observed_model is not None and observed_model != self.pin.raw_model_id and self.pin.strict_model_id_match:
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="model_identity_mismatch",
                    pinned_ip=resp.pinned_ip,
                    has_separate_reasoning_text=has_separate_reasoning,
                )
                self._emit_v2_terminal(receipt)
                prov = {
                    "phase": "completed",
                    "error_code": "model_identity_mismatch",
                    "requested_model": self.pin.raw_model_id,
                    "response_observed_model": observed_model,
                    "attested_model": None,
                    "actual_model_verified": False,
                    "receipt": receipt,
                }
                self._emit(prov)
                raise ProviderRejected(
                    "Provider returned a different model identity than requested",
                    prov,
                )

            # Strict deterministic JSON parse + authoritative local schema validate()
            # NEVER promotes reasoning_content / hidden fields into decision content!
            raw_content = message.get("content")
            if not isinstance(raw_content, str):
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="missing_message_content",
                    pinned_ip=resp.pinned_ip,
                    has_separate_reasoning_text=has_separate_reasoning,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    "API provider message content is missing or non-string",
                    {"model": self.pin.raw_model_id, "transport": self.identity, "receipt": receipt},
                )

            try:
                value = _extract_deterministic_json_content(
                    raw_content,
                    structured_output_mode=self.pin.structured_output_mode,
                )
                validate(value, schema)
            except (ValueError, TypeError) as exc:
                receipt = self._build_receipt(
                    attempt_id=attempt_id,
                    call_ordinal=ordinal,
                    request_sha256=request_sha256,
                    response_sha256=resp.body_sha256,
                    http_status=200,
                    dispatch_stage="post_send_completed",
                    elapsed_seconds=elapsed,
                    response_id=response_id,
                    response_observed_model=observed_model,
                    finish_reason=finish_reason,
                    usage_info=usage_info,
                    error_code="decision_schema_validation_failed",
                    pinned_ip=resp.pinned_ip,
                    has_separate_reasoning_text=has_separate_reasoning,
                )
                self._emit_v2_terminal(receipt)
                raise ModelOutputError(
                    str(exc),
                    {
                        "content": redact_text(raw_content[:8000]),
                        "model": self.pin.raw_model_id,
                        "response_observed_model": observed_model,
                        "transport": self.identity,
                        "usage": usage_info,
                        "finish_reason": finish_reason,
                        "receipt": receipt,
                    },
                ) from exc

            receipt = self._build_receipt(
                attempt_id=attempt_id,
                call_ordinal=ordinal,
                request_sha256=request_sha256,
                response_sha256=resp.body_sha256,
                http_status=200,
                dispatch_stage="post_send_completed",
                elapsed_seconds=elapsed,
                response_id=response_id,
                response_observed_model=observed_model,
                finish_reason=finish_reason,
                usage_info=usage_info,
                error_code=None,
                pinned_ip=resp.pinned_ip,
                has_separate_reasoning_text=has_separate_reasoning,
            )
            terminal_receipt = self._emit_v2_terminal(receipt)
            completed_prov = {
                "phase": "completed",
                "attempt_id": attempt_id,
                "requested_model": self.pin.raw_model_id,
                "response_observed_model": observed_model,
                "attested_model": None,
                "actual_model_verified": False,
                "account_identity_attestation": "bearer_key_ref_observed",
                "account_cryptographically_attested": False,
                "finish_reason": finish_reason,
                "response_id": response_id,
                "request_sha256": request_sha256,
                "response_sha256": resp.body_sha256,
                "receipt": receipt,
            }
            if terminal_receipt is not None:
                completed_prov["terminal_receipt"] = terminal_receipt
            self._emit(completed_prov)
            return {
                "value": value,
                "model": self.pin.raw_model_id,
                "response_observed_model": observed_model,
                "transport": self.identity,
                "provenance": completed_prov,
                "usage": usage_info,
                "cost": receipt["cost"],
                "receipt": receipt,
                "call": ordinal,
                "elapsed": elapsed,
            }
        finally:
            self.gate.release()

    def _handle_non_200_response(
        self,
        *,
        resp: HttpTransportResponse,
        attempt_id: str,
        ordinal: int,
        request_sha256: str,
        elapsed: float,
    ) -> None:
        status = resp.status
        model_missing_proven: bool | None = None
        if status in (401, 403):
            code = "auth_rejected_401" if status == 401 else "auth_forbidden_403"
            msg = f"API provider rejected authentication/authorization (HTTP {status})"
        elif status == 429:
            code = "rate_limited_429"
            msg = "API provider rate limit or quota exceeded (HTTP 429)"
        elif status == 404:
            model_missing_proven = _error_body_proves_model_missing(resp)
            code = "model_not_found" if model_missing_proven else "endpoint_not_found_404"
            msg = (
                "API provider reported model not found (HTTP 404)"
                if model_missing_proven
                else "API provider returned HTTP 404 without proving model missing (check base_url/path)"
            )
        elif status in (400, 422):
            code = _error_body_indicates_structured_output_or_context(resp)
            msg = f"API provider rejected request (HTTP {status}, {code}); no silent downgrade performed"
        elif 500 <= status <= 599:
            code = "upstream_server_error_5xx"
            msg = f"API provider upstream server error (HTTP {status})"
        else:
            code = f"provider_http_{status}"
            msg = f"API provider rejected request (HTTP {status})"

        receipt = self._build_receipt(
            attempt_id=attempt_id,
            call_ordinal=ordinal,
            request_sha256=request_sha256,
            response_sha256=resp.body_sha256,
            http_status=status,
            dispatch_stage="post_send_definite_rejection",
            elapsed_seconds=elapsed,
            error_code=code,
            retry_after_seconds=resp.retry_after_seconds,
            pinned_ip=resp.pinned_ip,
            model_not_found_proven=model_missing_proven,
        )
        prov: dict[str, Any] = {
            "phase": "rejected",
            "http_status": status,
            "error_code": code,
            "model": self.pin.raw_model_id,
            "retry_after_seconds": resp.retry_after_seconds,
            "request_sent": True,
            "receipt": receipt,
        }
        if model_missing_proven is not None:
            prov["model_not_found_proven"] = model_missing_proven
        self._emit(prov)
        raise ProviderRejected(msg, prov)
