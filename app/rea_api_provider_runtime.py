"""Phase 1C production runtime wiring, frozen run-pin contract, 1D diagnostics, and SQLite SecretReferenceGuard.

Strictly vendor-neutral: zero hardcoded provider vendors, URLs, or model catalogs.
Connects Phase 1A/1B `ApiProviderRegistry`, `SecretStore`, `HardenedApiTransport`, and
`OpenAICompatibleApiAdapter` to AnkaRe's production role policy, RunCoordinator,
MeteredAdapter, rea.inference-outcome/2 receipts, and authoritative SQLite reference lifecycle.
"""
from __future__ import annotations

from contextlib import ExitStack, closing, contextmanager
import copy
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Callable, Iterator, Mapping, Sequence

from rea_api_provider_registry import (
    ApiProviderRegistry,
    DEFAULT_SAFETY_MARGIN_TOKENS,
    MAX_CONTEXT_TOKENS,
    MAX_OUTPUT_TOKENS,
    MAX_RAW_MODEL_ID_CHARS,
    MIN_CONTEXT_TOKENS,
    MIN_OUTPUT_TOKENS,
    ModelCatalogEntry,
    ModelPricing,
    PROTOCOL_OPENAI_CHAT_COMPLETIONS,
    ProviderAccount,
    ProviderInstance,
    RegistryError,
    RegistrySnapshot,
    ReferenceCheckResult,
    VALID_AVAILABILITY_STATES,
    VALID_CAPABILITY_PROVENANCES,
    VALID_CAPACITY_PROVENANCES,
    VALID_DISCOVERY_SOURCES,
    VALID_PRICING_PROVENANCES,
    VALID_REASONING_EFFORTS,
    VALID_REASONING_MODES,
    evaluate_production_run_admission,
    strict_json_loads,
)
from rea_api_secrets import LinuxLibsecretBackend, SecretStore
from rea_api_transport import HardenedApiTransport
from rea_api_url_policy import ApprovedEndpointBinding, UrlPolicyError
from rea_cloud_adapter import CloudConsent
from rea_inference import ProviderRejected
from rea_operations import fingerprint
from rea_openai_compatible_adapter import (
    ApiProviderEndpointPin,
    OpenAICompatibleApiAdapter,
    TRANSPORT_ID,
)
from rea_task_store import JOURNAL_TABLES, RecoveryRequired

API_PROVIDER_FAMILY = "api_provider"
API_PROVIDER_CLOUD_SAFETY_RESERVE = 512

_INSTANCE_ID_RE = re.compile(r"^prov_[0-9a-f]{32}$")
_ACCOUNT_ID_RE = re.compile(r"^acct_[0-9a-f]{32}$")
_CATALOG_ID_RE = re.compile(r"^cat_[0-9a-f]{32}$")
_SECRET_ID_RE = re.compile(r"^sec_[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")

_VALID_RUN_STATES = frozenset((
    "waiting",
    "running",
    "paused",
    "resuming",
    "completed",
    "failed",
    "approval_required",
    "unknown",
    "cancelled",
))
_ACTIVE_RUN_STATES = frozenset((
    "waiting",
    "running",
    "paused",
    "resuming",
    "failed",
    "approval_required",
    "unknown",
))
_ACTIVE_TASK_STATES = frozenset((
    "waiting",
    "running",
    "failed",
    "approval_required",
    "unknown",
))
_CANCEL_BLOCKING_TASK_STATES = frozenset((
    "running",
    "approval_required",
    "unknown",
))
_REQUIRED_SQLITE_TABLES = frozenset(("durable_runs", "durable_tasks", "durable_checkpoints", "evidence"))

API_PROVIDER_PROFILE_BASE_KEYS = frozenset((
    "provider",
    "protocol",
    "base",
    "model",
    "context",
    "output_tokens",
    "safety_reserve_tokens",
    "instance_id",
    "account_id",
    "catalog_entry_id",
    "secret_ref_id",
    "secret_ref_version",
    "registry_dir",
    "registry_revision",
    "catalog_generation",
    "approved_binding",
    "endpoint_binding_sha256",
    "structured_output_mode",
    "temperature",
    "temperature_supported",
    "reasoning_mode",
    "reasoning_effort",
    "reasoning_allowed_efforts",
    "pricing",
    "strict_model_id_match",
    "capability_provenance",
    "display_metadata",
))
API_PROVIDER_PROFILE_MODERN_KEYS = API_PROVIDER_PROFILE_BASE_KEYS | frozenset((
    "transport",
    "capability_snapshot",
    "capability_sha256",
))

_FORBIDDEN_PROFILE_SECRET_KEYS = frozenset((
    "api_key",
    "apikey",
    "raw_secret",
    "secret",
    "masked_hint",
    "key_fingerprint_sha256",
    "fingerprint_salt",
    "authorization",
    "bearer_token",
    "access_token",
    "refresh_token",
))


def _assert_no_secret_fields(obj: Any, path: str = "$") -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in _FORBIDDEN_PROFILE_SECRET_KEYS:
                raise ValueError(f"Forbidden secret/fingerprint field {k!r} at {path}")
            _assert_no_secret_fields(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_secret_fields(item, f"{path}[{idx}]")


# ---------------------------------------------------------------------------
# Scoped Production Runtime Context (Dependency Injection without Global Patching)
# ---------------------------------------------------------------------------


@dataclass
class ApiProviderRuntimeContext:
    """Explicit runtime composition context binding registry directories to registries and transports."""

    registries: dict[str, ApiProviderRegistry]
    transport: HardenedApiTransport | None = None
    transport_factory: Callable[[], HardenedApiTransport] | None = None
    secret_store_factory: Callable[[], SecretStore] | None = None
    receipt_v2: bool = True

    def __init__(
        self,
        *,
        registries: Mapping[str | Path, ApiProviderRegistry] | None = None,
        transport: HardenedApiTransport | None = None,
        transport_factory: Callable[[], HardenedApiTransport] | None = None,
        secret_store_factory: Callable[[], SecretStore] | None = None,
        receipt_v2: bool = True,
    ):
        self.registries = {}
        if registries:
            for k, reg in registries.items():
                self.registries[str(Path(k).resolve())] = reg
        self.transport = transport
        self.transport_factory = transport_factory
        self.secret_store_factory = secret_store_factory
        self.receipt_v2 = bool(receipt_v2)

    def get_registry(self, registry_dir: str | Path) -> ApiProviderRegistry:
        resolved = str(Path(registry_dir).resolve())
        if resolved in self.registries:
            return self.registries[resolved]
        store = self.secret_store_factory() if self.secret_store_factory is not None else default_secret_store()
        return ApiProviderRegistry(directory=Path(resolved), secret_store=store)

    def get_transport(self) -> HardenedApiTransport:
        if self.transport is not None:
            return self.transport
        if self.transport_factory is not None:
            return self.transport_factory()
        return HardenedApiTransport()


_RUNTIME_TLS = threading.local()


def current_api_provider_runtime_context() -> ApiProviderRuntimeContext | None:
    stack = getattr(_RUNTIME_TLS, "stack", None)
    if stack:
        return stack[-1]
    return None


@contextmanager
def api_provider_runtime_scope(context: ApiProviderRuntimeContext) -> Iterator[ApiProviderRuntimeContext]:
    """Bind an explicit `ApiProviderRuntimeContext` on the current thread (no global mutation)."""
    if not isinstance(context, ApiProviderRuntimeContext):
        raise TypeError("context must be an ApiProviderRuntimeContext")
    stack = getattr(_RUNTIME_TLS, "stack", None)
    if stack is None:
        stack = []
        _RUNTIME_TLS.stack = stack
    stack.append(context)
    try:
        yield context
    finally:
        stack.pop()


def default_secret_store() -> SecretStore:
    """Create the channel-isolated default OS SecretStore without reading any secrets."""
    channel = (os.environ.get("REHKC_CHANNEL") or "").strip().lower()
    service = "ankare.dev.api_provider" if channel == "dev" else "ankare.api_provider"
    return SecretStore(backend=LinuxLibsecretBackend(), service_name=service)


# ---------------------------------------------------------------------------
# Frozen Profile Construction, Pin Reconstruction, and Validation (GATE-1C-04)
# ---------------------------------------------------------------------------


def build_api_provider_profile(
    snapshot: RegistrySnapshot,
    *,
    registry_dir: str | Path,
    instance_id: str,
    account_id: str,
    raw_model_id: str,
    safety_reserve_tokens: int = API_PROVIDER_CLOUD_SAFETY_RESERVE,
    temperature: float | None = None,
    reasoning_effort: str | None = None,
    strict_model_id_match: bool = True,
    enrich: bool = True,
) -> dict[str, Any]:
    """Freeze a validated, admission-checked `api_provider` role profile from an immutable `RegistrySnapshot`.

    Strictly secret-free: stores opaque `instance_id`, `account_id`, `secret_ref_id`,
    `secret_ref_version`, `approved_binding`, and `endpoint_binding_sha256` only.
    Never infers identity from display names and never fabricates unknown capacities or pricing.
    """
    reg_path = Path(registry_dir)
    if not reg_path.is_absolute():
        raise ValueError("api_provider registry_dir must be an absolute path")
    if snapshot.revision < 1:
        raise ValueError("api_provider profile requires a committed registry snapshot (revision >= 1)")

    inst = snapshot.get_instance(instance_id)
    if inst is None:
        raise ValueError(f"Provider instance {instance_id!r} not found in snapshot")
    acct = snapshot.get_account(account_id)
    if acct is None or acct.instance_id != inst.instance_id:
        raise ValueError("Account not found under provider instance")
    entry = next(
        (e for e in snapshot.catalog_for_account(instance_id, account_id) if e.raw_model_id == raw_model_id),
        None,
    )
    if entry is None:
        raise ValueError(f"Model {raw_model_id!r} not found in account-scoped catalog")

    pin = ApiProviderEndpointPin.from_registry_snapshot(
        snapshot,
        instance_id=instance_id,
        account_id=account_id,
        raw_model_id=raw_model_id,
        temperature=temperature,
        reasoning_effort=reasoning_effort,
        safety_reserve_tokens=safety_reserve_tokens,
        strict_model_id_match=strict_model_id_match,
    )
    profile: dict[str, Any] = {
        "provider": API_PROVIDER_FAMILY,
        "protocol": inst.protocol,
        "base": pin.base_url,
        "model": pin.raw_model_id,
        "context": pin.context,
        "output_tokens": pin.output_tokens,
        "safety_reserve_tokens": pin.safety_reserve_tokens,
        "instance_id": pin.instance_id,
        "account_id": pin.account_id,
        "catalog_entry_id": entry.catalog_entry_id,
        "secret_ref_id": pin.secret_id,
        "secret_ref_version": pin.secret_ref_version,
        "registry_dir": str(reg_path.resolve()),
        "registry_revision": snapshot.revision,
        "catalog_generation": entry.discovery_generation,
        "approved_binding": pin.approved_binding.to_dict(),
        "endpoint_binding_sha256": pin.approved_binding.binding_sha256(),
        "structured_output_mode": pin.structured_output_mode,
        "temperature": pin.temperature,
        "temperature_supported": pin.temperature_supported,
        "reasoning_mode": pin.reasoning_mode,
        "reasoning_effort": pin.reasoning_effort,
        "reasoning_allowed_efforts": list(pin.reasoning_allowed_efforts),
        "pricing": pin.pricing.to_dict(),
        "strict_model_id_match": pin.strict_model_id_match,
        "capability_provenance": {
            "context_window_provenance": entry.capabilities.context_window_provenance,
            "max_output_provenance": entry.capabilities.max_output_provenance,
            "structured_output_provenance": entry.capabilities.structured_output_provenance,
            "reasoning_provenance": entry.capabilities.reasoning_provenance,
            "pricing_provenance": entry.pricing.pricing_provenance,
            "availability_state": entry.availability_state,
            "discovery_source": entry.discovery_source,
        },
        "display_metadata": {
            "instance_display_name": inst.display_name,
            "account_display_label": acct.display_label,
            "model_display_name": entry.display_name,
        },
    }
    if enrich:
        from rea_model_capabilities import enrich_profile
        profile = enrich_profile(profile)
    return profile


def build_api_provider_connection_test_profile(
    snapshot: RegistrySnapshot,
    *,
    registry_dir: str | Path,
    instance_id: str,
    account_id: str,
    raw_model_id: str,
    safety_reserve_tokens: int = API_PROVIDER_CLOUD_SAFETY_RESERVE,
    temperature: float | None = None,
    reasoning_effort: str | None = None,
    strict_model_id_match: bool = True,
    enrich: bool = True,
) -> dict[str, Any]:
    """Build a bounded connection-test-only profile (FIND-LIVE-03).

    Uses `evaluate_connection_test_admission` so an operator may explicitly test a valid,
    capability-declared registered model before enabling `enabled_for_roles=True`.
    Production role assignment, `build_api_provider_profile`, and normal run dispatch
    continue to enforce `evaluate_production_run_admission` (`enabled_for_roles=True`) fail-closed.
    """
    reg_path = Path(registry_dir)
    if not reg_path.is_absolute():
        raise ValueError("api_provider registry_dir must be an absolute path")
    if snapshot.revision < 1:
        raise ValueError("api_provider profile requires a committed registry snapshot (revision >= 1)")

    inst = snapshot.get_instance(instance_id)
    if inst is None:
        raise ValueError(f"Provider instance {instance_id!r} not found in snapshot")
    acct = snapshot.get_account(account_id)
    if acct is None or acct.instance_id != inst.instance_id:
        raise ValueError("Account not found under provider instance")
    entry = next(
        (e for e in snapshot.catalog_for_account(instance_id, account_id) if e.raw_model_id == raw_model_id),
        None,
    )
    if entry is None:
        raise ValueError(f"Model {raw_model_id!r} not found in account-scoped catalog")

    pin = ApiProviderEndpointPin.from_registry_snapshot(
        snapshot,
        instance_id=instance_id,
        account_id=account_id,
        raw_model_id=raw_model_id,
        temperature=temperature,
        reasoning_effort=reasoning_effort,
        safety_reserve_tokens=safety_reserve_tokens,
        strict_model_id_match=strict_model_id_match,
        _allow_disabled_for_roles_test_only=True,
    )
    profile: dict[str, Any] = {
        "provider": API_PROVIDER_FAMILY,
        "protocol": inst.protocol,
        "base": pin.base_url,
        "model": pin.raw_model_id,
        "context": pin.context,
        "output_tokens": pin.output_tokens,
        "safety_reserve_tokens": pin.safety_reserve_tokens,
        "instance_id": pin.instance_id,
        "account_id": pin.account_id,
        "catalog_entry_id": entry.catalog_entry_id,
        "secret_ref_id": pin.secret_id,
        "secret_ref_version": pin.secret_ref_version,
        "registry_dir": str(reg_path.resolve()),
        "registry_revision": snapshot.revision,
        "catalog_generation": entry.discovery_generation,
        "approved_binding": pin.approved_binding.to_dict(),
        "endpoint_binding_sha256": pin.approved_binding.binding_sha256(),
        "structured_output_mode": pin.structured_output_mode,
        "temperature": pin.temperature,
        "temperature_supported": pin.temperature_supported,
        "reasoning_mode": pin.reasoning_mode,
        "reasoning_effort": pin.reasoning_effort,
        "reasoning_allowed_efforts": list(pin.reasoning_allowed_efforts),
        "pricing": pin.pricing.to_dict(),
        "strict_model_id_match": pin.strict_model_id_match,
        "capability_provenance": {
            "context_window_provenance": entry.capabilities.context_window_provenance,
            "max_output_provenance": entry.capabilities.max_output_provenance,
            "structured_output_provenance": entry.capabilities.structured_output_provenance,
            "reasoning_provenance": entry.capabilities.reasoning_provenance,
            "pricing_provenance": entry.pricing.pricing_provenance,
            "availability_state": entry.availability_state,
            "discovery_source": entry.discovery_source,
        },
        "display_metadata": {
            "instance_display_name": inst.display_name,
            "account_display_label": acct.display_label,
            "model_display_name": entry.display_name,
        },
    }
    if enrich:
        from rea_model_capabilities import enrich_profile
        profile = enrich_profile(profile)
    return profile


def pin_from_api_provider_profile(profile: Mapping[str, Any]) -> ApiProviderEndpointPin:
    """Reconstruct and strictly validate an immutable `ApiProviderEndpointPin` from a frozen role profile."""
    if not isinstance(profile, Mapping) or profile.get("provider") != API_PROVIDER_FAMILY:
        raise ValueError("Invalid api_provider profile")
    _assert_no_secret_fields(profile)

    if profile.get("protocol") != PROTOCOL_OPENAI_CHAT_COMPLETIONS:
        raise ValueError(f"Unsupported api_provider protocol {profile.get('protocol')!r}")
    for key, regex in (
        ("instance_id", _INSTANCE_ID_RE),
        ("account_id", _ACCOUNT_ID_RE),
        ("catalog_entry_id", _CATALOG_ID_RE),
        ("secret_ref_id", _SECRET_ID_RE),
        ("endpoint_binding_sha256", _HEX64_RE),
    ):
        val = profile.get(key)
        if not isinstance(val, str) or not regex.fullmatch(val):
            raise ValueError(f"Invalid api_provider profile field {key!r}")

    reg_dir = profile.get("registry_dir")
    if not isinstance(reg_dir, str) or not reg_dir or "\0" in reg_dir or not Path(reg_dir).is_absolute():
        raise ValueError("api_provider profile requires an absolute registry_dir")
    if type(profile.get("registry_revision")) is not int or profile["registry_revision"] < 1:
        raise ValueError("api_provider profile requires registry_revision >= 1")
    if type(profile.get("catalog_generation")) is not int or profile["catalog_generation"] < 0:
        raise ValueError("api_provider profile requires catalog_generation >= 0")

    raw_binding = profile.get("approved_binding")
    if not isinstance(raw_binding, Mapping):
        raise ValueError("api_provider profile missing approved_binding")
    try:
        binding = ApprovedEndpointBinding.from_dict(raw_binding)
    except (UrlPolicyError, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid api_provider approved_binding: {exc}") from None

    if binding.binding_sha256() != profile["endpoint_binding_sha256"]:
        raise ValueError("api_provider endpoint_binding_sha256 mismatch")
    if profile.get("base") != binding.canonical_base_url:
        raise ValueError("api_provider base URL does not match approved_binding canonical_base_url")

    raw_pricing = profile.get("pricing")
    if not isinstance(raw_pricing, Mapping):
        raise ValueError("api_provider profile missing pricing")
    if not isinstance(raw_pricing.get("pricing_provenance"), str):
        raise ValueError("Invalid api_provider pricing_provenance")
    try:
        pricing = ModelPricing.from_dict(raw_pricing)
    except (RegistryError, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid api_provider pricing: {exc}") from None

    raw_efforts = profile.get("reasoning_allowed_efforts")
    if (not isinstance(raw_efforts, list)
            or any(not isinstance(e, str) or e not in VALID_REASONING_EFFORTS for e in raw_efforts)
            or len(set(raw_efforts)) != len(raw_efforts)):
        raise ValueError("Invalid api_provider reasoning_allowed_efforts")
    reasoning_mode = profile.get("reasoning_mode")
    if reasoning_mode is not None and (not isinstance(reasoning_mode, str) or reasoning_mode not in VALID_REASONING_MODES):
        raise ValueError("Invalid api_provider reasoning_mode")
    if raw_efforts and reasoning_mode != "openai_reasoning_effort":
        raise ValueError("api_provider reasoning_allowed_efforts requires openai_reasoning_effort")
    if profile.get("reasoning_effort") is not None and not isinstance(profile["reasoning_effort"], str):
        raise ValueError("Invalid api_provider reasoning_effort")
    if not isinstance(profile.get("structured_output_mode"), str):
        raise ValueError("Invalid api_provider structured_output_mode")
    temp = profile.get("temperature")
    if temp is not None and (type(temp) not in (int, float) or not 0 <= temp <= 2):
        raise ValueError("Invalid api_provider temperature")

    temp_supported = profile.get("temperature_supported")
    if temp_supported is not None and type(temp_supported) is not bool:
        raise ValueError("api_provider temperature_supported must be bool or None")

    cap_prov = profile.get("capability_provenance")
    provenance_values = {
        "context_window_provenance": VALID_CAPACITY_PROVENANCES,
        "max_output_provenance": VALID_CAPACITY_PROVENANCES,
        "structured_output_provenance": VALID_CAPABILITY_PROVENANCES,
        "reasoning_provenance": VALID_CAPABILITY_PROVENANCES,
        "pricing_provenance": VALID_PRICING_PROVENANCES,
        "availability_state": VALID_AVAILABILITY_STATES,
        "discovery_source": VALID_DISCOVERY_SOURCES,
    }
    if not isinstance(cap_prov, Mapping) or set(cap_prov) != set(provenance_values):
        raise ValueError("api_provider capability_provenance is incomplete or invalid")
    for key, allowed in provenance_values.items():
        value = cap_prov[key]
        if not isinstance(value, str) or value not in allowed:
            raise ValueError(f"Invalid api_provider capability_provenance.{key}")
    if cap_prov["context_window_provenance"] == "unknown":
        raise ValueError("api_provider profile cannot admit unknown context_window_provenance")
    if cap_prov["max_output_provenance"] == "unknown":
        raise ValueError("api_provider profile cannot admit unknown max_output_provenance")
    if cap_prov["structured_output_provenance"] in ("unknown", "unsupported"):
        raise ValueError("api_provider profile cannot admit unknown/unsupported structured_output_provenance")
    if cap_prov["availability_state"] in ("disabled_by_user", "missing_from_remote"):
        raise ValueError("api_provider profile cannot admit disabled or missing model")

    disp = profile.get("display_metadata")
    expected_disp_keys = frozenset(("instance_display_name", "account_display_label", "model_display_name"))
    if not isinstance(disp, Mapping) or set(disp) != expected_disp_keys or any(
        not isinstance(v, str) or not v.strip() or len(v) > 120 for v in disp.values()
    ):
        raise ValueError("api_provider display_metadata is invalid")

    return ApiProviderEndpointPin(
        instance_id=profile["instance_id"],
        account_id=profile["account_id"],
        secret_id=profile["secret_ref_id"],
        secret_ref_version=profile["secret_ref_version"],
        approved_binding=binding,
        raw_model_id=profile["model"],
        structured_output_mode=profile["structured_output_mode"],
        context=profile["context"],
        output_tokens=profile["output_tokens"],
        safety_reserve_tokens=profile["safety_reserve_tokens"],
        temperature=profile["temperature"],
        temperature_supported=temp_supported,
        reasoning_mode=profile["reasoning_mode"],
        reasoning_effort=profile["reasoning_effort"],
        reasoning_allowed_efforts=tuple(raw_efforts),
        pricing=pricing,
        strict_model_id_match=profile["strict_model_id_match"],
    )


def validate_api_provider_profile(
    profile: Mapping[str, Any],
    *,
    modern: bool = True,
    transfer: Mapping[str, Any] | None = None,
) -> ApiProviderEndpointPin:
    """Strict validator invoked by `rea_role_policy._validate_profile_entry`."""
    expected_keys = API_PROVIDER_PROFILE_MODERN_KEYS if modern else API_PROVIDER_PROFILE_BASE_KEYS
    if not isinstance(profile, Mapping) or set(profile) != expected_keys:
        raise ValueError("Invalid api_provider profile fields")
    pin = pin_from_api_provider_profile(profile)
    if transfer is not None and (not transfer.get("allow_goal") or not transfer.get("allow_task_scope")):
        raise ValueError("API provider external transfer requires explicit goal and task-scope consent")
    return pin


# ---------------------------------------------------------------------------
# Pinned Run Continuation Verification (Registry Mutation vs Active Pin Policy)
# ---------------------------------------------------------------------------


def verify_pinned_api_provider_continuation(
    pin: ApiProviderEndpointPin,
    registry: ApiProviderRegistry,
    *,
    allow_retained_secret_version: bool = True,
    allow_disabled_for_roles_test_only: bool = False,
) -> dict[str, Any]:
    """Verify whether a frozen run pin is still authorized to dispatch against the live registry.

    Explicit continuation policy (authorization revocation always wins; no silent rebind):
    - Display name/label/notes rename: ALLOWED (identity is opaque IDs, not display names).
    - Key rotation (`v1 -> v2`) while `v1` remains in `retained_secret_refs` and endpoint/enablement
      are unchanged: ALLOWED using exact pinned `v1` (never silently upgrades to `v2`).
    - Instance disabled or deleted: FAIL CLOSED (`pin_revoked_instance_disabled` / `pin_revoked_instance_missing`).
    - Account disabled or deleted: FAIL CLOSED (`pin_revoked_account_disabled` / `pin_revoked_account_missing`).
    - Endpoint tuple/origin/network policy changed or `binding_state != 'bound'`: FAIL CLOSED
      (`pin_revoked_endpoint_binding_changed`).
    - Pinned secret version missing from both active and retained refs: FAIL CLOSED
      (`pin_revoked_secret_version_missing`).
    - Model deleted, disabled, missing_from_remote, or capacity shrunk below pinned context/output:
      FAIL CLOSED (`pin_revoked_model_*` / `pin_revoked_capacity_exceeded`).

    Performs ZERO network I/O and ZERO secret store lookups.
    """
    def _reject(code: str, message: str) -> None:
        raise ProviderRejected(
            message,
            {
                "phase": "prepared",
                "error_code": code,
                "request_sent": False,
                "revoked": True,
                "model": pin.raw_model_id,
                "instance_id": pin.instance_id,
                "account_id": pin.account_id,
                "secret_ref_id": pin.secret_id,
                "secret_ref_version": pin.secret_ref_version,
            },
        )

    try:
        snap = registry.load_snapshot()
    except RegistryError as exc:
        _reject("pin_revoked_registry_unavailable", f"API provider registry unavailable ({exc.code})")
        raise AssertionError("unreachable")

    inst = snap.get_instance(pin.instance_id)
    if inst is None:
        _reject("pin_revoked_instance_missing", "Pinned API provider instance was deleted; refusing silent rebind")
    if not inst.enabled:
        _reject("pin_revoked_instance_disabled", "Pinned API provider instance is disabled; authorization revoked")
    if inst.protocol != PROTOCOL_OPENAI_CHAT_COMPLETIONS:
        _reject("pin_revoked_protocol_changed", "Pinned API provider protocol changed")
    if inst.approved_endpoint_binding != pin.approved_binding:
        _reject(
            "pin_revoked_endpoint_binding_changed",
            "Pinned API provider endpoint tuple changed; refusing in-flight rebind",
        )

    acct = snap.get_account(pin.account_id)
    if acct is None or acct.instance_id != pin.instance_id:
        _reject("pin_revoked_account_missing", "Pinned API provider account was deleted; refusing silent rebind")
    if not acct.enabled:
        _reject("pin_revoked_account_disabled", "Pinned API provider account is disabled; authorization revoked")
    if (
        acct.binding_state != "bound"
        or acct.bound_origin != pin.canonical_origin
        or acct.bound_endpoint != pin.approved_binding
    ):
        _reject(
            "pin_revoked_endpoint_binding_changed",
            "Pinned API provider account endpoint binding changed or requires rebind",
        )

    matched_ref = acct.find_secret_ref(secret_id=pin.secret_id, version=pin.secret_ref_version)
    if matched_ref is None:
        _reject(
            "pin_revoked_secret_version_missing",
            "Pinned secret version is no longer present on the account; never recreate or silently switch key version",
        )
    is_retained = not (
        acct.secret_ref.secret_id == pin.secret_id and acct.secret_ref.version == pin.secret_ref_version
    )
    if is_retained and not allow_retained_secret_version:
        _reject(
            "pin_revoked_secret_version_rotated",
            "Pinned secret version was rotated and retained-version continuation is disabled",
        )
    if (
        matched_ref.bound_origin != pin.canonical_origin
        or matched_ref.bound_endpoint_sha256 != pin.approved_binding.binding_sha256()
    ):
        _reject(
            "pin_revoked_endpoint_binding_changed",
            "Pinned secret reference endpoint binding no longer matches frozen pin",
        )

    entry = next(
        (e for e in snap.catalog_for_account(pin.instance_id, pin.account_id) if e.raw_model_id == pin.raw_model_id),
        None,
    )
    if entry is None:
        _reject("pin_revoked_model_missing", "Pinned raw model ID is no longer present in account catalog")
    if entry.availability_state == "disabled_by_user":
        _reject("pin_revoked_model_disabled", "Pinned model was disabled by user; authorization revoked")
    if not entry.enabled_for_roles and not allow_disabled_for_roles_test_only:
        _reject("pin_revoked_model_disabled", "Pinned model was disabled for roles; authorization revoked")
    if entry.availability_state == "missing_from_remote":
        _reject("pin_revoked_model_missing_from_remote", "Pinned model is marked missing_from_remote")
    if entry.policy_compatibility_state != "compatible":
        _reject(
            "pin_revoked_capacity_exceeded",
            "Pinned model policy exceeds current remote capacity; explicit operator reconciliation required",
        )
    if allow_disabled_for_roles_test_only:
        from rea_api_provider_registry import evaluate_connection_test_admission
        readiness = evaluate_connection_test_admission(
            entry, inst, acct, safety_reserve_tokens=pin.safety_reserve_tokens
        )
    else:
        readiness = evaluate_production_run_admission(
            entry, inst, acct, safety_reserve_tokens=pin.safety_reserve_tokens
        )
    if not readiness.admissible:
        _reject(
            "pin_revoked_admission_failed",
            "Pinned model no longer passes production admission: " + ", ".join(readiness.blocking_reasons),
        )
    if (
        readiness.effective_context_tokens is None
        or readiness.effective_output_tokens is None
        or pin.context > readiness.effective_context_tokens
        or pin.output_tokens > readiness.effective_output_tokens
    ):
        _reject(
            "pin_revoked_capacity_exceeded",
            "Current effective model capacity dropped below frozen run pin limits",
        )

    return {
        "state": "pinned_api_provider_ready",
        "instance_id": pin.instance_id,
        "account_id": pin.account_id,
        "secret_ref_id": pin.secret_id,
        "secret_ref_version": pin.secret_ref_version,
        "secret_version_retained": is_retained,
        "model": pin.raw_model_id,
        "registry_revision": snap.revision,
    }


def build_api_provider_adapter(
    profile: Mapping[str, Any],
    target: str,
    transfer: Mapping[str, Any],
    *,
    decision_binding: Mapping[str, Any] | None = None,
    runtime_context: ApiProviderRuntimeContext | None = None,
    max_calls: int = 24,
    connection_test_only: bool = False,
    connection_test_mode: bool = False,
    connection_test_max_output_tokens: int | None = None,
    allow_disabled_for_roles_test_only: bool = False,
) -> OpenAICompatibleApiAdapter:
    """Production factory building an `OpenAICompatibleApiAdapter` from a frozen `api_provider` profile."""
    pin = validate_api_provider_profile(profile, modern=True, transfer=transfer)
    ctx = runtime_context if runtime_context is not None else current_api_provider_runtime_context()
    if ctx is not None:
        registry = ctx.get_registry(profile["registry_dir"])
        transport = ctx.get_transport()
        receipt_v2 = ctx.receipt_v2
    else:
        registry = ApiProviderRegistry(
            directory=Path(profile["registry_dir"]),
            secret_store=default_secret_store(),
        )
        transport = HardenedApiTransport()
        receipt_v2 = True

    consent = CloudConsent(target, **transfer)
    return OpenAICompatibleApiAdapter(
        pin=pin,
        consent=consent,
        registry=registry,
        transport=transport,
        max_calls=1 if connection_test_only else max_calls,
        decision_binding=decision_binding,
        receipt_v2=receipt_v2,
        connection_test_only=connection_test_only,
        connection_test_mode=connection_test_mode,
        connection_test_max_output_tokens=connection_test_max_output_tokens,
        allow_disabled_for_roles_test_only=allow_disabled_for_roles_test_only,
    )


def policy_uses_v2_receipts(
    role_document: Mapping[str, Any] | None = None,
    engineer_policy: Mapping[str, Any] | None = None,
    model: Any = None,
) -> bool:
    """Return True if any configured role, fallback, engineer profile, or adapter uses rea.inference-outcome/2."""
    if isinstance(role_document, Mapping):
        profiles = role_document.get("profiles")
        if isinstance(profiles, Mapping):
            for prof in profiles.values():
                if isinstance(prof, Mapping) and prof.get("provider") == API_PROVIDER_FAMILY:
                    return True
    if isinstance(engineer_policy, Mapping):
        prof = engineer_policy.get("profile")
        if isinstance(prof, Mapping) and prof.get("provider") == API_PROVIDER_FAMILY:
            return True
    if model is not None:
        ident = getattr(model, "identity", None)
        if isinstance(ident, Mapping):
            if ident.get("receipt_schema") == "rea.inference-outcome/2":
                return True
            assignments = ident.get("assignments")
            if isinstance(assignments, Mapping):
                for row in assignments.values():
                    m_ident = row.get("model") if isinstance(row, Mapping) else None
                    if isinstance(m_ident, Mapping) and m_ident.get("receipt_schema") == "rea.inference-outcome/2":
                        return True
        fb = getattr(model, "fallback", None)
        if isinstance(fb, Mapping):
            for adapter in fb.get("adapters") or ():
                if isinstance(getattr(adapter, "identity", None), Mapping) and adapter.identity.get("receipt_schema") == "rea.inference-outcome/2":
                    return True
            for lst in (fb.get("per_role_adapters") or {}).values():
                for adapter in lst or ():
                    if isinstance(getattr(adapter, "identity", None), Mapping) and adapter.identity.get("receipt_schema") == "rea.inference-outcome/2":
                        return True
    return False


def _collect_api_provider_profiles_from_config(configuration: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(configuration, Mapping):
        return []
    found: list[dict[str, Any]] = []
    rp = configuration.get("role_policy")
    if isinstance(rp, Mapping) and isinstance(rp.get("profiles"), Mapping):
        for prof in rp["profiles"].values():
            if isinstance(prof, Mapping) and prof.get("provider") == API_PROVIDER_FAMILY:
                found.append(dict(prof))
    ep = configuration.get("engineer_policy")
    if isinstance(ep, Mapping) and isinstance(ep.get("profile"), Mapping):
        if ep["profile"].get("provider") == API_PROVIDER_FAMILY:
            found.append(dict(ep["profile"]))
    return found


def coordinate_run_creation_with_api_registry(
    configuration: Mapping[str, Any] | None,
    create_fn: Callable[[], Any],
    *,
    runtime_context: ApiProviderRuntimeContext | None = None,
) -> Any:
    """Enforce cross-process lock ordering (`registry.lock` -> SQLite `BEGIN IMMEDIATE`) when creating a run.

    Prevents a concurrent `delete_account` / `purge_retained_secret_version` / `reconcile_journal`
    from purging a secret version between its guard check and this new run persisting its pinned
    reference in SQLite `durable_runs`.
    """
    profiles = _collect_api_provider_profiles_from_config(configuration)
    if not profiles:
        return create_fn()

    ctx = runtime_context if runtime_context is not None else current_api_provider_runtime_context()
    reg_dirs = sorted({str(Path(p["registry_dir"]).resolve()) for p in profiles})
    registries: dict[str, ApiProviderRegistry] = {}
    for rdir in reg_dirs:
        if ctx is not None:
            registries[rdir] = ctx.get_registry(rdir)
        else:
            registries[rdir] = ApiProviderRegistry(directory=Path(rdir))

    with ExitStack() as stack:
        # Strict deterministic lock order: sorted registry directories first, THEN SQLite inside create_fn().
        for rdir in reg_dirs:
            stack.enter_context(registries[rdir]._locked())
        for prof in profiles:
            pin = pin_from_api_provider_profile(prof)
            reg = registries[str(Path(prof["registry_dir"]).resolve())]
            verify_pinned_api_provider_continuation(pin, reg)
        return create_fn()


# ---------------------------------------------------------------------------
# Phase 1D Backend Enumeration & Read-Only Diagnostics Contract
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApiProviderRoleCandidate:
    """Exact secret-free role selection candidate for Phase 1D UI and backend role assignment."""

    profile_id: str | None
    instance_id: str
    account_id: str
    catalog_entry_id: str
    raw_model_id: str
    display_name: str
    instance_display_name: str
    account_display_label: str
    secret_ref_id: str
    secret_ref_version: int
    canonical_origin: str
    base_url: str
    admissible: bool
    blocking_reasons: tuple[str, ...]
    warnings: tuple[str, ...]
    availability_state: str
    policy_compatibility_state: str
    discovery_source: str
    catalog_complete: bool | None
    effective_context_tokens: int | None
    effective_output_tokens: int | None
    safety_reserve_tokens: int
    effective_input_budget_tokens: int | None
    structured_output_mode: str | None
    pricing_provenance: str
    profile: dict[str, Any] | None


def enumerate_api_provider_role_candidates(
    registry: ApiProviderRegistry,
    *,
    safety_reserve_tokens: int = API_PROVIDER_CLOUD_SAFETY_RESERVE,
    include_inadmissible: bool = True,
) -> tuple[ApiProviderRoleCandidate, ...]:
    """Enumerate exact account-scoped API provider model references with fail-closed admission diagnostics.

    - Strictly read-only (zero disk writes, zero keyring calls, zero network calls).
    - Never infers identity from display names; identical `raw_model_id` on distinct
      `(instance_id, account_id)` pairs always produces distinct candidates and distinct profile IDs.
    - Unknown capacity/structured-output models appear with `admissible=False` and `profile=None`
      when `include_inadmissible=True` so 1D GUI can display honest blockers without fake defaults.
    """
    snap = registry.load_snapshot()
    reg_dir = str(registry.directory.resolve())
    candidates: list[ApiProviderRoleCandidate] = []

    for inst in snap.instances:
        for acct in snap.accounts_for_instance(inst.instance_id):
            for entry in snap.catalog_for_account(inst.instance_id, acct.account_id):
                readiness = evaluate_production_run_admission(
                    entry,
                    inst,
                    acct,
                    safety_reserve_tokens=safety_reserve_tokens,
                )
                if not readiness.admissible and not include_inadmissible:
                    continue
                profile: dict[str, Any] | None = None
                profile_id: str | None = None
                if readiness.admissible:
                    profile = build_api_provider_profile(
                        snap,
                        registry_dir=reg_dir,
                        instance_id=inst.instance_id,
                        account_id=acct.account_id,
                        raw_model_id=entry.raw_model_id,
                        safety_reserve_tokens=safety_reserve_tokens,
                        enrich=True,
                    )
                    profile_id = fingerprint(profile)
                warnings = list(readiness.warnings)
                if acct.catalog_refresh_state.last_catalog_complete is False:
                    warnings.append("catalog_incomplete_partial_listing")
                candidates.append(
                    ApiProviderRoleCandidate(
                        profile_id=profile_id,
                        instance_id=inst.instance_id,
                        account_id=acct.account_id,
                        catalog_entry_id=entry.catalog_entry_id,
                        raw_model_id=entry.raw_model_id,
                        display_name=entry.display_name,
                        instance_display_name=inst.display_name,
                        account_display_label=acct.display_label,
                        secret_ref_id=acct.secret_ref.secret_id,
                        secret_ref_version=acct.secret_ref.version,
                        canonical_origin=inst.canonical_origin,
                        base_url=inst.base_url,
                        admissible=readiness.admissible,
                        blocking_reasons=readiness.blocking_reasons,
                        warnings=tuple(warnings),
                        availability_state=entry.availability_state,
                        policy_compatibility_state=entry.policy_compatibility_state,
                        discovery_source=entry.discovery_source,
                        catalog_complete=acct.catalog_refresh_state.last_catalog_complete,
                        effective_context_tokens=readiness.effective_context_tokens,
                        effective_output_tokens=readiness.effective_output_tokens,
                        safety_reserve_tokens=readiness.safety_reserve_tokens,
                        effective_input_budget_tokens=readiness.effective_input_budget_tokens,
                        structured_output_mode=entry.capabilities.structured_output_mode,
                        pricing_provenance=entry.pricing.pricing_provenance,
                        profile=profile,
                    )
                )
    return tuple(candidates)


def api_provider_catalog(
    registry_dir: str | Path | None = None,
    *,
    registry: ApiProviderRegistry | None = None,
    safety_reserve_tokens: int = API_PROVIDER_CLOUD_SAFETY_RESERVE,
    include_inadmissible: bool = False,
) -> list[dict[str, Any]]:
    """Role-selector catalog contract matching `rea_role_policy.py` catalog shape (read-only, zero network)."""
    if registry is None:
        if registry_dir is None:
            raise ValueError("api_provider_catalog requires explicit registry or registry_dir")
        registry = ApiProviderRegistry(directory=Path(registry_dir))
    cands = enumerate_api_provider_role_candidates(
        registry,
        safety_reserve_tokens=safety_reserve_tokens,
        include_inadmissible=include_inadmissible,
    )
    out: list[dict[str, Any]] = []
    for c in cands:
        status_txt = (
            f"hazır · {c.structured_output_mode} · ctx={c.effective_context_tokens}"
            if c.admissible
            else "engelli: " + ", ".join(c.blocking_reasons)
        )
        out.append(
            {
                "id": c.profile_id or f"blocked:{c.instance_id}:{c.account_id}:{c.catalog_entry_id}",
                "label": (
                    f"{c.instance_display_name} · {c.account_display_label} · "
                    f"{c.display_name} [{c.raw_model_id}] ({status_txt})"
                ),
                "profile": copy.deepcopy(c.profile),
                "admissible": c.admissible,
                "blocking_reasons": list(c.blocking_reasons),
                "warnings": list(c.warnings),
                "metadata": {
                    "instance_id": c.instance_id,
                    "account_id": c.account_id,
                    "catalog_entry_id": c.catalog_entry_id,
                    "raw_model_id": c.raw_model_id,
                    "display_name": c.display_name,
                    "instance_display_name": c.instance_display_name,
                    "account_display_label": c.account_display_label,
                    "secret_ref_id": c.secret_ref_id,
                    "secret_ref_version": c.secret_ref_version,
                    "canonical_origin": c.canonical_origin,
                    "availability_state": c.availability_state,
                    "policy_compatibility_state": c.policy_compatibility_state,
                    "discovery_source": c.discovery_source,
                    "catalog_complete": c.catalog_complete,
                    "pricing_provenance": c.pricing_provenance,
                    "effective_context_tokens": c.effective_context_tokens,
                    "effective_output_tokens": c.effective_output_tokens,
                    "effective_input_budget_tokens": c.effective_input_budget_tokens,
                    "actual_model_verified": False,
                    "attested_model": None,
                },
            }
        )
    return out


def inspect_api_provider_diagnostics(
    registry: ApiProviderRegistry,
    *,
    reference_guard: "SqliteSecretReferenceGuard | None" = None,
) -> dict[str, Any]:
    """Strictly read-only Phase 1D diagnostics payload (zero disk writes, zero keyring calls, zero secrets)."""
    snap = registry.load_snapshot()
    recon = registry.inspect_reconciliation_status()
    cands = enumerate_api_provider_role_candidates(registry, include_inadmissible=True)
    rebind_accounts = [
        {"instance_id": a.instance_id, "account_id": a.account_id, "display_label": a.display_label}
        for a in snap.accounts
        if a.binding_state != "bound" or a.bound_endpoint is None or a.secret_ref.bound_endpoint_sha256 is None
    ]
    incomplete_catalog_accounts = [
        {"instance_id": a.instance_id, "account_id": a.account_id, "display_label": a.display_label}
        for a in snap.accounts
        if a.catalog_refresh_state.last_catalog_complete is False
    ]
    capacity_conflict_models = [
        {
            "instance_id": e.instance_id,
            "account_id": e.account_id,
            "catalog_entry_id": e.catalog_entry_id,
            "raw_model_id": e.raw_model_id,
        }
        for e in snap.catalog
        if e.policy_compatibility_state != "compatible"
    ]
    guard_report = reference_guard.inspect_references() if reference_guard is not None else None
    return {
        "schema": "ankare.api-provider-diagnostics/1",
        "secret_leaks": False,
        "registry_revision": snap.revision,
        "instances_total": len(snap.instances),
        "instances_enabled": sum(1 for i in snap.instances if i.enabled),
        "accounts_total": len(snap.accounts),
        "accounts_enabled": sum(1 for a in snap.accounts if a.enabled),
        "catalog_total": len(snap.catalog),
        "admissible_role_models": sum(1 for c in cands if c.admissible),
        "inadmissible_role_models": sum(1 for c in cands if not c.admissible),
        "rebind_required_accounts": rebind_accounts,
        "incomplete_catalog_accounts": incomplete_catalog_accounts,
        "policy_exceeds_remote_capacity_models": capacity_conflict_models,
        "reconciliation": {
            "schema": recon.schema,
            "journal_exists": recon.journal_exists,
            "all_clean": recon.all_clean,
            "pending_count": len(recon.entries),
            "confirmed_committed_count": recon.confirmed_committed_count,
            "known_uncommitted_count": recon.known_uncommitted_count,
            "uncertain_count": recon.uncertain_count,
            "manual_attention_required": recon.uncertain_count > 0,
            "operator_summary": recon.operator_summary,
        },
        "reference_guard": guard_report,
    }


# ---------------------------------------------------------------------------
# Authoritative SQLite-Backed SecretReferenceGuard (GATE-1C-03)
# ---------------------------------------------------------------------------


def _extract_api_refs_from_obj(
    obj: Any,
    *,
    instances: set[str],
    accounts: set[tuple[str, str]],
    secrets_set: set[tuple[str, int]],
) -> None:
    """Recursively harvest all `api_provider` opaque references from a validated JSON object."""
    if isinstance(obj, Mapping):
        inst_id = obj.get("instance_id") or obj.get("provider_instance_id")
        acct_id = obj.get("account_id")
        sec_id = obj.get("secret_ref_id")
        sec_ver = obj.get("secret_ref_version")
        is_api_obj = (
            obj.get("provider") == API_PROVIDER_FAMILY
            or (isinstance(inst_id, str) and bool(_INSTANCE_ID_RE.fullmatch(inst_id)))
            or (isinstance(acct_id, str) and bool(_ACCOUNT_ID_RE.fullmatch(acct_id)))
            or (isinstance(sec_id, str) and bool(_SECRET_ID_RE.fullmatch(sec_id)))
        )
        if is_api_obj:
            if isinstance(inst_id, str) and _INSTANCE_ID_RE.fullmatch(inst_id):
                instances.add(inst_id)
            if isinstance(acct_id, str) and _ACCOUNT_ID_RE.fullmatch(acct_id):
                if isinstance(inst_id, str) and _INSTANCE_ID_RE.fullmatch(inst_id):
                    accounts.add((inst_id, acct_id))
                else:
                    accounts.add(("*", acct_id))
            if (
                isinstance(sec_id, str)
                and _SECRET_ID_RE.fullmatch(sec_id)
                and type(sec_ver) is int
                and sec_ver >= 1
            ):
                secrets_set.add((sec_id, sec_ver))
        for val in obj.values():
            if isinstance(val, (Mapping, list, tuple)):
                _extract_api_refs_from_obj(val, instances=instances, accounts=accounts, secrets_set=secrets_set)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if isinstance(item, (Mapping, list, tuple)):
                _extract_api_refs_from_obj(item, instances=instances, accounts=accounts, secrets_set=secrets_set)


@dataclass(frozen=True)
class _GuardScanResult:
    verified: bool
    reason: str | None
    active_instances: dict[str, set[str]]
    active_accounts: dict[tuple[str, str], set[str]]
    active_secrets: dict[tuple[str, int], set[str]]
    retained_instances: dict[str, set[str]]
    retained_accounts: dict[tuple[str, str], set[str]]
    retained_secrets: dict[tuple[str, int], set[str]]
    registry_active_secrets: dict[tuple[str, int], tuple[str, str]]  # (secret_id, ver) -> (instance_id, account_id)
    registry_retained_secrets: dict[tuple[str, int], tuple[str, str]]
    checked_dbs: tuple[str, ...]
    errors: tuple[str, ...]


class SqliteSecretReferenceGuard:
    """Authoritative Phase 1C `SecretReferenceGuard` bound to SQLite durable runs + live registry.

    Fail-closed design:
    - NEVER accepts caller-supplied `verified=True` or stale in-memory caches.
    - Scans EVERY configured SQLite DB fresh on every check inside a consistent read transaction
      (`?mode=ro`, `PRAGMA trusted_schema=OFF`, `BEGIN`, symlink check via `PosixStorage`).
    - Fails closed (`verified=False, in_use=True`) whenever:
      * `scope_complete` is not `True` or `state_db_paths` is empty
      * any DB path is non-absolute, symlink, missing (unless `allow_nonexistent_db=True`), locked/busy,
        corrupt, missing required tables, uses a view instead of a table, has a tampered run config
        digest or tampered checkpoint digest, or contains an unrecognized run/task state
      * `registry_dir` (when configured) is unreadable/corrupt
    - Lifecycle rules:
      * Active/pending/paused/resuming/failed/unknown/approval_required runs, OR any run with a live
        owner, OR any run (even `cancelled`) with a `running`/`unknown`/`approval_required` task
        mark every referenced `(instance_id, account_id, secret_ref_id, secret_ref_version)` in
        `active_run_ids` (`in_use=True`).
      * Cleanly `completed` runs (`owner is None`, all tasks `completed`) replay strictly from SQLite
        receipts without resolving secrets: when `retain_completed_runs=False` (default), they do not
        block purging retired/orphan secret versions; when `retain_completed_runs=True`, they block
        via `retained_run_ids`.
      * Cleanly settled `cancelled` runs (`owner is None`, no `running`/`unknown`/`approval_required`
        tasks) cannot be resumed and do not block cleanup.
      * Current `registry.json` active `secret_ref` entries are ALWAYS protected as `in_use=True`
        unless explicitly inside `deleting_scope(...)` for that exact instance/account being deleted
        under `registry.lock`.
    """

    def __init__(
        self,
        state_db_paths: Sequence[str | Path],
        *,
        registry_dir: str | Path | None = None,
        scope_complete: bool = True,
        retain_completed_runs: bool = False,
        allow_nonexistent_db: bool = False,
        sqlite_timeout_seconds: float = 2.0,
    ):
        if type(scope_complete) is not bool:
            raise ValueError("scope_complete must be a boolean")
        if type(retain_completed_runs) is not bool:
            raise ValueError("retain_completed_runs must be a boolean")
        if type(allow_nonexistent_db) is not bool:
            raise ValueError("allow_nonexistent_db must be a boolean")
        self._raw_db_paths = tuple(Path(p) for p in state_db_paths)
        self._registry_dir = Path(registry_dir) if registry_dir is not None else None
        self._scope_complete = scope_complete
        self._retain_completed_runs = retain_completed_runs
        self._allow_nonexistent_db = allow_nonexistent_db
        self._sqlite_timeout = float(sqlite_timeout_seconds)
        self._local = threading.local()

    @contextmanager
    def deleting_scope(
        self,
        *,
        instance_id: str | None = None,
        account_id: str | None = None,
    ) -> Iterator[None]:
        """Mark the exact entity currently being deleted under `registry.lock` so its own
        registry row does not self-block `purge_secrets=True` while all SQLite runs and all
        OTHER accounts remain strictly protected."""
        prev = getattr(self._local, "deleting", None)
        self._local.deleting = (instance_id, account_id)
        try:
            yield
        finally:
            self._local.deleting = prev

    def _scan_all(self) -> _GuardScanResult:
        active_instances: dict[str, set[str]] = {}
        active_accounts: dict[tuple[str, str], set[str]] = {}
        active_secrets: dict[tuple[str, int], set[str]] = {}
        retained_instances: dict[str, set[str]] = {}
        retained_accounts: dict[tuple[str, str], set[str]] = {}
        retained_secrets: dict[tuple[str, int], set[str]] = {}
        reg_active_secrets: dict[tuple[str, int], tuple[str, str]] = {}
        reg_retained_secrets: dict[tuple[str, int], tuple[str, str]] = {}
        checked_dbs: list[str] = []
        errors: list[str] = []

        def _fail(reason: str) -> _GuardScanResult:
            if reason not in errors:
                errors.append(reason)
            return _GuardScanResult(
                verified=False,
                reason=reason,
                active_instances=active_instances,
                active_accounts=active_accounts,
                active_secrets=active_secrets,
                retained_instances=retained_instances,
                retained_accounts=retained_accounts,
                retained_secrets=retained_secrets,
                registry_active_secrets=reg_active_secrets,
                registry_retained_secrets=reg_retained_secrets,
                checked_dbs=tuple(checked_dbs),
                errors=tuple(errors),
            )

        if not self._scope_complete:
            return _fail("incomplete_database_scope")
        if not self._raw_db_paths:
            return _fail("no_state_databases_configured")

        # 1. Inspect current registry.json (read-only) if configured
        if self._registry_dir is not None:
            try:
                if not self._registry_dir.is_absolute():
                    return _fail("registry_dir_not_absolute")
                reg_reader = ApiProviderRegistry(directory=self._registry_dir)
                snap = reg_reader.load_snapshot()
                for acct in snap.accounts:
                    reg_active_secrets[(acct.secret_ref.secret_id, acct.secret_ref.version)] = (
                        acct.instance_id,
                        acct.account_id,
                    )
                    for ret_ref in acct.retained_secret_refs:
                        reg_retained_secrets[(ret_ref.secret_id, ret_ref.version)] = (
                            acct.instance_id,
                            acct.account_id,
                        )
            except Exception as exc:
                return _fail(f"registry_unreadable:{type(exc).__name__}")

        # 2. Validate & scan every SQLite state DB in deterministic sorted order
        from rea_lab_platform import get_platform
        storage = get_platform().storage

        normalized_paths: list[Path] = []
        for raw_p in self._raw_db_paths:
            if not raw_p.is_absolute():
                return _fail("state_db_path_not_absolute")
            if raw_p.is_symlink():
                return _fail("state_db_symlink_rejected")
            normalized_paths.append(raw_p)

        for db_path in sorted(normalized_paths, key=lambda p: str(p)):
            if not db_path.exists():
                if self._allow_nonexistent_db and db_path.parent.exists() and not db_path.parent.is_symlink():
                    checked_dbs.append(str(db_path))
                    continue
                return _fail("state_db_missing")
            try:
                fd = storage.open_file(db_path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
                os.close(fd)
            except Exception as exc:
                return _fail(f"state_db_open_failed:{type(exc).__name__}")

            try:
                with closing(
                    sqlite3.connect(
                        db_path.as_uri() + "?mode=ro",
                        uri=True,
                        timeout=self._sqlite_timeout,
                    )
                ) as conn:
                    conn.row_factory = sqlite3.Row
                    conn.execute("PRAGMA trusted_schema=OFF")
                    conn.execute(f"PRAGMA busy_timeout={int(self._sqlite_timeout * 1000)}")
                    conn.execute("BEGIN")
                    schema = dict(
                        conn.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view')")
                    )
                    if any(schema.get(t) not in (None, "table") for t in (JOURNAL_TABLES | {"evidence"})):
                        return _fail("state_db_view_spoofing_detected")
                    if not _REQUIRED_SQLITE_TABLES <= schema.keys():
                        return _fail("state_db_unknown_or_incomplete_schema")

                    run_rows = conn.execute(
                        "SELECT id, target, config, document, state, owner, fence FROM durable_runs"
                    ).fetchall()
                    for row in run_rows:
                        run_id = row["id"]
                        run_state = row["state"]
                        if (
                            not isinstance(run_id, str)
                            or not _RUN_ID_RE.fullmatch(run_id)
                            or run_state not in _VALID_RUN_STATES
                        ):
                            return _fail("state_db_corrupt_run_metadata")
                        try:
                            doc = json.loads(row["document"])
                        except Exception:
                            return _fail("state_db_corrupt_run_document")
                        if not isinstance(doc, dict) or not isinstance(doc.get("configuration"), dict):
                            return _fail("state_db_corrupt_run_document")
                        if fingerprint(doc["configuration"]) != row["config"]:
                            return _fail("state_db_run_config_digest_mismatch")

                        task_rows = conn.execute(
                            "SELECT id, spec, digest, state, attempts, receipt FROM durable_tasks WHERE run=?",
                            (run_id,),
                        ).fetchall()
                        has_active_task = False
                        has_cancel_blocking_task = False
                        for trow in task_rows:
                            t_state = trow["state"]
                            if t_state not in ("waiting", "running", "completed", "failed", "unknown", "approval_required"):
                                return _fail("state_db_unknown_task_state")
                            if t_state in _ACTIVE_TASK_STATES:
                                has_active_task = True
                            if t_state in _CANCEL_BLOCKING_TASK_STATES:
                                has_cancel_blocking_task = True

                        has_live_owner = row["owner"] is not None
                        is_active = False
                        is_retained = False
                        if run_state in _ACTIVE_RUN_STATES or has_live_owner:
                            is_active = True
                        elif run_state == "cancelled":
                            if has_cancel_blocking_task:
                                is_active = True
                        elif run_state == "completed":
                            if has_active_task:
                                is_active = True
                            elif self._retain_completed_runs:
                                is_retained = True
                        else:
                            return _fail("state_db_unrecognized_run_state")

                        if not is_active and not is_retained:
                            continue

                        insts: set[str] = set()
                        accts: set[tuple[str, str]] = set()
                        secs: set[tuple[str, int]] = set()

                        # Harvest from immutable run configuration
                        _extract_api_refs_from_obj(
                            doc["configuration"],
                            instances=insts,
                            accounts=accts,
                            secrets_set=secs,
                        )

                        # Harvest from durable checkpoints (verifying digest!)
                        cp_rows = conn.execute(
                            "SELECT key, revision, payload, digest FROM durable_checkpoints WHERE run=?",
                            (run_id,),
                        ).fetchall()
                        for cprow in cp_rows:
                            try:
                                cp_obj = json.loads(cprow["payload"])
                            except Exception:
                                return _fail("state_db_corrupt_checkpoint_json")
                            if not isinstance(cp_obj, dict) or fingerprint(cp_obj) != cprow["digest"]:
                                return _fail("state_db_checkpoint_digest_mismatch")
                            _extract_api_refs_from_obj(
                                cp_obj,
                                instances=insts,
                                accounts=accts,
                                secrets_set=secs,
                            )

                        # Harvest from evidence rows (verifying payload sha256!)
                        ev_rows = conn.execute(
                            "SELECT id, kind, payload, digest FROM evidence WHERE run=?",
                            (run_id,),
                        ).fetchall()
                        for evrow in ev_rows:
                            raw_payload = evrow["payload"]
                            if (
                                not isinstance(raw_payload, str)
                                or hashlib.sha256(raw_payload.encode()).hexdigest() != evrow["digest"]
                            ):
                                return _fail("state_db_evidence_digest_mismatch")
                            try:
                                ev_obj = json.loads(raw_payload)
                            except Exception:
                                return _fail("state_db_corrupt_evidence_json")
                            _extract_api_refs_from_obj(
                                ev_obj,
                                instances=insts,
                                accounts=accts,
                                secrets_set=secs,
                            )

                        target_insts = active_instances if is_active else retained_instances
                        target_accts = active_accounts if is_active else retained_accounts
                        target_secs = active_secrets if is_active else retained_secrets
                        for iid in insts:
                            target_insts.setdefault(iid, set()).add(run_id)
                        for pair in accts:
                            target_accts.setdefault(pair, set()).add(run_id)
                        for spair in secs:
                            target_secs.setdefault(spair, set()).add(run_id)

                    checked_dbs.append(str(db_path))
            except sqlite3.Error as exc:
                return _fail(f"state_db_sqlite_error:{type(exc).__name__}")
            except Exception as exc:
                return _fail(f"state_db_scan_error:{type(exc).__name__}")

        return _GuardScanResult(
            verified=True,
            reason=None,
            active_instances=active_instances,
            active_accounts=active_accounts,
            active_secrets=active_secrets,
            retained_instances=retained_instances,
            retained_accounts=retained_accounts,
            retained_secrets=retained_secrets,
            registry_active_secrets=reg_active_secrets,
            registry_retained_secrets=reg_retained_secrets,
            checked_dbs=tuple(checked_dbs),
            errors=(),
        )

    def is_instance_in_use(self, instance_id: str) -> ReferenceCheckResult:
        scan = self._scan_all()
        if not scan.verified:
            return ReferenceCheckResult(in_use=True, verified=False, reason=scan.reason)
        act = tuple(sorted(scan.active_instances.get(instance_id, ())))
        ret = tuple(sorted(scan.retained_instances.get(instance_id, ())))
        in_use = bool(act or ret)
        return ReferenceCheckResult(
            in_use=in_use,
            verified=True,
            active_run_ids=act,
            retained_run_ids=ret,
            reason="referenced_by_durable_runs" if in_use else "verified_unreferenced",
        )

    def is_account_in_use(self, instance_id: str, account_id: str) -> ReferenceCheckResult:
        scan = self._scan_all()
        if not scan.verified:
            return ReferenceCheckResult(in_use=True, verified=False, reason=scan.reason)
        act_set = set(scan.active_accounts.get((instance_id, account_id), ())) | set(
            scan.active_accounts.get(("*", account_id), ())
        )
        ret_set = set(scan.retained_accounts.get((instance_id, account_id), ())) | set(
            scan.retained_accounts.get(("*", account_id), ())
        )
        act = tuple(sorted(act_set))
        ret = tuple(sorted(ret_set))
        in_use = bool(act or ret)
        return ReferenceCheckResult(
            in_use=in_use,
            verified=True,
            active_run_ids=act,
            retained_run_ids=ret,
            reason="referenced_by_durable_runs" if in_use else "verified_unreferenced",
        )

    def is_secret_version_in_use(self, secret_id: str, version: int) -> ReferenceCheckResult:
        scan = self._scan_all()
        if not scan.verified:
            return ReferenceCheckResult(in_use=True, verified=False, reason=scan.reason)
        key = (secret_id, version)
        act = tuple(sorted(scan.active_secrets.get(key, ())))
        ret = tuple(sorted(scan.retained_secrets.get(key, ())))
        if act or ret:
            return ReferenceCheckResult(
                in_use=True,
                verified=True,
                active_run_ids=act,
                retained_run_ids=ret,
                reason="referenced_by_durable_runs",
            )
        # Never allow deleting a currently active secret version in registry.json
        # (except when deleting that exact owning instance/account inside deleting_scope()).
        owner = scan.registry_active_secrets.get(key)
        if owner is not None:
            del_scope = getattr(self._local, "deleting", None)
            del_inst, del_acct = del_scope if isinstance(del_scope, tuple) else (None, None)
            same_deleting_entity = (
                (del_inst is not None and del_acct is None and owner[0] == del_inst)
                or (del_acct is not None and owner[1] == del_acct)
            )
            if not same_deleting_entity:
                return ReferenceCheckResult(
                    in_use=True,
                    verified=True,
                    reason="active_secret_in_current_registry",
                )
        ret_owner = scan.registry_retained_secrets.get(key)
        if ret_owner is not None:
            del_scope = getattr(self._local, "deleting", None)
            del_inst, del_acct = del_scope if isinstance(del_scope, tuple) else (None, None)
            # Protect another account's retained secret from cross-account deletion
            if del_acct is not None and ret_owner[1] != del_acct:
                return ReferenceCheckResult(
                    in_use=True,
                    verified=True,
                    reason="retained_secret_owned_by_other_account",
                )
            if del_inst is not None and del_acct is None and ret_owner[0] != del_inst:
                return ReferenceCheckResult(
                    in_use=True,
                    verified=True,
                    reason="retained_secret_owned_by_other_instance",
                )
        return ReferenceCheckResult(
            in_use=False,
            verified=True,
            reason="verified_unreferenced",
        )

    def inspect_references(self) -> dict[str, Any]:
        """Strictly read-only secret-free diagnostic report for Phase 1D GUI and audits."""
        scan = self._scan_all()
        return {
            "schema": "ankare.secret-reference-guard-report/1",
            "verified": scan.verified,
            "reason": scan.reason,
            "scope_complete": self._scope_complete,
            "retain_completed_runs": self._retain_completed_runs,
            "checked_dbs": list(scan.checked_dbs),
            "errors": list(scan.errors),
            "active_instance_refs": {k: sorted(v) for k, v in sorted(scan.active_instances.items())},
            "active_account_refs": {f"{i}:{a}": sorted(v) for (i, a), v in sorted(scan.active_accounts.items())},
            "active_secret_version_refs": {
                f"{sid}:v{ver}": sorted(v) for (sid, ver), v in sorted(scan.active_secrets.items())
            },
            "retained_instance_refs": {k: sorted(v) for k, v in sorted(scan.retained_instances.items())},
            "retained_account_refs": {f"{i}:{a}": sorted(v) for (i, a), v in sorted(scan.retained_accounts.items())},
            "retained_secret_version_refs": {
                f"{sid}:v{ver}": sorted(v) for (sid, ver), v in sorted(scan.retained_secrets.items())
            },
        }
