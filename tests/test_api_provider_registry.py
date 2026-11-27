"""Offline unit & fault-injection tests for app/rea_api_provider_registry.py (Phase 1A).

Uses ONLY tmpdir config roots, synthetic dummy keys, and injected fake secret backends.
Never touches real ~/.config/ankare-dev, ~/.config/rehkc, OS keyring, or network.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "app")]

from rea_api_provider_registry import (
    ApiProviderRegistry,
    CleanupOutcome,
    DiscoveredModelObservation,
    MAX_ACCOUNTS_PER_INSTANCE,
    MAX_ENABLED_MODELS_FOR_ROLES,
    MAX_PROVIDER_INSTANCES,
    MAX_REGISTRY_BYTES,
    ModelCapabilities,
    ModelPolicyLimits,
    ModelPricing,
    PROTOCOL_OPENAI_CHAT_COMPLETIONS,
    REGISTRY_FILE_NAME,
    REGISTRY_LOCK_NAME,
    REGISTRY_SCHEMA,
    ReferenceCheckResult,
    RegistryActiveReferenceError,
    RegistryCommitError,
    RegistryConflictError,
    RegistryCorruptError,
    RegistryLimitError,
    RegistryLockedError,
    RegistryStaleRevisionError,
    RegistryUnsupportedVersionError,
    RegistryValidationError,
    default_registry_dir,
    evaluate_production_run_admission,
    export_registry_template,
    validate_import_template,
)
from rea_api_secrets import (
    LinuxLibsecretBackend,
    SecretBackendUnavailableError,
    SecretBindingMismatchError,
    SecretNotFoundError,
    SecretStore,
    SubprocessResult,
)
from rea_api_url_policy import (
    LOCAL_ACCESS_SCOPE_LOOPBACK,
    NetworkPolicy,
)
from test_api_secrets import FakeLibsecretRunner

CANARY_KEY_A1 = "sk-synthetic-registry-canary-A1-00001111AAAA"
CANARY_KEY_A2 = "sk-synthetic-registry-canary-A2-22223333BBBB"
CANARY_KEY_ROTATED = "sk-synthetic-registry-canary-ROT-44445555CCCC"
CANARY_KEY_REBOUND = "sk-synthetic-registry-canary-REB-66667777DDDD"
CANARY_KEY_B1 = "sk-synthetic-registry-canary-B1-88889999EEEE"


class ConfigurableReferenceGuard:
    """Test double for Phase 1C authoritative run reference guard."""

    def __init__(self, *, verified: bool = True):
        self.verified = verified
        self.in_use_instances: set[str] = set()
        self.in_use_accounts: set[tuple[str, str]] = set()
        self.in_use_versions: set[tuple[str, int]] = set()

    def is_instance_in_use(self, instance_id: str) -> ReferenceCheckResult:
        in_use = instance_id in self.in_use_instances
        return ReferenceCheckResult(
            in_use=in_use,
            verified=self.verified,
            active_run_ids=("run-active-1",) if in_use else (),
        )

    def is_account_in_use(self, instance_id: str, account_id: str) -> ReferenceCheckResult:
        in_use = (instance_id, account_id) in self.in_use_accounts
        return ReferenceCheckResult(
            in_use=in_use,
            verified=self.verified,
            active_run_ids=("run-active-1",) if in_use else (),
        )

    def is_secret_version_in_use(self, secret_id: str, version: int) -> ReferenceCheckResult:
        in_use = (secret_id, version) in self.in_use_versions
        return ReferenceCheckResult(
            in_use=in_use,
            verified=self.verified,
            retained_run_ids=("run-retained-1",) if in_use else (),
        )


class FaultHook:
    def __init__(self, *, fail_before_replace: bool = False, fail_after_replace: bool = False):
        self.fail_before_replace = fail_before_replace
        self.fail_after_replace = fail_after_replace

    def before_temp_replace(self, temp_path: Path, target_path: Path) -> None:
        if self.fail_before_replace:
            raise OSError("injected disk full before os.replace")

    def after_replace_before_dir_sync(self, target_path: Path) -> None:
        if self.fail_after_replace:
            raise OSError("injected ambiguous EIO during dir fsync after os.replace")


def _make_store() -> tuple[SecretStore, FakeLibsecretRunner]:
    runner = FakeLibsecretRunner()
    backend = LinuxLibsecretBackend(
        executable_path="/usr/bin/secret-tool",
        runner=runner,
        timeout_seconds=2.0,
        env_provider=lambda: {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
        skip_executable_stat_check=True,
    )
    return SecretStore(backend=backend, service_name="ankare.test.api_provider"), runner


def _assert_zero_secrets_in_dir(test_case: unittest.TestCase, root: Path, secrets_to_scan: tuple[str, ...]) -> None:
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            raw = path.read_bytes()
            for sec in secrets_to_scan:
                test_case.assertNotIn(sec.encode("utf-8"), raw, f"Raw secret leaked into {path}")


class TestApiProviderRegistry(unittest.TestCase):
    def test_dynamic_dev_vs_stable_path_and_zero_import_or_read_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            dev_cfg = Path(tmp) / "ankare-dev"
            stable_cfg = Path(tmp) / "rehkc"
            with patch.dict(os.environ, {"REHKC_CONFIG_DIR": str(dev_cfg)}, clear=False):
                self.assertEqual(default_registry_dir(), dev_cfg / "api_providers")
            with patch.dict(os.environ, {"REHKC_CONFIG_DIR": "", "XDG_CONFIG_HOME": tmp}, clear=False):
                self.assertEqual(default_registry_dir(), stable_cfg / "api_providers")

            # Load on missing dir does NOT auto-create anything
            nonexistent = Path(tmp) / "never_created" / "api_providers"
            reg = ApiProviderRegistry(directory=nonexistent)
            snap = reg.load_snapshot()
            self.assertEqual(snap.revision, 0)
            self.assertEqual(snap.instances, ())
            self.assertFalse(nonexistent.exists())

    def test_crud_persist_reload_permissions_stable_ids_and_zero_plaintext_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)

            inst, snap1 = reg.create_provider_instance(
                display_name="Endpoint Alpha",
                base_url="https://api-alpha.example.test/v1/",
            )
            self.assertTrue(inst.instance_id.startswith("prov_"))
            self.assertEqual(inst.base_url, "https://api-alpha.example.test/v1")
            self.assertEqual(inst.canonical_origin, "https://api-alpha.example.test")
            self.assertEqual(snap1.revision, 1)

            # Check POSIX permissions 0700 dir, 0600 file
            self.assertEqual(stat.S_IMODE(reg_dir.lstat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((reg_dir / REGISTRY_FILE_NAME).lstat().st_mode), 0o600)

            acct, snap2 = reg.create_account(
                instance_id=inst.instance_id,
                display_label="Primary Key",
                raw_secret=CANARY_KEY_A1,
            )
            self.assertTrue(acct.account_id.startswith("acct_"))
            self.assertTrue(acct.is_default_for_instance)
            self.assertEqual(snap2.revision, 2)

            # Rename instance & account -> stable opaque IDs NEVER change!
            renamed_inst, _ = reg.update_provider_instance(inst.instance_id, display_name="Endpoint Alpha Renamed")
            self.assertEqual(renamed_inst.instance_id, inst.instance_id)
            renamed_acct, _ = reg.update_account_metadata(acct.account_id, display_label="Renamed Team Key")
            self.assertEqual(renamed_acct.account_id, acct.account_id)

            # Reload from fresh ApiProviderRegistry instance
            reg2 = ApiProviderRegistry(directory=reg_dir, secret_store=store)
            reloaded = reg2.load_snapshot()
            self.assertEqual(reloaded.get_instance(inst.instance_id).display_name, "Endpoint Alpha Renamed")
            self.assertEqual(reloaded.get_account(acct.account_id).display_label, "Renamed Team Key")

            # Resolve secret cleanly
            with reg2.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id) as lease:
                self.assertEqual(lease.reveal(), CANARY_KEY_A1)

            # Immutable snapshot isolation: earlier snap1 is unchanged by later edits
            self.assertEqual(snap1.get_instance(inst.instance_id).display_name, "Endpoint Alpha")
            self.assertEqual(len(snap1.accounts), 0)

            _assert_zero_secrets_in_dir(self, Path(tmp), (CANARY_KEY_A1,))

    def test_two_providers_same_model_id_and_two_accounts_isolated_entitlements(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)

            inst_a, _ = reg.create_provider_instance(display_name="Provider A", base_url="https://a.example.test/v1")
            inst_b, _ = reg.create_provider_instance(display_name="Provider B", base_url="https://b.example.test/v1")

            acct_a1, _ = reg.create_account(instance_id=inst_a.instance_id, display_label="A-Acct-1", raw_secret=CANARY_KEY_A1)
            acct_a2, _ = reg.create_account(instance_id=inst_a.instance_id, display_label="A-Acct-2", raw_secret=CANARY_KEY_A2)
            acct_b1, _ = reg.create_account(instance_id=inst_b.instance_id, display_label="B-Acct-1", raw_secret=CANARY_KEY_B1)

            # Same exact raw_model_id on Provider A (Acct 1) and Provider B (Acct 1), plus case-sensitive variant
            m_a1, _ = reg.add_manual_model(
                instance_id=inst_a.instance_id,
                account_id=acct_a1.account_id,
                raw_model_id="Org/Model-Alpha:Exact",
                enabled_for_roles=True,
            )
            m_a1_lower, _ = reg.add_manual_model(
                instance_id=inst_a.instance_id,
                account_id=acct_a1.account_id,
                raw_model_id="org/model-alpha:exact",
                enabled_for_roles=True,
            )
            m_b1, _ = reg.add_manual_model(
                instance_id=inst_b.instance_id,
                account_id=acct_b1.account_id,
                raw_model_id="Org/Model-Alpha:Exact",
                enabled_for_roles=True,
            )
            self.assertNotEqual(m_a1.catalog_entry_id, m_a1_lower.catalog_entry_id)
            self.assertNotEqual(m_a1.catalog_entry_id, m_b1.catalog_entry_id)

            # Account 2 on Provider A has DIFFERENT catalog entitlement (does NOT inherit Account 1's models!)
            snap = reg.apply_discovery_snapshot(
                instance_id=inst_a.instance_id,
                account_id=acct_a2.account_id,
                observations=[DiscoveredModelObservation(raw_model_id="Org/Model-Beta-Only")],
            )
            # Account 2 MUST NOT see Account 1's models (no provider-wide union!)
            a1_models = {e.raw_model_id for e in snap.catalog_for_account(inst_a.instance_id, acct_a1.account_id)}
            a2_models = {e.raw_model_id for e in snap.catalog_for_account(inst_a.instance_id, acct_a2.account_id)}
            self.assertEqual(a1_models, {"Org/Model-Alpha:Exact", "org/model-alpha:exact"})
            self.assertEqual(a2_models, {"Org/Model-Beta-Only"})
            self.assertEqual(snap.eligible_models_for_account(inst_a.instance_id, acct_a2.account_id), ())

    def test_discovery_merge_manual_override_missing_retention_and_failure_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(display_name="Provider A", base_url="https://a.example.test/v1")
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Acct 1", raw_secret=CANARY_KEY_A1)

            # Manual model + initial remote discovery
            manual_entry, _ = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="custom/Manual-Model:v1",
                enabled_for_roles=True,
            )
            snap_gen1 = reg.apply_discovery_snapshot(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                observations=[
                    DiscoveredModelObservation(raw_model_id="vendor/Model-1", context_window_tokens=32768),
                    DiscoveredModelObservation(raw_model_id="vendor/Model-2"),
                ],
                observed_at_utc="2026-11-27T06:00:00Z",
            )
            self.assertEqual(snap_gen1.get_account(acct.account_id).catalog_refresh_state.last_generation, 1)

            m1 = next(e for e in snap_gen1.catalog if e.raw_model_id == "vendor/Model-1")
            m2 = next(e for e in snap_gen1.catalog if e.raw_model_id == "vendor/Model-2")
            self.assertEqual(m1.capabilities.context_window_provenance, "remote_declared")
            self.assertEqual(m1.capabilities.context_window_tokens, 32768)
            # Model-2 omitted limits -> MUST stay unknown/None, NEVER fake 16384/1024!
            self.assertIsNone(m2.capabilities.context_window_tokens)
            self.assertEqual(m2.capabilities.context_window_provenance, "unknown")
            self.assertIsNone(m2.capabilities.max_output_tokens)
            self.assertEqual(m2.capabilities.max_output_provenance, "unknown")
            self.assertIsNone(m2.pricing.input_per_million_micros)
            self.assertEqual(m2.pricing.pricing_provenance, "unknown")

            # User explicitly declares capabilities on Model-1 and disables Model-2
            reg.update_catalog_entry(
                m1.catalog_entry_id,
                display_name="Pinned Friendly Name",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=65536,
                    context_window_provenance="user_declared",
                    max_output_tokens=4096,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
            )
            reg.update_catalog_entry(m2.catalog_entry_id, availability_state="disabled_by_user")

            # Second discovery: Model-1 disappears from remote, Model-2 still present, Model-3 added
            snap_gen2 = reg.apply_discovery_snapshot(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                observations=[
                    DiscoveredModelObservation(raw_model_id="vendor/Model-2"),
                    DiscoveredModelObservation(raw_model_id="vendor/Model-3"),
                ],
                observed_at_utc="2026-11-27T06:05:00Z",
            )
            self.assertEqual(snap_gen2.get_account(acct.account_id).catalog_refresh_state.last_generation, 2)
            # Model-1 NOT silently deleted or auto-replaced; marked missing_from_remote and keeps user_declared caps
            m1_after = snap_gen2.get_catalog_entry(m1.catalog_entry_id)
            self.assertIsNotNone(m1_after)
            self.assertEqual(m1_after.availability_state, "missing_from_remote")
            self.assertEqual(m1_after.display_name, "Pinned Friendly Name")
            self.assertEqual(m1_after.capabilities.context_window_tokens, 65536)
            self.assertEqual(m1_after.capabilities.context_window_provenance, "user_declared")
            # Model-2 stays disabled_by_user
            self.assertEqual(snap_gen2.get_catalog_entry(m2.catalog_entry_id).availability_state, "disabled_by_user")
            # Manual model unaffected by remote absence
            self.assertEqual(snap_gen2.get_catalog_entry(manual_entry.catalog_entry_id).availability_state, "manual_unverified")

            # Discovery failure preserves last-known-good catalog and generation!
            snap_fail = reg.record_discovery_failure(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                error_code="http_503_unavailable",
                failed_at_utc="2026-11-27T06:10:00Z",
            )
            rs = snap_fail.get_account(acct.account_id).catalog_refresh_state
            self.assertEqual(rs.last_generation, 2)
            self.assertEqual(rs.last_success_at_utc, "2026-11-27T06:05:00Z")
            self.assertEqual(rs.last_attempt_at_utc, "2026-11-27T06:10:00Z")
            self.assertEqual(rs.last_error_code, "http_503_unavailable")
            self.assertEqual(len(snap_fail.catalog), len(snap_gen2.catalog))

    def test_unknown_capacity_pricing_and_fail_closed_production_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(display_name="Provider A", base_url="https://a.example.test/v1")
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Acct 1", raw_secret=CANARY_KEY_A1)

            # Contradictory unknown capacity with numeric value rejected
            with self.assertRaises(RegistryValidationError):
                ModelCapabilities(context_window_tokens=16384, context_window_provenance="unknown")
            with self.assertRaises(RegistryValidationError):
                ModelCapabilities(max_output_tokens=1024, max_output_provenance="unknown")
            # Contradictory unknown pricing with 0 rejected (unknown price is NULL, never 0!)
            with self.assertRaises(RegistryValidationError):
                ModelPricing(pricing_provenance="unknown", input_per_million_micros=0)
            # Explicit user-declared 0 (free tier) IS valid
            free_pricing = ModelPricing(pricing_provenance="user_declared", input_per_million_micros=0, output_per_million_micros=0)
            self.assertEqual(free_pricing.input_per_million_micros, 0)

            # Unknown model can be added/enabled in catalog for display/editing,
            # but production run admission MUST fail closed!
            entry, snap = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="vendor/Unknown-Cap-Model",
                enabled_for_roles=True,
            )
            readiness = evaluate_production_run_admission(entry, snap.get_instance(inst.instance_id), snap.get_account(acct.account_id))
            self.assertFalse(readiness.admissible)
            self.assertIn("unknown_context_window_capacity", readiness.blocking_reasons)
            self.assertIn("unknown_max_output_capacity", readiness.blocking_reasons)
            self.assertIn("unknown_or_unsupported_structured_output_mode", readiness.blocking_reasons)

            # Separate policy limit cannot exceed known actual capacity
            with self.assertRaises(RegistryValidationError) as ctx_pol:
                reg.update_catalog_entry(
                    entry.catalog_entry_id,
                    capabilities=ModelCapabilities(
                        context_window_tokens=32768,
                        context_window_provenance="user_declared",
                        max_output_tokens=2048,
                        max_output_provenance="user_declared",
                        structured_output_mode="json_schema_strict",
                        structured_output_provenance="user_declared",
                    ),
                    policy_limits=ModelPolicyLimits(max_input_tokens_policy=65536),
                )
            self.assertEqual(ctx_pol.exception.code, "policy_exceeds_model_capacity")

            # Valid user declaration + tighter policy limit -> admissible with honest warnings
            updated_entry, snap2 = reg.update_catalog_entry(
                entry.catalog_entry_id,
                capabilities=ModelCapabilities(
                    context_window_tokens=32768,
                    context_window_provenance="user_declared",
                    max_output_tokens=4096,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_object_prompt_guided",
                    structured_output_provenance="user_declared",
                    usage_reporting="reported",
                ),
                policy_limits=ModelPolicyLimits(max_input_tokens_policy=16384, max_output_tokens_policy=1024),
            )
            readiness_ok = evaluate_production_run_admission(
                updated_entry, snap2.get_instance(inst.instance_id), snap2.get_account(acct.account_id)
            )
            self.assertTrue(readiness_ok.admissible)
            self.assertEqual(readiness_ok.effective_context_tokens, 16384)
            self.assertEqual(readiness_ok.effective_output_tokens, 1024)
            self.assertIn("context_window_not_probe_verified", readiness_ok.warnings)
            self.assertIn("unknown_pricing", readiness_ok.warnings)

    def test_origin_change_blocks_silent_credential_reuse_and_requires_explicit_rebind(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(display_name="Provider A", base_url="https://origin-1.example.test/v1")
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Acct 1", raw_secret=CANARY_KEY_A1)

            # FINDING-P1A-02 strengthened contract: same-origin base_path change (/v1 -> /v2)
            # MUST also refuse silent credential reuse without explicit invalidation/rebind!
            old_binding = inst.approved_endpoint_binding
            with self.assertRaises(RegistryConflictError) as ctx_path:
                reg.update_provider_instance(inst.instance_id, base_url="https://origin-1.example.test/v2")
            self.assertEqual(ctx_path.exception.code, "endpoint_binding_change_requires_explicit_rebind")

            # Origin change without explicit opt-in is REFUSED
            with self.assertRaises(RegistryConflictError) as ctx:
                reg.update_provider_instance(inst.instance_id, base_url="https://origin-2.example.test/v1")
            self.assertEqual(ctx.exception.code, "origin_change_requires_explicit_rebind")

            # Origin change WITH explicit opt-in disables accounts & marks rebind_required
            changed_inst, snap_changed = reg.update_provider_instance(
                inst.instance_id,
                base_url="https://origin-2.example.test/v1",
                allow_origin_change_invalidating_bindings=True,
            )
            self.assertEqual(changed_inst.canonical_origin, "https://origin-2.example.test")
            stale_acct = snap_changed.get_account(acct.account_id)
            self.assertFalse(stale_acct.enabled)
            self.assertEqual(stale_acct.binding_state, "rebind_required")
            self.assertEqual(stale_acct.health_status.state, "origin_rebind_required")

            # Cannot re-enable or resolve old credential against new origin!
            with self.assertRaises(RegistryValidationError):
                reg.update_account_metadata(acct.account_id, enabled=True)
            with self.assertRaises(SecretBindingMismatchError):
                reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id)
            with self.assertRaises(SecretBindingMismatchError):
                reg.resolve_pinned_secret_version(
                    instance_id=inst.instance_id,
                    account_id=acct.account_id,
                    secret_id=acct.secret_ref.secret_id,
                    version=1,
                    pinned_origin="https://origin-2.example.test",
                    pinned_endpoint=changed_inst.approved_endpoint_binding,
                )

            # Historical pinned run on OLD origin + OLD approved endpoint tuple can STILL resolve v1!
            with reg.resolve_pinned_secret_version(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                secret_id=acct.secret_ref.secret_id,
                version=1,
                pinned_origin="https://origin-1.example.test",
                pinned_endpoint=old_binding,
            ) as old_lease:
                self.assertEqual(old_lease.reveal(), CANARY_KEY_A1)

            # Explicit rebind creates v2 bound to origin-2 while retaining v1 for pinned runs
            rebound_acct, _ = reg.rotate_account_secret(
                acct.account_id,
                new_raw_secret=CANARY_KEY_REBOUND,
                allow_origin_rebind=True,
                enable_after_rebind=True,
            )
            self.assertTrue(rebound_acct.enabled)
            self.assertEqual(rebound_acct.binding_state, "bound")
            self.assertEqual(rebound_acct.bound_origin, "https://origin-2.example.test")
            self.assertEqual(rebound_acct.secret_ref.version, 2)
            self.assertEqual(len(rebound_acct.retained_secret_refs), 1)
            with reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id) as new_lease:
                self.assertEqual(new_lease.reveal(), CANARY_KEY_REBOUND)

    def test_unsupported_protocol_future_schema_never_overwritten_and_corrupt_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)

            # Unsupported protocol rejected
            for bad_proto in ("anthropic_messages", "openai_responses", "gemini_native", "custom_proto"):
                with self.assertRaises(RegistryValidationError) as ctx:
                    reg.create_provider_instance(
                        display_name="Future",
                        base_url="https://api.example.test/v1",
                        protocol=bad_proto,
                    )
                self.assertEqual(ctx.exception.code, "unsupported_protocol")

            # Future schema v2 on disk -> read raises RegistryUnsupportedVersionError AND write NEVER overwrites it!
            reg_dir.mkdir(mode=0o700)
            reg_file = reg_dir / REGISTRY_FILE_NAME
            future_bytes = json.dumps({"schema": "ankare.api-provider-registry/2", "revision": 5}).encode("utf-8")
            reg_file.write_bytes(future_bytes)
            reg_file.chmod(0o600)

            with self.assertRaises(RegistryUnsupportedVersionError):
                reg.load_snapshot()
            with self.assertRaises(RegistryUnsupportedVersionError):
                reg.create_provider_instance(display_name="Should Not Overwrite", base_url="https://api.example.test/v1")
            self.assertEqual(reg_file.read_bytes(), future_bytes)

            # Corrupt/truncated JSON -> RegistryCorruptError
            reg_file.write_bytes(b'{"schema": "ankare.api-provider-registry/1", "revision": ')
            with self.assertRaises(RegistryCorruptError) as ctx_corrupt:
                reg.load_snapshot()
            self.assertEqual(ctx_corrupt.exception.code, "corrupt_json")

            # Unknown top-level field -> RegistryCorruptError
            reg_file.write_bytes(
                json.dumps(
                    {
                        "schema": REGISTRY_SCHEMA,
                        "revision": 1,
                        "updated_at_utc": "2026-11-27T06:00:00Z",
                        "instances": [],
                        "accounts": [],
                        "catalog": [],
                        "extra_unexpected_field": True,
                    }
                ).encode("utf-8")
            )
            with self.assertRaises(RegistryCorruptError):
                reg.load_snapshot()

            # Oversized file (>4 MiB) -> RegistryCorruptError
            reg_file.write_bytes(b" " * (MAX_REGISTRY_BYTES + 16))
            with self.assertRaises(RegistryCorruptError) as ctx_big:
                reg.load_snapshot()
            self.assertEqual(ctx_big.exception.code, "registry_file_too_large")

    def test_symlink_and_permission_security_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1) Symlink registry directory
            real_dir = base / "real_dir"
            real_dir.mkdir(mode=0o700)
            link_dir = base / "link_dir"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(RegistryCorruptError):
                ApiProviderRegistry(directory=link_dir).load_snapshot()

            # 2) Group-readable registry directory (0750)
            bad_mode_dir = base / "bad_mode_dir"
            bad_mode_dir.mkdir(mode=0o750)
            bad_mode_dir.chmod(0o750)
            with self.assertRaises(RegistryCorruptError) as ctx_d:
                ApiProviderRegistry(directory=bad_mode_dir).load_snapshot()
            self.assertEqual(ctx_d.exception.code, "unsafe_directory_permissions")

            # 3) Symlink registry.json file
            good_dir = base / "good_dir"
            good_dir.mkdir(mode=0o700)
            decoy = base / "decoy.json"
            decoy.write_text("{}")
            decoy.chmod(0o600)
            (good_dir / REGISTRY_FILE_NAME).symlink_to(decoy)
            with self.assertRaises(RegistryCorruptError) as ctx_f:
                ApiProviderRegistry(directory=good_dir).load_snapshot()
            self.assertEqual(ctx_f.exception.code, "unsafe_file_symlink")

            # 4) Group-readable registry.json file (0640)
            (good_dir / REGISTRY_FILE_NAME).unlink()
            reg_file = good_dir / REGISTRY_FILE_NAME
            reg_file.write_text("{}")
            reg_file.chmod(0o640)
            with self.assertRaises(RegistryCorruptError):
                ApiProviderRegistry(directory=good_dir).load_snapshot()

            # 5) World-writable parent without sticky bit
            ww_parent = base / "ww_parent"
            ww_parent.mkdir(mode=0o777)
            ww_parent.chmod(0o777)
            try:
                with self.assertRaises(RegistryCorruptError) as ctx_p:
                    ApiProviderRegistry(directory=ww_parent / "api_providers").create_provider_instance(
                        display_name="Unsafe Parent",
                        base_url="https://api.example.test/v1",
                    )
                self.assertEqual(ctx_p.exception.code, "unsafe_world_writable_parent")
            finally:
                ww_parent.chmod(0o700)

            # 6) Symlink lock file refused (O_NOFOLLOW)
            lock_dir = base / "lock_symlink_dir"
            lock_dir.mkdir(mode=0o700)
            decoy_lock = base / "decoy.lock"
            decoy_lock.write_text("")
            decoy_lock.chmod(0o600)
            (lock_dir / REGISTRY_LOCK_NAME).symlink_to(decoy_lock)
            with self.assertRaises(RegistryCorruptError) as ctx_lk:
                ApiProviderRegistry(directory=lock_dir).create_provider_instance(
                    display_name="Symlink Lock",
                    base_url="https://api.example.test/v1",
                )
            self.assertEqual(ctx_lk.exception.code, "unsafe_lock_file")

    def test_concurrent_multiwriter_serialization_preserves_all_writes(self):
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, _ = _make_store()
            # Pre-create directory/file once, then spawn 6 concurrent writers
            seed = ApiProviderRegistry(directory=reg_dir, secret_store=store)
            seed.create_provider_instance(display_name="Seed", base_url="https://seed.example.test/v1")

            errors: list[BaseException] = []
            created_ids: list[str] = []
            lock = threading.Lock()

            def _worker(idx: int) -> None:
                try:
                    w_reg = ApiProviderRegistry(directory=reg_dir, secret_store=store, lock_timeout_seconds=5.0)
                    inst, _ = w_reg.create_provider_instance(
                        display_name=f"Concurrent-{idx}",
                        base_url=f"https://worker-{idx}.example.test/v1",
                    )
                    with lock:
                        created_ids.append(inst.instance_id)
                except BaseException as exc:
                    with lock:
                        errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(errors, [])
            final_snap = seed.load_snapshot()
            self.assertEqual(len(final_snap.instances), 7)
            self.assertEqual(final_snap.revision, 7)
            self.assertEqual(len(set(created_ids)), 6)

    def test_catalog_per_account_512_and_retained_secret_16_limits_and_repr_hygiene(self):
        from rea_api_provider_registry import (
            MAX_CATALOG_ENTRIES_PER_ACCOUNT,
            MAX_RETAINED_SECRET_VERSIONS_PER_ACCOUNT,
        )

        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(display_name="Bounds", base_url="https://bounds.example.test/v1")
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Acct", raw_secret=CANARY_KEY_A1)

            # 512 catalog entries via discovery succeeds; 513th fails with RegistryLimitError
            obs_512 = [DiscoveredModelObservation(raw_model_id=f"org/model-{i}") for i in range(MAX_CATALOG_ENTRIES_PER_ACCOUNT)]
            snap_512 = reg.apply_discovery_snapshot(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                observations=obs_512,
            )
            self.assertEqual(len(snap_512.catalog), MAX_CATALOG_ENTRIES_PER_ACCOUNT)
            with self.assertRaises(RegistryLimitError) as ctx_cat:
                reg.add_manual_model(
                    instance_id=inst.instance_id,
                    account_id=acct.account_id,
                    raw_model_id="org/model-513",
                )
            self.assertEqual(ctx_cat.exception.code, "catalog_per_account_limit_exceeded")

            # 16 retained secret versions via rotation succeeds; 17th fails closed with RegistryLimitError
            for r in range(MAX_RETAINED_SECRET_VERSIONS_PER_ACCOUNT):
                reg.rotate_account_secret(
                    acct.account_id,
                    new_raw_secret=f"sk-synthetic-rot-{r:02d}-111122223333ABCD",
                )
            with self.assertRaises(RegistryLimitError) as ctx_ret:
                reg.rotate_account_secret(acct.account_id, new_raw_secret=CANARY_KEY_ROTATED)
            self.assertEqual(ctx_ret.exception.code, "retained_secret_version_limit_exceeded")

            # Verify repr() of snapshot, instance, account, and secret_ref NEVER contains raw secrets
            final_snap = reg.load_snapshot()
            rendered = repr(final_snap)
            self.assertNotIn(CANARY_KEY_A1, rendered)
            self.assertNotIn(CANARY_KEY_ROTATED, rendered)
            self.assertNotIn("sk-synthetic-rot-", rendered)

    def test_stale_revision_cas_and_external_lock_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            reg_a = ApiProviderRegistry(directory=reg_dir, lock_timeout_seconds=0.2)
            reg_b = ApiProviderRegistry(directory=reg_dir, lock_timeout_seconds=0.2)

            inst, snap1 = reg_a.create_provider_instance(display_name="P1", base_url="https://p1.example.test/v1")
            # Writer B commits revision 2
            _, snap2 = reg_b.update_provider_instance(inst.instance_id, display_name="P1-B", expected_revision=1)
            self.assertEqual(snap2.revision, 2)

            # Writer A tries stale expected_revision=1 -> RegistryStaleRevisionError
            with self.assertRaises(RegistryStaleRevisionError) as ctx:
                reg_a.update_provider_instance(inst.instance_id, display_name="P1-A-Stale", expected_revision=1)
            self.assertEqual(ctx.exception.expected_revision, 1)
            self.assertEqual(ctx.exception.actual_revision, 2)
            self.assertEqual(reg_a.load_snapshot().get_instance(inst.instance_id).display_name, "P1-B")

            # Hold external flock -> RegistryLockedError
            lock_fd = os.open(str(reg_dir / REGISTRY_LOCK_NAME), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(RegistryLockedError):
                    reg_a.update_provider_instance(inst.instance_id, display_name="Blocked")
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)

    def test_collection_size_limits_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)

            # Max 32 instances
            first_inst = None
            for idx in range(MAX_PROVIDER_INSTANCES):
                inst, _ = reg.create_provider_instance(
                    display_name=f"Inst-{idx}",
                    base_url=f"https://inst-{idx}.example.test/v1",
                )
                if first_inst is None:
                    first_inst = inst
            with self.assertRaises(RegistryLimitError) as ctx_i:
                reg.create_provider_instance(display_name="Inst-33", base_url="https://inst-33.example.test/v1")
            self.assertEqual(ctx_i.exception.code, "instance_limit_exceeded")

            # Max 16 accounts per instance
            assert first_inst is not None
            first_acct = None
            for idx in range(MAX_ACCOUNTS_PER_INSTANCE):
                acct, _ = reg.create_account(
                    instance_id=first_inst.instance_id,
                    display_label=f"Acct-{idx}",
                    raw_secret=f"sk-synthetic-limit-key-{idx:02d}-00001111ABCD",
                )
                if first_acct is None:
                    first_acct = acct
            with self.assertRaises(RegistryLimitError) as ctx_a:
                reg.create_account(
                    instance_id=first_inst.instance_id,
                    display_label="Acct-17",
                    raw_secret="sk-synthetic-limit-key-17-00001111ABCD",
                )
            self.assertEqual(ctx_a.exception.code, "accounts_per_instance_limit_exceeded")

            # Max 64 enabled models for role selection
            assert first_acct is not None
            for idx in range(MAX_ENABLED_MODELS_FOR_ROLES):
                reg.add_manual_model(
                    instance_id=first_inst.instance_id,
                    account_id=first_acct.account_id,
                    raw_model_id=f"org/model-{idx}",
                    enabled_for_roles=True,
                )
            with self.assertRaises(RegistryLimitError) as ctx_m:
                reg.add_manual_model(
                    instance_id=first_inst.instance_id,
                    account_id=first_acct.account_id,
                    raw_model_id="org/model-65",
                    enabled_for_roles=True,
                )
            self.assertEqual(ctx_m.exception.code, "enabled_model_limit_exceeded")
            # Adding a DISABLED 65th model in catalog is still permitted!
            m65, _ = reg.add_manual_model(
                instance_id=first_inst.instance_id,
                account_id=first_acct.account_id,
                raw_model_id="org/model-65",
                enabled_for_roles=False,
            )
            self.assertFalse(m65.enabled_for_roles)

    def test_partial_save_fault_injection_pre_replace_compensation_vs_ambiguous_post_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, runner = _make_store()
            base_reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)
            inst, _ = base_reg.create_provider_instance(display_name="FaultTest", base_url="https://fault.example.test/v1")

            # 1) Pre-replace commit failure during create_account -> orphan compensated!
            reg_pre_fail = ApiProviderRegistry(
                directory=reg_dir,
                secret_store=store,
                commit_fault_hook=FaultHook(fail_before_replace=True),
            )
            with self.assertRaises(RegistryCommitError) as ctx1:
                reg_pre_fail.create_account(
                    instance_id=inst.instance_id,
                    display_label="Orphaned",
                    raw_secret=CANARY_KEY_A1,
                )
            self.assertEqual(ctx1.exception.code, "commit_failed_pre_replace_compensated")
            self.assertEqual(ctx1.exception.commit_outcome, "not_committed")
            self.assertTrue(ctx1.exception.orphan_compensated)
            self.assertEqual(ctx1.exception.pending_reconciliation, ())
            self.assertEqual(len(runner.items), 0)
            self.assertEqual(len(base_reg.load_snapshot().accounts), 0)

            # 2) Create a valid account (v1), then inject pre-replace failure on rotate (v2)
            # -> ONLY new orphan v2 is compensated; EXISTING v1 MUST remain untouched!
            acct, _ = base_reg.create_account(
                instance_id=inst.instance_id,
                display_label="Stable V1",
                raw_secret=CANARY_KEY_A1,
            )
            self.assertEqual(len(runner.items), 1)
            with self.assertRaises(RegistryCommitError) as ctx2:
                reg_pre_fail.rotate_account_secret(acct.account_id, new_raw_secret=CANARY_KEY_ROTATED)
            self.assertTrue(ctx2.exception.orphan_compensated)
            self.assertEqual(len(runner.items), 1)
            self.assertEqual(base_reg.load_snapshot().get_account(acct.account_id).secret_ref.version, 1)
            with base_reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id) as lease:
                self.assertEqual(lease.reveal(), CANARY_KEY_A1)

            # 3) Pre-replace commit failure + compensation delete failure -> honest pending_reconciliation!
            class FailDeleteOnSecondCallHook(FaultHook):
                def before_temp_replace(self, temp_path: Path, target_path: Path) -> None:
                    runner.next_result = SubprocessResult(returncode=1, stdout=b"", stderr=b"keyring locked during clear")
                    raise OSError("disk full before replace")

            reg_comp_fail = ApiProviderRegistry(
                directory=reg_dir,
                secret_store=store,
                commit_fault_hook=FailDeleteOnSecondCallHook(),
            )
            with self.assertRaises(RegistryCommitError) as ctx3:
                reg_comp_fail.rotate_account_secret(acct.account_id, new_raw_secret=CANARY_KEY_ROTATED)
            self.assertEqual(ctx3.exception.code, "commit_failed_pre_replace_orphan_uncompensated")
            self.assertFalse(ctx3.exception.orphan_compensated)
            self.assertEqual(len(ctx3.exception.pending_reconciliation), 1)
            self.assertEqual(ctx3.exception.pending_reconciliation[0].secret_ref.version, 2)
            # Existing v1 STILL intact!
            with base_reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id) as lease:
                self.assertEqual(lease.reveal(), CANARY_KEY_A1)

            # 4) Ambiguous post-replace failure (dir_fsync fails AFTER os.replace)
            # -> MUST NOT blindly delete new secret, because registry on disk already points to it!
            reg_ambig = ApiProviderRegistry(
                directory=reg_dir,
                secret_store=store,
                commit_fault_hook=FaultHook(fail_after_replace=True),
            )
            with self.assertRaises(RegistryCommitError) as ctx4:
                reg_ambig.rotate_account_secret(acct.account_id, new_raw_secret=CANARY_KEY_ROTATED)
            self.assertEqual(ctx4.exception.code, "commit_outcome_ambiguous")
            self.assertEqual(ctx4.exception.commit_outcome, "ambiguous")
            self.assertFalse(ctx4.exception.orphan_compensated)
            self.assertEqual(len(ctx4.exception.pending_reconciliation), 1)
            # Registry on disk committed v2, and because we did NOT blindly delete v2, v2 still resolves!
            snap_after = base_reg.load_snapshot()
            self.assertEqual(snap_after.get_account(acct.account_id).secret_ref.version, 2)
            with base_reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id) as lease_v2:
                self.assertEqual(lease_v2.reveal(), CANARY_KEY_ROTATED)

    def test_reference_guard_and_post_delete_secret_cleanup_failure_reconciliation(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, runner = _make_store()

            # 1) Default unverified guard blocks purge_secrets=True, allows deferred delete (purge_secrets=False)
            reg_default = ApiProviderRegistry(directory=reg_dir, secret_store=store)
            inst, _ = reg_default.create_provider_instance(display_name="GuardTest", base_url="https://guard.example.test/v1")
            acct, _ = reg_default.create_account(instance_id=inst.instance_id, display_label="Acct 1", raw_secret=CANARY_KEY_A1)
            with self.assertRaises(RegistryActiveReferenceError) as ctx_unv:
                reg_default.delete_account(acct.account_id, purge_secrets=True)
            self.assertEqual(ctx_unv.exception.code, "unverified_reference_guard")

            # 2) Authoritative guard marking account in_use blocks deletion completely
            guard = ConfigurableReferenceGuard(verified=True)
            guard.in_use_accounts.add((inst.instance_id, acct.account_id))
            reg_guarded = ApiProviderRegistry(directory=reg_dir, secret_store=store, reference_guard=guard)
            with self.assertRaises(RegistryActiveReferenceError) as ctx_busy:
                reg_guarded.delete_account(acct.account_id, purge_secrets=False)
            self.assertEqual(ctx_busy.exception.code, "account_in_use_by_run")
            self.assertEqual(ctx_busy.exception.active_run_ids, ("run-active-1",))

            # Rotate to create retained v1 + active v2
            guard.in_use_accounts.clear()
            acct_v2, _ = reg_guarded.rotate_account_secret(acct.account_id, new_raw_secret=CANARY_KEY_ROTATED)
            old_ref = acct_v2.retained_secret_refs[0]

            # Retained v1 in use -> purge_retained_secret_version refused!
            guard.in_use_versions.add((old_ref.secret_id, old_ref.version))
            with self.assertRaises(RegistryActiveReferenceError):
                reg_guarded.purge_retained_secret_version(acct.account_id, secret_id=old_ref.secret_id, version=old_ref.version)

            # Release v1 -> explicit purge deletes ONLY v1, leaving v2 intact
            guard.in_use_versions.clear()
            purge_outcome, snap_purged = reg_guarded.purge_retained_secret_version(
                acct.account_id, secret_id=old_ref.secret_id, version=old_ref.version
            )
            self.assertEqual(purge_outcome.status, "purged")
            self.assertEqual(len(snap_purged.get_account(acct.account_id).retained_secret_refs), 0)
            self.assertEqual(len(runner.items), 1)

            # 3) Post-delete secret cleanup failure -> registry deleted cleanly, honest reconciliation returned!
            runner.next_result = SubprocessResult(returncode=1, stdout=b"", stderr=b"keyring locked during delete")
            cleanup_outcome, snap_deleted = reg_guarded.delete_account(acct.account_id, purge_secrets=True)
            self.assertIsNone(snap_deleted.get_account(acct.account_id))
            self.assertEqual(cleanup_outcome.status, "cleanup_failed_reconciliation_required")
            self.assertEqual(len(cleanup_outcome.pending_reconciliation), 1)
            self.assertEqual(cleanup_outcome.pending_reconciliation[0].error_code, "keyring_locked")

    def test_secret_free_export_and_import_validation_seam(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            local_pol = NetworkPolicy(
                require_https=False,
                local_http_opt_in=True,
                local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
            )
            inst, _ = reg.create_provider_instance(
                display_name="Local Loopback Test",
                base_url="http://127.0.0.1:8080/v1",
                network_policy=local_pol,
            )
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Local Key", raw_secret=CANARY_KEY_A1)
            _, snap = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="local/Model-X",
                enabled_for_roles=True,
            )

            exported = export_registry_template(snap)
            exported_text = json.dumps(exported)
            # Zero secret material, zero secret_ref, zero fingerprint, zero masked_hint!
            for forbidden in (
                CANARY_KEY_A1,
                acct.secret_ref.secret_id,
                acct.secret_ref.masked_hint,
                acct.secret_ref.key_fingerprint_sha256,
                acct.secret_ref.fingerprint_salt,
                "secret_ref",
            ):
                self.assertNotIn(forbidden, exported_text)

            # Dry-run import against empty target -> requires explicit local secret binding
            plan_empty = validate_import_template(exported, existing_snapshot=None)
            self.assertEqual(plan_empty.instance_count, 1)
            self.assertEqual(plan_empty.account_slot_count, 1)
            self.assertTrue(plan_empty.account_requirements[0].requires_explicit_local_secret_binding)

            # Dry-run import against same local snapshot -> recognizes existing bound account
            plan_matched = validate_import_template(exported, existing_snapshot=snap)
            self.assertTrue(plan_matched.account_requirements[0].matched_existing_instance)
            self.assertTrue(plan_matched.account_requirements[0].matched_existing_account)
            self.assertFalse(plan_matched.account_requirements[0].requires_explicit_local_secret_binding)

            # Injecting secret fields into an import template MUST fail closed!
            poisoned = json.loads(exported_text)
            poisoned["account_slots"][0]["api_key"] = CANARY_KEY_A1
            with self.assertRaises(RegistryValidationError) as ctx_poison:
                validate_import_template(poisoned)
            self.assertEqual(ctx_poison.exception.code, "secret_material_in_import_template")

            _assert_zero_secrets_in_dir(self, Path(tmp), (CANARY_KEY_A1,))


if __name__ == "__main__":
    unittest.main()
