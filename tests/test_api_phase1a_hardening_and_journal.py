"""Offline corrective regression & crash-injection tests closing FINDING-P1A-01..05.

Strictly offline:
- Uses ONLY tempdirs, synthetic dummy secrets, injected fake secret backends, and isolated
  child subprocesses (`os._exit`) simulating hard SIGKILL crashes without touching any real
  OS keyring, user ~/.config, or network.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path[:0] = [
    str(Path(__file__).resolve().parents[1] / "app"),
    str(Path(__file__).resolve().parents[1] / "tests"),
]

from rea_api_provider_registry import (
    ApiProviderRegistry,
    DiscoveredModelObservation,
    JOURNAL_FILE_NAME,
    JOURNAL_SCHEMA,
    MAX_JOURNAL_ENTRIES,
    ModelCapabilities,
    ModelPolicyLimits,
    REGISTRY_FILE_NAME,
    REGISTRY_SCHEMA,
    RegistryCommitError,
    RegistryConflictError,
    RegistryCorruptError,
    RegistryStaleRevisionError,
    RegistryUnsupportedVersionError,
    RegistryValidationError,
    evaluate_production_run_admission,
)
from rea_api_secrets import (
    BACKEND_OS_KEYRING_LIBSECRET,
    LinuxLibsecretBackend,
    SecretBackendTimeoutError,
    SecretBindingMismatchError,
    SecretRef,
    SecretStore,
    SecretValidationError,
    SubprocessResult,
)
from rea_api_url_policy import (
    ApprovedEndpointBinding,
    EndpointPaths,
    LOCAL_ACCESS_SCOPE_LOOPBACK,
    LOCAL_ACCESS_SCOPE_NONE,
    LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
    NetworkPolicy,
    UrlPolicyError,
    classify_ip_address,
    validate_base_url,
    validate_canonical_origin,
    validate_resolved_peer_ip,
)
from test_api_provider_registry import ConfigurableReferenceGuard, FaultHook, _assert_zero_secrets_in_dir, _make_store

CANARY_1 = "sk-hardening-dummy-key-alpha-11112222AAAA"
CANARY_2 = "sk-hardening-dummy-key-bravo-33334444BBBB"
CANARY_3 = "sk-hardening-dummy-key-charlie-55556666CCCC"


class TestPhase1AHardeningFindings01To04(unittest.TestCase):
    def test_finding_01_ipv4_compatible_siit_mapped_and_scope_semantics(self):
        # 1) RFC 4291 deprecated IPv4-compatible IPv6 ::/96 and RFC 2765 SIIT ::ffff:0:0:0/96
        # MUST be denied, while ::1/128 loopback remains legitimate and ::/128 remains unspecified.
        permissive_lan = NetworkPolicy(
            require_https=False,
            local_http_opt_in=True,
            local_access_scope=LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
        )
        for bad_v6, expected_reason in (
            ("::169.254.169.254", "deprecated_ipv4_compatible_ipv6_denied"),
            ("::a9fe:a9fe", "deprecated_ipv4_compatible_ipv6_denied"),
            ("::127.0.0.1", "deprecated_ipv4_compatible_ipv6_denied"),
            ("::10.0.0.1", "deprecated_ipv4_compatible_ipv6_denied"),
            ("::ffff:0:169.254.169.254", "ipv4_translated_ipv6_denied"),
            ("::ffff:0:127.0.0.1", "ipv4_translated_ipv6_denied"),
            ("::ffff:0:8.8.8.8", "ipv4_translated_ipv6_denied"),
            ("64:ff9b::169.254.169.254", "reserved_address_denied"),
            ("64:ff9b:1::10.0.0.1", "reserved_address_denied"),
            ("2001:10::1", "reserved_address_denied"),
            ("2001:20::1", "reserved_address_denied"),
            ("3fff::1", "reserved_address_denied"),
            ("5f00::1", "reserved_address_denied"),
            ("4000::1", "non_global_address_denied"),
            ("192.88.99.1", "reserved_address_denied"),
        ):
            with self.subTest(ip=bad_v6):
                cls = classify_ip_address(bad_v6)
                self.assertTrue(cls.is_denied, f"Expected {bad_v6} denied, got {cls}")
                self.assertEqual(cls.deny_reason, expected_reason)
                with self.assertRaises(UrlPolicyError):
                    validate_resolved_peer_ip(bad_v6, scheme="https", policy=permissive_lan)
                with self.assertRaises(UrlPolicyError):
                    validate_resolved_peer_ip(bad_v6, scheme="http", policy=permissive_lan)

        # Audit reproduction URL MUST now fail closed
        with self.assertRaises(UrlPolicyError) as ctx_compat_url:
            validate_base_url("https://[::169.254.169.254]/v1")
        self.assertEqual(ctx_compat_url.exception.code, "deprecated_ipv4_compatible_ipv6_denied")
        with self.assertRaises(UrlPolicyError) as ctx_siit_url:
            validate_base_url("https://[::ffff:0:127.0.0.1]/v1", permissive_lan)
        self.assertEqual(ctx_siit_url.exception.code, "ipv4_translated_ipv6_denied")

        # ::1 loopback remains legitimate; :: remains denied_unspecified
        loop_v6 = classify_ip_address("::1")
        self.assertEqual(loop_v6.category, "loopback")
        self.assertFalse(loop_v6.is_denied)
        unspec_v6 = classify_ip_address("::")
        self.assertEqual(unspec_v6.category, "denied_unspecified")
        self.assertTrue(unspec_v6.is_denied)

        # Legitimate global unicast IPv6 in 2000::/3 stays public
        pub_v6 = classify_ip_address("2606:4700:4700::1111")
        self.assertEqual(pub_v6.category, "public")
        self.assertFalse(pub_v6.is_denied)

        # IPv4-mapped IPv6 peer IP rejected even when inner IPv4 is loopback/public
        for mapped in ("::ffff:127.0.0.1", "::ffff:8.8.8.8", "::ffff:10.0.0.1"):
            with self.assertRaises(UrlPolicyError):
                validate_resolved_peer_ip(mapped, scheme="https", policy=permissive_lan)

        # 2) local_access_scope='loopback_only' permits ONLY loopback for EVERY scheme (HTTP and HTTPS)!
        loopback_https = NetworkPolicy(
            require_https=True,
            local_http_opt_in=False,
            local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
        )
        self.assertEqual(validate_resolved_peer_ip("127.0.0.1", scheme="https", policy=loopback_https).category, "loopback")
        self.assertEqual(validate_resolved_peer_ip("::1", scheme="https", policy=loopback_https).category, "loopback")
        for non_loop in ("8.8.8.8", "2606:4700:4700::1111", "192.168.1.10", "10.0.0.5", "fd12:3456::1"):
            with self.assertRaises(UrlPolicyError) as ctx_l:
                validate_resolved_peer_ip(non_loop, scheme="https", policy=loopback_https)
            self.assertEqual(ctx_l.exception.code, "loopback_only_scope_violation")
        # Non-localhost DNS hostname also rejected under loopback_only even over HTTPS
        with self.assertRaises(UrlPolicyError) as ctx_dns_l:
            validate_base_url("https://api.example.test/v1", loopback_https)
        self.assertEqual(ctx_dns_l.exception.code, "loopback_only_scope_violation")

        # 3) local_access_scope='loopback_and_private_lan' must NOT accidentally allow public targets even over HTTPS!
        lan_https = NetworkPolicy(
            require_https=True,
            local_http_opt_in=False,
            local_access_scope=LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
        )
        self.assertEqual(validate_resolved_peer_ip("192.168.1.10", scheme="https", policy=lan_https).category, "private_lan")
        self.assertEqual(validate_resolved_peer_ip("127.0.0.1", scheme="https", policy=lan_https).category, "loopback")
        with self.assertRaises(UrlPolicyError) as ctx_pub_in_lan:
            validate_resolved_peer_ip("8.8.8.8", scheme="https", policy=lan_https)
        self.assertEqual(ctx_pub_in_lan.exception.code, "public_target_not_permitted_by_local_scope")
        with self.assertRaises(UrlPolicyError):
            validate_base_url("https://8.8.8.8/v1", lan_https)

        # 4) host_kind='localhost' MUST reject non-loopback DNS answers even under private LAN HTTPS policy!
        with self.assertRaises(UrlPolicyError) as ctx_lh:
            validate_resolved_peer_ip("192.168.1.10", scheme="https", policy=lan_https, host_kind="localhost")
        self.assertEqual(ctx_lh.exception.code, "localhost_must_resolve_to_loopback")
        with self.assertRaises(UrlPolicyError) as ctx_lh_pub:
            validate_resolved_peer_ip("8.8.8.8", scheme="https", policy=NetworkPolicy(), host_kind="localhost")
        self.assertEqual(ctx_lh_pub.exception.code, "localhost_must_resolve_to_loopback")

    def test_finding_02_canonical_origin_endpoint_tuple_binding_and_legacy_1a_rebind(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, runner = _make_store()
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)

            # 1) Direct SecretStore.create_secret rejects non-canonical bound_origin (path/query/fragment/userinfo/uppercase/default port)
            bad_origins = (
                "https://GATEWAY.Example.Test:443/tenant-a/v1?foo=bar",
                "https://gateway.example.test/v1",
                "https://gateway.example.test/",
                "https://gateway.example.test:443",
                "http://127.0.0.1:80",
                "https://user:pass@gateway.example.test",
                "https://gateway.example.test#frag",
                "https://[::169.254.169.254]",
                "http://public.example.test",
                "http://8.8.8.8",
            )
            for bad in bad_origins:
                with self.subTest(bound_origin=bad):
                    with self.assertRaises(UrlPolicyError):
                        validate_canonical_origin(bad)
                    with self.assertRaises(SecretValidationError) as ctx:
                        store.create_secret(
                            instance_id="prov_" + "a" * 32,
                            account_id="acct_" + "1" * 32,
                            bound_origin=bad,
                            raw_secret=CANARY_1,
                        )
                    self.assertEqual(ctx.exception.code, "invalid_bound_origin")

            # 2) Same-origin tenant path change (/tenant-a/v1 -> /tenant-b/v1), endpoint_paths change,
            # and network_policy change ALL refuse silent credential reuse and require explicit rebind.
            inst, _ = reg.create_provider_instance(
                display_name="Shared Proxy",
                base_url="https://gateway.example.test/tenant-a/v1",
            )
            acct, snap_a = reg.create_account(
                instance_id=inst.instance_id,
                display_label="Tenant A",
                raw_secret=CANARY_1,
            )
            binding_a = inst.approved_endpoint_binding

            # Direct SecretStore bypass without expected_endpoint MUST fail closed!
            with self.assertRaises(SecretBindingMismatchError) as ctx_direct:
                store.lookup_secret(
                    acct.secret_ref,
                    expected_instance_id=inst.instance_id,
                    expected_account_id=acct.account_id,
                    expected_origin=inst.canonical_origin,
                )
            self.assertEqual(ctx_direct.exception.code, "secret_endpoint_binding_required")

            # Direct SecretStore call with different tenant path binding MUST fail closed!
            wrong_path_binding = ApprovedEndpointBinding(
                canonical_origin="https://gateway.example.test",
                base_path="/tenant-b/v1",
                endpoint_paths=EndpointPaths(),
                network_policy=NetworkPolicy(),
            )
            with self.assertRaises(SecretBindingMismatchError) as ctx_wrong_ep:
                store.lookup_secret(
                    acct.secret_ref,
                    expected_instance_id=inst.instance_id,
                    expected_account_id=acct.account_id,
                    expected_origin=inst.canonical_origin,
                    expected_endpoint=wrong_path_binding,
                )
            self.assertEqual(ctx_wrong_ep.exception.code, "secret_endpoint_binding_mismatch")

            # Same-origin endpoint_paths change without explicit opt-in refused
            with self.assertRaises(RegistryConflictError) as ctx_ep_paths:
                reg.update_provider_instance(
                    inst.instance_id,
                    endpoint_paths=EndpointPaths(models_path="/alt/models", chat_completions_path="/alt/chat"),
                )
            self.assertEqual(ctx_ep_paths.exception.code, "endpoint_binding_change_requires_explicit_rebind")

            # Explicit same-origin tenant path change invalidates account binding without deleting old key
            inst_b, snap_b = reg.update_provider_instance(
                inst.instance_id,
                base_url="https://gateway.example.test/tenant-b/v1",
                allow_endpoint_change_invalidating_bindings=True,
            )
            acct_b = snap_b.get_account(acct.account_id)
            self.assertFalse(acct_b.enabled)
            self.assertEqual(acct_b.binding_state, "rebind_required")
            self.assertEqual(acct_b.health_status.state, "endpoint_rebind_required")
            with self.assertRaises(SecretBindingMismatchError):
                reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id)

            # In-flight frozen snapshot pinned to tenant-a can STILL resolve v1!
            with reg.resolve_pinned_secret_version(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                secret_id=acct.secret_ref.secret_id,
                version=1,
                pinned_origin="https://gateway.example.test",
                pinned_endpoint=binding_a,
                snapshot=snap_a,
            ) as pinned_lease:
                self.assertEqual(pinned_lease.reveal(), CANARY_1)

            # Explicit rebind to tenant-b creates v2 while retaining v1
            rebound, snap_c = reg.rotate_account_secret(
                acct.account_id,
                new_raw_secret=CANARY_2,
                allow_endpoint_rebind=True,
                enable_after_rebind=True,
            )
            self.assertTrue(rebound.enabled)
            self.assertEqual(rebound.bound_endpoint, inst_b.approved_endpoint_binding)
            self.assertEqual(len(rebound.retained_secret_refs), 1)
            self.assertEqual(len(runner.items), 2)

            # 3) Legacy Phase 1A registry.json without bound_endpoint/bound_endpoint_sha256:
            # Readable without crash, NEVER silently promoted to new trust scope -> requires explicit rebind!
            legacy_dir = Path(tmp) / "legacy_1a_copy"
            legacy_dir.mkdir(mode=0o700)
            legacy_store, _ = _make_store()
            legacy_ref = legacy_store.create_secret(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                bound_origin="https://gateway.example.test",
                raw_secret=CANARY_1,
            )
            self.assertIsNone(legacy_ref.bound_endpoint_sha256)
            legacy_doc = {
                "schema": REGISTRY_SCHEMA,
                "revision": 2,
                "updated_at_utc": "2026-11-27T06:00:00Z",
                "instances": [inst.to_dict()],
                "accounts": [
                    {
                        "account_id": acct.account_id,
                        "instance_id": inst.instance_id,
                        "display_label": "Legacy 1A Key",
                        "auth_kind": "bearer_api_key",
                        "bound_origin": "https://gateway.example.test",
                        "binding_state": "bound",
                        "secret_ref": legacy_ref.to_dict(),
                        "retained_secret_refs": [],
                        "enabled": True,
                        "is_default_for_instance": True,
                        "health_status": {
                            "state": "untested",
                            "last_checked_at_utc": None,
                            "last_error_code": None,
                            "cooldown_until_utc": None,
                        },
                        "catalog_refresh_state": {
                            "last_attempt_at_utc": None,
                            "last_success_at_utc": None,
                            "last_generation": 0,
                            "last_error_code": None,
                        },
                        "created_at_utc": "2026-11-27T06:00:00Z",
                        "updated_at_utc": "2026-11-27T06:00:00Z",
                    }
                ],
                "catalog": [],
            }
            legacy_file = legacy_dir / REGISTRY_FILE_NAME
            legacy_file.write_text(json.dumps(legacy_doc), encoding="utf-8")
            legacy_file.chmod(0o600)

            legacy_reg = ApiProviderRegistry(directory=legacy_dir, secret_store=legacy_store)
            legacy_snap = legacy_reg.load_snapshot()
            legacy_acct = legacy_snap.get_account(acct.account_id)
            self.assertIsNotNone(legacy_acct)
            self.assertIsNone(legacy_acct.bound_endpoint)
            # Resolving legacy account fails closed (requires explicit rebind!)
            with self.assertRaises(SecretBindingMismatchError) as ctx_leg:
                legacy_reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct.account_id)
            self.assertEqual(ctx_leg.exception.code, "account_endpoint_binding_rebind_required")
            # Adding a model on legacy account is NOT eligible and fails production admission
            m_leg, snap_leg_m = legacy_reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Legacy-Model",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=32768,
                    context_window_provenance="user_declared",
                    max_output_tokens=2048,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
            )
            self.assertEqual(snap_leg_m.eligible_models_for_account(inst.instance_id, acct.account_id), ())
            readiness = evaluate_production_run_admission(
                m_leg, snap_leg_m.get_instance(inst.instance_id), snap_leg_m.get_account(acct.account_id)
            )
            self.assertFalse(readiness.admissible)
            self.assertIn("account_endpoint_binding_rebind_required", readiness.blocking_reasons)

    def test_finding_03_capacity_policy_bounds_remote_display_name_and_limit_drop(self):
        # 1) max_output >= context rejected in ModelCapabilities & ModelPolicyLimits; bool rejected
        with self.assertRaises(RegistryValidationError):
            ModelCapabilities(
                context_window_tokens=4096,
                context_window_provenance="user_declared",
                max_output_tokens=4096,
                max_output_provenance="user_declared",
            )
        with self.assertRaises(RegistryValidationError):
            ModelPolicyLimits(max_input_tokens_policy=1024, max_output_tokens_policy=1024)
        with self.assertRaises(RegistryValidationError):
            ModelPolicyLimits(max_input_tokens_policy=1024, max_output_tokens_policy=4096)
        with self.assertRaises(RegistryValidationError):
            ModelPolicyLimits(max_input_tokens_policy=True)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(display_name="Cap", base_url="https://cap.example.test/v1")
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="A", raw_secret=CANARY_1)

            # 2) Effective output >= effective context (or leaving <= 0 after safety reserve) blocks admission!
            entry_tight, snap_tight = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Tight-Model",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=32768,
                    context_window_provenance="user_declared",
                    max_output_tokens=4096,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
                policy_limits=ModelPolicyLimits(max_input_tokens_policy=4096),
            )
            r_eq = evaluate_production_run_admission(
                entry_tight, snap_tight.get_instance(inst.instance_id), snap_tight.get_account(acct.account_id)
            )
            self.assertFalse(r_eq.admissible)
            self.assertIn("effective_output_exceeds_or_equals_context", r_eq.blocking_reasons)

            # Input budget + reserved output + safety reserve > context -> blocked!
            entry_narrow, snap_narrow = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Narrow-Model",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=16384,
                    context_window_provenance="user_declared",
                    max_output_tokens=1024,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
                policy_limits=ModelPolicyLimits(max_input_tokens_policy=1280, max_output_tokens_policy=1024),
            )
            # 1280 - 1024 - 256 == 0 -> blocked!
            r_zero = evaluate_production_run_admission(
                entry_narrow,
                snap_narrow.get_instance(inst.instance_id),
                snap_narrow.get_account(acct.account_id),
                safety_reserve_tokens=256,
            )
            self.assertFalse(r_zero.admissible)
            self.assertIn("insufficient_input_budget_after_output_and_safety", r_zero.blocking_reasons)

            # Standard 16384 / 1024 / 512 safety yields exact 14848 input budget!
            entry_std, snap_std = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Std-Model",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=16384,
                    context_window_provenance="probe_verified",
                    max_output_tokens=1024,
                    max_output_provenance="probe_verified",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="probe_verified",
                ),
            )
            r_std = evaluate_production_run_admission(
                entry_std,
                snap_std.get_instance(inst.instance_id),
                snap_std.get_account(acct.account_id),
                safety_reserve_tokens=512,
            )
            self.assertTrue(r_std.admissible)
            self.assertEqual(r_std.effective_input_budget_tokens, 14848)

            # 3) Remote long display_name (>120 chars + control chars) sanitized/bounded while raw_model_id NEVER truncated!
            long_raw_id = "vendor/" + "M" * 180
            snap_disc = reg.apply_discovery_snapshot(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                observations=[
                    DiscoveredModelObservation(raw_model_id=long_raw_id, display_name="D" * 160 + "\r\nEvil"),
                    DiscoveredModelObservation(raw_model_id="vendor/Policy-Drop-Model"),
                ],
            )
            long_entry = next(e for e in snap_disc.catalog if e.raw_model_id == long_raw_id)
            self.assertEqual(long_entry.raw_model_id, long_raw_id)
            self.assertEqual(len(long_entry.raw_model_id), 187)
            self.assertEqual(len(long_entry.display_name), 120)
            self.assertNotIn("\n", long_entry.display_name)

            # 4) Remote capability drop below existing user policy_limits MUST NOT fail entire batch
            # and MUST NOT silently mutate user policy; marks incompatible + blocks admission!
            drop_entry = next(e for e in snap_disc.catalog if e.raw_model_id == "vendor/Policy-Drop-Model")
            reg.update_catalog_entry(
                drop_entry.catalog_entry_id,
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=None,
                    context_window_provenance="unknown",
                    max_output_tokens=2048,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
                policy_limits=ModelPolicyLimits(max_input_tokens_policy=32768),
            )
            snap_after_drop = reg.apply_discovery_snapshot(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                observations=[
                    DiscoveredModelObservation(raw_model_id="vendor/Policy-Drop-Model", context_window_tokens=16384),
                    DiscoveredModelObservation(raw_model_id="vendor/Healthy-Sibling", context_window_tokens=65536),
                ],
            )
            dropped = snap_after_drop.get_catalog_entry(drop_entry.catalog_entry_id)
            self.assertEqual(dropped.capabilities.context_window_tokens, 16384)
            self.assertEqual(dropped.policy_limits.max_input_tokens_policy, 32768)  # NOT silently mutated!
            self.assertEqual(dropped.policy_compatibility_state, "policy_exceeds_remote_capacity")
            # Sibling model in the same batch succeeded cleanly!
            self.assertTrue(any(e.raw_model_id == "vendor/Healthy-Sibling" for e in snap_after_drop.catalog))
            # Admission fails closed on the incompatible entry
            r_drop = evaluate_production_run_admission(
                dropped,
                snap_after_drop.get_instance(inst.instance_id),
                snap_after_drop.get_account(acct.account_id),
            )
            self.assertFalse(r_drop.admissible)
            self.assertIn("policy_exceeds_model_capacity", r_drop.blocking_reasons)

            # 5) Partial catalog (catalog_complete=False) MUST NOT mark absent models missing_from_remote!
            snap_partial = reg.apply_discovery_snapshot(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                observations=[DiscoveredModelObservation(raw_model_id="vendor/Healthy-Sibling")],
                catalog_complete=False,
            )
            self.assertFalse(snap_partial.get_account(acct.account_id).catalog_refresh_state.last_catalog_complete)
            self.assertEqual(
                snap_partial.get_catalog_entry(drop_entry.catalog_entry_id).availability_state,
                "discovered_live",
            )

    def test_finding_04_duplicate_json_keys_depth_strict_bool_and_missing_dir_parent_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            reg_dir = base / "api_providers"
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)
            inst, _ = reg.create_provider_instance(display_name="P4", base_url="https://p4.example.test/v1")
            reg_file = reg_dir / REGISTRY_FILE_NAME
            valid_bytes = reg_file.read_bytes()

            # 1) Top-level AND nested duplicate JSON keys rejected
            dup_top = (
                f'{{"schema":"{REGISTRY_SCHEMA}","revision":1,"revision":99,'
                '"updated_at_utc":"2026-11-27T06:00:00Z","instances":[],"accounts":[],"catalog":[]}'
            ).encode("utf-8")
            reg_file.write_bytes(dup_top)
            with self.assertRaises(RegistryCorruptError) as ctx_dup1:
                reg.load_snapshot()
            self.assertEqual(ctx_dup1.exception.code, "duplicate_json_key")

            dup_nested = valid_bytes.replace(
                b'"models_path": "/models"',
                b'"models_path": "/models", "models_path": "/evil"',
                1,
            )
            reg_file.write_bytes(dup_nested)
            with self.assertRaises(RegistryCorruptError) as ctx_dup2:
                reg.load_snapshot()
            self.assertEqual(ctx_dup2.exception.code, "duplicate_json_key")

            # 2) Deeply nested JSON rejected cleanly as RegistryCorruptError (NOT raw RecursionError!)
            reg_file.write_bytes((b'{"a":' * 1500) + b"1" + (b"}" * 1500))
            with self.assertRaises(RegistryCorruptError) as ctx_depth:
                reg.load_snapshot()
            self.assertEqual(ctx_depth.exception.code, "json_depth_exceeded")

            # Restore valid registry
            reg_file.write_bytes(valid_bytes)

            # 3) Strict bool validation on create_account and update_account_metadata
            for bad_bool in ("false", "true", 1, 0):
                with self.assertRaises(RegistryValidationError):
                    reg.create_account(
                        instance_id=inst.instance_id,
                        display_label="BadBool",
                        raw_secret=CANARY_1,
                        is_default_for_instance=bad_bool,  # type: ignore[arg-type]
                    )
            acct, _ = reg.create_account(
                instance_id=inst.instance_id,
                display_label="GoodBool",
                raw_secret=CANARY_1,
                is_default_for_instance=True,
            )
            with self.assertRaises(RegistryValidationError):
                reg.update_account_metadata(acct.account_id, is_default_for_instance="false")  # type: ignore[arg-type]

            # 4) load_snapshot() on missing directory with symlink parent MUST fail closed BEFORE empty return!
            real_parent = base / "real_parent"
            real_parent.mkdir(mode=0o700)
            sym_parent = base / "sym_parent"
            sym_parent.symlink_to(real_parent)
            with self.assertRaises(RegistryCorruptError) as ctx_sym:
                ApiProviderRegistry(directory=sym_parent / "nonexistent_api_providers").load_snapshot()
            self.assertEqual(ctx_sym.exception.code, "unsafe_parent_symlink")


class TestFinding05DurableReconciliationJournal(unittest.TestCase):
    def test_journal_crash_windows_proofs_idempotent_reconcile_and_reference_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, runner = _make_store()
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)
            inst, _ = reg.create_provider_instance(display_name="Journal", base_url="https://journal.example.test/v1")

            # Clean initial read-only inspection performs ZERO disk writes to journal
            rep0 = reg.inspect_reconciliation_status()
            self.assertTrue(rep0.all_clean)
            self.assertFalse(rep0.journal_exists)
            self.assertFalse((reg_dir / JOURNAL_FILE_NAME).exists())

            # Case A: Simulated hard crash AFTER durable intent recorded, BEFORE secret write!
            class CrashAfterIntentHook:
                def after_journal_intent_before_secret_write(self, entry):
                    raise SystemExit(99)

            reg_crash_a = ApiProviderRegistry(directory=reg_dir, secret_store=store, commit_fault_hook=CrashAfterIntentHook())
            with self.assertRaises(SystemExit):
                reg_crash_a.create_account(instance_id=inst.instance_id, display_label="CrashA", raw_secret=CANARY_1)
            self.assertEqual(len(runner.items), 0)
            self.assertEqual(stat.S_IMODE((reg_dir / JOURNAL_FILE_NAME).lstat().st_mode), 0o600)
            _assert_zero_secrets_in_dir(self, Path(tmp), (CANARY_1,))
            # Verify journal contains NO fingerprint_salt / key_fingerprint_sha256 / masked_hint
            j_text = (reg_dir / JOURNAL_FILE_NAME).read_text(encoding="utf-8")
            self.assertNotIn("fingerprint", j_text)
            self.assertNotIn("masked_hint", j_text)

            rep_a = reg.inspect_reconciliation_status()
            self.assertFalse(rep_a.all_clean)
            self.assertEqual(rep_a.known_uncommitted_count, 1)
            self.assertEqual(rep_a.entries[0].proven_state, "known_uncommitted")

            # Without verified reference guard, purge_uncommitted_orphans=True MUST fail closed!
            out_blocked = reg.reconcile_journal(purge_uncommitted_orphans=True)
            self.assertFalse(out_blocked.recovery_complete)
            self.assertEqual(len(out_blocked.blocked_by_reference_guard_ids), 1)

            # With verified reference guard, cleanup succeeds idempotently!
            guard = ConfigurableReferenceGuard(verified=True)
            reg_guarded = ApiProviderRegistry(directory=reg_dir, secret_store=store, reference_guard=guard)
            out_clean = reg_guarded.reconcile_journal(purge_uncommitted_orphans=True)
            self.assertTrue(out_clean.recovery_complete)
            self.assertEqual(len(out_clean.purged_uncommitted_refs), 1)
            # Second reconcile call is idempotent
            out_clean_2 = reg_guarded.reconcile_journal(purge_uncommitted_orphans=True)
            self.assertTrue(out_clean_2.recovery_complete)

            # Case B: Simulated hard crash AFTER secret write, BEFORE registry os.replace!
            class CrashAfterSecretHook:
                def after_secret_write_before_journal_update(self, entry):
                    raise SystemExit(99)

            reg_crash_b = ApiProviderRegistry(directory=reg_dir, secret_store=store, commit_fault_hook=CrashAfterSecretHook())
            with self.assertRaises(SystemExit):
                reg_crash_b.create_account(instance_id=inst.instance_id, display_label="CrashB", raw_secret=CANARY_1)
            # Keyring has the orphaned secret, registry does NOT!
            self.assertEqual(len(runner.items), 1)
            self.assertEqual(len(reg.load_snapshot().accounts), 0)
            rep_b = reg.inspect_reconciliation_status()
            self.assertEqual(rep_b.known_uncommitted_count, 1)
            self.assertEqual(rep_b.entries[0].proven_state, "known_uncommitted")
            out_b = reg_guarded.reconcile_journal(purge_uncommitted_orphans=True)
            self.assertTrue(out_b.recovery_complete)
            self.assertEqual(len(runner.items), 0)

            # Case C: Simulated hard crash AFTER registry os.replace + fsync, BEFORE final journal clear!
            class CrashBeforeJournalFinalizeHook:
                def after_registry_sync_before_journal_finalize(self, entry):
                    raise SystemExit(99)

            reg_crash_c = ApiProviderRegistry(
                directory=reg_dir, secret_store=store, commit_fault_hook=CrashBeforeJournalFinalizeHook()
            )
            with self.assertRaises(SystemExit):
                reg_crash_c.create_account(instance_id=inst.instance_id, display_label="CommittedC", raw_secret=CANARY_1)
            self.assertEqual(len(runner.items), 1)
            snap_c = reg.load_snapshot()
            self.assertEqual(len(snap_c.accounts), 1)
            acct_c = snap_c.accounts[0]

            rep_c = reg.inspect_reconciliation_status()
            self.assertEqual(rep_c.confirmed_committed_count, 1)
            self.assertEqual(rep_c.entries[0].proven_state, "confirmed_committed")
            self.assertFalse(rep_c.entries[0].safe_for_destructive_cleanup)

            # Reconcile finalizes journal WITHOUT deleting the committed secret!
            out_c = reg.reconcile_journal(purge_uncommitted_orphans=True)
            self.assertTrue(out_c.recovery_complete)
            self.assertEqual(len(out_c.finalized_committed_ids), 1)
            self.assertEqual(len(runner.items), 1)
            with reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct_c.account_id) as lease:
                self.assertEqual(lease.reveal(), CANARY_1)

            # Case D: Ambiguous post-replace commit failure + registry rollback/missing ref -> UNCERTAIN!
            # NEVER deletes secret and NEVER claims recovery_complete=True!
            reg_ambig = ApiProviderRegistry(
                directory=reg_dir, secret_store=store, commit_fault_hook=FaultHook(fail_after_replace=True)
            )
            snap_before_rot = reg.load_snapshot()
            reg_backup_bytes = (reg_dir / REGISTRY_FILE_NAME).read_bytes()
            with self.assertRaises(RegistryCommitError) as ctx_ambig:
                reg_ambig.rotate_account_secret(acct_c.account_id, new_raw_secret=CANARY_2)
            self.assertEqual(ctx_ambig.exception.commit_outcome, "ambiguous")
            # Simulate torn FS / backup restore where registry.json reverted to pre-replace state while journal says ambiguous
            (reg_dir / REGISTRY_FILE_NAME).write_bytes(reg_backup_bytes)
            rep_unc = reg.inspect_reconciliation_status()
            self.assertEqual(rep_unc.uncertain_count, 1)
            self.assertFalse(rep_unc.all_clean)
            self.assertEqual(rep_unc.entries[0].proven_state, "uncertain")
            self.assertFalse(rep_unc.entries[0].safe_for_destructive_cleanup)
            self.assertTrue(rep_unc.entries[0].recommended_next_step)

            # Even with verified guard + purge=True, UNCERTAIN entry MUST NOT be destructively cleaned!
            items_before = len(runner.items)
            out_unc = reg_guarded.reconcile_journal(purge_uncommitted_orphans=True, retry_pending_deletes=True)
            self.assertFalse(out_unc.recovery_complete)
            self.assertEqual(len(out_unc.uncertain_entry_ids), 1)
            self.assertEqual(len(runner.items), items_before)
            self.assertIn("uncertain", out_unc.operator_summary)
            # Original v1 secret is untouched!
            with reg.resolve_account_secret(instance_id=inst.instance_id, account_id=acct_c.account_id) as lease_v1:
                self.assertEqual(lease_v1.reveal(), CANARY_1)
            self.assertEqual(reg.load_snapshot().revision, snap_before_rot.revision)

    def test_journal_real_subprocess_sigkill_equivalent_and_stale_revision_and_cleanup_failure(self):
        """Real child OS process hard-exiting (`os._exit(9)`) mid-commit leaves crash-consistent journal."""
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            app_dir = str(Path(__file__).resolve().parents[1] / "app")
            tests_dir = str(Path(__file__).resolve().parents[1] / "tests")

            # Child process creates instance, starts create_account, and calls os._exit(9) right after intent write
            crash_script = (
                "import os, sys\n"
                f"sys.path[:0] = [{app_dir!r}, {tests_dir!r}]\n"
                "from rea_api_provider_registry import ApiProviderRegistry\n"
                "from test_api_provider_registry import _make_store\n"
                "reg_dir = sys.argv[1]\n"
                "store, _ = _make_store()\n"
                "base = ApiProviderRegistry(directory=reg_dir, secret_store=store)\n"
                "inst, _ = base.create_provider_instance(display_name='SubProc', base_url='https://sub.example.test/v1')\n"
                "class HardExitHook:\n"
                "    def after_journal_intent_before_secret_write(self, entry):\n"
                "        os._exit(9)\n"
                "crashing = ApiProviderRegistry(directory=reg_dir, secret_store=store, commit_fault_hook=HardExitHook())\n"
                "crashing.create_account(instance_id=inst.instance_id, display_label='Killed', raw_secret='sk-subproc-dummy-111122223333AAAA')\n"
            )
            proc = subprocess.run([sys.executable, "-c", crash_script, str(reg_dir)], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 9)

            store, runner = _make_store()
            guard = ConfigurableReferenceGuard(verified=True)
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store, reference_guard=guard)
            rep = reg.inspect_reconciliation_status()
            self.assertEqual(rep.known_uncommitted_count, 1)
            self.assertEqual(rep.registry_revision, 1)

            # Stale revision CAS check fails BEFORE writing any journal intent!
            inst_id = reg.load_snapshot().instances[0].instance_id
            with self.assertRaises(RegistryStaleRevisionError):
                reg.create_account(
                    instance_id=inst_id,
                    display_label="Stale",
                    raw_secret=CANARY_1,
                    expected_revision=0,
                )
            self.assertEqual(len(reg.inspect_reconciliation_status().entries), 1)

            # Clear uncommitted crash entry
            self.assertTrue(reg.reconcile_journal(purge_uncommitted_orphans=True).recovery_complete)

            # Post-delete cleanup failure persists durable journal entry and recovers on retry!
            acct, _ = reg.create_account(instance_id=inst_id, display_label="DelTest", raw_secret=CANARY_1)
            runner.next_result = SubprocessResult(returncode=1, stdout=b"", stderr=b"keyring locked during clear")
            outcome, _ = reg.delete_account(acct.account_id, purge_secrets=True)
            self.assertEqual(outcome.status, "cleanup_failed_reconciliation_required")
            rep_del = reg.inspect_reconciliation_status()
            self.assertEqual(rep_del.known_uncommitted_count, 1)
            self.assertEqual(rep_del.entries[0].entry.phase, "cleanup_failed")
            # Retry once keyring unlocked -> cleans up and clears journal!
            rec = reg.reconcile_journal(retry_pending_deletes=True)
            self.assertTrue(rec.recovery_complete)
            self.assertEqual(len(rec.purged_deleted_refs), 1)
            self.assertEqual(len(runner.items), 0)

    def test_journal_tamper_corrupt_symlink_permissions_future_version_and_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            reg_dir = base / "api_providers"
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)
            reg.create_provider_instance(display_name="Sec", base_url="https://sec.example.test/v1")
            j_path = reg_dir / JOURNAL_FILE_NAME

            # 1) Future journal schema -> RegistryUnsupportedVersionError and NEVER overwritten
            future_bytes = json.dumps({"schema": "ankare.api-provider-reconciliation-journal/2", "entries": []}).encode()
            j_path.write_bytes(future_bytes)
            j_path.chmod(0o600)
            with self.assertRaises(RegistryUnsupportedVersionError):
                reg.inspect_reconciliation_status()
            self.assertEqual(j_path.read_bytes(), future_bytes)

            # 2) Duplicate JSON keys in journal -> RegistryCorruptError
            j_path.write_bytes(
                f'{{"schema":"{JOURNAL_SCHEMA}","schema":"{JOURNAL_SCHEMA}","updated_at_utc":"2026-11-27T06:00:00Z","entries":[]}}'.encode()
            )
            with self.assertRaises(RegistryCorruptError) as ctx_dup:
                reg.inspect_reconciliation_status()
            self.assertEqual(ctx_dup.exception.code, "duplicate_json_key")

            # 3) Group-readable 0640 journal -> RegistryCorruptError
            j_path.write_bytes(
                json.dumps({"schema": JOURNAL_SCHEMA, "updated_at_utc": "2026-11-27T06:00:00Z", "entries": []}).encode()
            )
            j_path.chmod(0o640)
            with self.assertRaises(RegistryCorruptError):
                reg.inspect_reconciliation_status()

            # 4) Symlink journal -> RegistryCorruptError
            j_path.unlink()
            decoy = base / "decoy_journal.json"
            decoy.write_text("{}")
            decoy.chmod(0o600)
            j_path.symlink_to(decoy)
            with self.assertRaises(RegistryCorruptError) as ctx_sym:
                reg.inspect_reconciliation_status()
            self.assertEqual(ctx_sym.exception.code, "unsafe_file_symlink")
            j_path.unlink()

            # 5) Secret backend timeout records uncertain journal entry (not silently dropped!)
            inst_id = reg.load_snapshot().instances[0].instance_id
            runner_timeout = store._backend._runner  # type: ignore[attr-defined]
            runner_timeout.next_error = SecretBackendTimeoutError("backend_timeout", "timed out")
            with self.assertRaises(SecretBackendTimeoutError):
                reg.create_account(instance_id=inst_id, display_label="TimeoutKey", raw_secret=CANARY_3)
            rep_to = reg.inspect_reconciliation_status()
            self.assertEqual(rep_to.uncertain_count, 1)
            self.assertEqual(rep_to.entries[0].proven_state, "uncertain")
            self.assertFalse(rep_to.all_clean)

    def test_journal_simultaneous_rotation_serialization_and_retained_refs_preserved(self):
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "api_providers"
            store, runner = _make_store()
            reg = ApiProviderRegistry(directory=reg_dir, secret_store=store, lock_timeout_seconds=5.0)
            inst, _ = reg.create_provider_instance(display_name="SimRot", base_url="https://simrot.example.test/v1")
            acct, snap_v1 = reg.create_account(instance_id=inst.instance_id, display_label="Acct", raw_secret=CANARY_1)
            binding = inst.approved_endpoint_binding

            # Two concurrent threads racing on rotate_account_secret with SAME expected_revision -> exactly 1 succeeds, 1 gets stale revision
            results: list[str] = []
            lock = threading.Lock()

            def _cas_rot(secret_val: str) -> None:
                try:
                    w = ApiProviderRegistry(directory=reg_dir, secret_store=store, lock_timeout_seconds=5.0)
                    w.rotate_account_secret(acct.account_id, new_raw_secret=secret_val, expected_revision=snap_v1.revision)
                    with lock:
                        results.append("OK")
                except RegistryStaleRevisionError:
                    with lock:
                        results.append("STALE")

            t1 = threading.Thread(target=_cas_rot, args=(CANARY_2,))
            t2 = threading.Thread(target=_cas_rot, args=(CANARY_3,))
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)
            self.assertEqual(sorted(results), ["OK", "STALE"])
            # Journal is completely clean and retained v1 is still resolvable!
            self.assertTrue(reg.inspect_reconciliation_status().all_clean)
            snap_after = reg.load_snapshot()
            self.assertEqual(snap_after.get_account(acct.account_id).secret_ref.version, 2)
            with reg.resolve_pinned_secret_version(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                secret_id=acct.secret_ref.secret_id,
                version=1,
                pinned_origin=inst.canonical_origin,
                pinned_endpoint=binding,
            ) as lease_v1:
                self.assertEqual(lease_v1.reveal(), CANARY_1)


if __name__ == "__main__":
    unittest.main()
