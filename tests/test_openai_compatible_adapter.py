"""Offline discovery & completion adapter tests for app/rea_openai_compatible_adapter.py (Phase 1B).

Strictly offline:
- Uses local loopback fake OpenAI-compatible HTTP server, fake SecretStore, and tempdir registry.
- Zero external DNS/network calls, zero real keyring calls, zero legacy file mutation.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import traceback
import unittest

sys.path[:0] = [
    str(Path(__file__).resolve().parents[1] / "app"),
    str(Path(__file__).resolve().parents[1] / "tests"),
]

from rea_api_provider_registry import (
    ApiProviderRegistry,
    ModelCapabilities,
    ModelPricing,
    RegistryStaleRevisionError,
)
from rea_api_secrets import SecretBackendLockedError
from rea_api_transport import HardenedApiTransport
from rea_api_url_policy import (
    EndpointPaths,
    LOCAL_ACCESS_SCOPE_LOOPBACK,
    NetworkPolicy,
)
from rea_claims import SYSV_ABI, WIN64_ABI
from rea_cloud_adapter import CloudConsent
from rea_decision_repair import validate_decision
from rea_inference import InferenceNotSent, InferenceUnresolved, ProviderRejected
from rea_llm_orchestration import decision_schema
from rea_model_adapter import ModelOutputError
from rea_openai_compatible_adapter import (
    ApiProviderEndpointPin,
    OpenAICompatibleApiAdapter,
    RECEIPT_SCHEMA,
    discover_models,
    sync_account_catalog,
)
from test_api_provider_registry import _assert_zero_secrets_in_dir, _make_store

TARGET_SHA = "69053581fb5a514424c27162dcfb5556a747595453642e1a990edd8c122512b4"
KEY_A1 = "sk-adapter-dummy-canary-A1-11112222AAAA"
KEY_A2 = "sk-adapter-dummy-canary-A2-33334444BBBB"
KEY_B1 = "sk-adapter-dummy-canary-B1-55556666CCCC"
KEY_A1_V2 = "sk-adapter-dummy-canary-A1V2-77778888DDDD"


def _sample_messages():
    body = {
        "target_sha256": TARGET_SHA,
        "goal": "Inspect function quote_total",
        "role": "planner",
        "instruction": "Choose next static action",
        "evidence": [
            {"id": 1, "agent": "headers", "kind": "analysis_request", "data_excerpt": "ELF64 x86-64", "truncated": False},
        ],
        "decision_constraints": {"required_evidence_refs": [1]},
    }
    return [
        {"role": "system", "content": "Return JSON decision."},
        {"role": "user", "content": json.dumps(body)},
    ]


def _valid_elf_decision():
    return {
        "rationale": "Inspect strings to identify referenced symbols.",
        "evidence_refs": [1],
        "hypotheses": ["Binary may contain helper routines."],
        "actions": [{"operation": "strings", "procedure": ""}],
        "assessment": "insufficient",
        "claims": [
            {
                "kind": "function_return",
                "abi": SYSV_ABI,
                "procedure": "0x401000",
                "arguments": [1],
                "expected_return": 42,
                "evidence_refs": [1],
            }
        ],
    }


def _valid_pe_decision():
    return {
        "rationale": "Verify Win64 PE function behavior.",
        "evidence_refs": [1],
        "hypotheses": ["Win64 helper returns integer status."],
        "actions": [{"operation": "headers", "procedure": ""}],
        "assessment": "insufficient",
        "claims": [
            {
                "kind": "function_return",
                "abi": WIN64_ABI,
                "procedure": "0x140001000",
                "arguments": [2],
                "expected_return": 7,
                "evidence_refs": [1],
            }
        ],
    }


class _FakeOpenAIServer:
    """Configurable local loopback fake OpenAI-compatible HTTP server."""

    def __init__(self):
        self.recorded_requests: list[dict] = []
        self.handler_fn = self._default_handler
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _dispatch(self, method: str):
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                rec = {
                    "method": method,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body_bytes": raw_body,
                }
                with outer._lock:
                    outer.recorded_requests.append(rec)
                    fn = outer.handler_fn
                status, headers, body = fn(rec, self)
                if status is None:
                    # Simulate abrupt socket drop mid-response
                    self.connection.close()
                    return
                self.send_response(status)
                for hk, hv in headers.items():
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_GET(self):
                self._dispatch("GET")

            def do_POST(self):
                self._dispatch("POST")

            def log_message(self, format, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @staticmethod
    def _default_handler(rec, _handler):
        return 200, {"Content-Type": "application/json"}, b'{"data":[]}'

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


def _loopback_policy():
    return NetworkPolicy(
        require_https=False,
        local_http_opt_in=True,
        local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
    )


class TestOpenAICompatibleDiscoveryAndAdapter(unittest.TestCase):
    def setUp(self):
        self.srv = _FakeOpenAIServer()
        self.srv2 = _FakeOpenAIServer()

    def tearDown(self):
        self.srv.close()
        self.srv2.close()

    def test_discovery_per_account_isolation_pagination_unsupported_and_malformed_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst_a, _ = reg.create_provider_instance(
                display_name="Provider A",
                base_url=f"http://127.0.0.1:{self.srv.port}/v1",
                network_policy=_loopback_policy(),
            )
            inst_b, _ = reg.create_provider_instance(
                display_name="Provider B",
                base_url=f"http://127.0.0.1:{self.srv2.port}/v1",
                network_policy=_loopback_policy(),
            )
            acct_a1, _ = reg.create_account(instance_id=inst_a.instance_id, display_label="A1", raw_secret=KEY_A1)
            acct_a2, _ = reg.create_account(instance_id=inst_a.instance_id, display_label="A2", raw_secret=KEY_A2)
            acct_b1, _ = reg.create_account(instance_id=inst_b.instance_id, display_label="B1", raw_secret=KEY_B1)

            # Account-scoped discovery: A1 gets Exact-Model-128k (vendor ID hint MUST NOT invent capacity!), A2 gets different models
            def _acct_aware_models(rec, _h):
                auth = rec["headers"].get("authorization", "")
                if auth == f"Bearer {KEY_A1}":
                    payload = {
                        "data": [
                            {"id": "vendor/Exact-Model-128k", "display_name": "N" * 160},
                            {"id": "vendor/Exact-Model-128k", "display_name": "Duplicate"},
                            {"id": "vendor/Declared-Cap", "context_window": 32768, "max_output_tokens": 4096},
                        ]
                    }
                    return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode()
                if auth == f"Bearer {KEY_A2}":
                    payload = {"data": [{"id": "vendor/Account2-Only"}]}
                    return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode()
                return 401, {"Content-Type": "application/json"}, b'{"error":{"code":"invalid_api_key"}}'

            self.srv.handler_fn = _acct_aware_models
            self.srv2.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps({"data": [{"id": "vendor/Exact-Model-128k"}]}).encode(),
            )

            res_a1, snap1 = sync_account_catalog(reg, instance_id=inst_a.instance_id, account_id=acct_a1.account_id)
            self.assertTrue(res_a1.ok)
            self.assertEqual(res_a1.duplicate_ids_skipped, 1)
            self.assertEqual(len(res_a1.observations), 2)

            # Vendor ID hint "128k" MUST NOT fabricate context_window_tokens; stays None/unknown!
            m_hint = next(e for e in snap1.catalog_for_account(inst_a.instance_id, acct_a1.account_id) if e.raw_model_id == "vendor/Exact-Model-128k")
            self.assertIsNone(m_hint.capabilities.context_window_tokens)
            self.assertEqual(m_hint.capabilities.context_window_provenance, "unknown")
            self.assertFalse(m_hint.enabled_for_roles)  # Never auto-enabled!
            self.assertEqual(len(m_hint.display_name), 120)

            res_a2, snap2 = sync_account_catalog(reg, instance_id=inst_a.instance_id, account_id=acct_a2.account_id)
            self.assertTrue(res_a2.ok)
            # Same model ID on Provider B stays isolated from Provider A
            res_b1, snap3 = sync_account_catalog(reg, instance_id=inst_b.instance_id, account_id=acct_b1.account_id)
            self.assertTrue(res_b1.ok)
            self.assertEqual(
                {e.raw_model_id for e in snap3.catalog_for_account(inst_a.instance_id, acct_a2.account_id)},
                {"vendor/Account2-Only"},
            )
            self.assertEqual(
                {e.raw_model_id for e in snap3.catalog_for_account(inst_b.instance_id, acct_b1.account_id)},
                {"vendor/Exact-Model-128k"},
            )

            # Malformed JSON (duplicate keys) -> typed failure + last-known-good preserved!
            self.srv.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                b'{"data": [], "data": [{"id": "bad"}]}',
            )
            res_mal, snap_mal = sync_account_catalog(reg, instance_id=inst_a.instance_id, account_id=acct_a1.account_id)
            self.assertFalse(res_mal.ok)
            self.assertEqual(res_mal.status, "malformed_catalog_response")
            self.assertEqual(len(snap_mal.catalog_for_account(inst_a.instance_id, acct_a1.account_id)), 2)
            self.assertEqual(snap_mal.get_account(acct_a1.account_id).catalog_refresh_state.last_generation, 1)

            # Unsupported discovery (404 / 405) -> manual model UI seam, no completion fallback!
            self.srv.handler_fn = lambda rec, _h: (404, {"Content-Type": "application/json"}, b'{"error":"not found"}')
            res_404, snap_404 = sync_account_catalog(reg, instance_id=inst_a.instance_id, account_id=acct_a1.account_id)
            self.assertFalse(res_404.ok)
            self.assertEqual(res_404.status, "unsupported_discovery")
            self.assertEqual(res_404.http_status, 404)
            self.assertTrue(all(r["method"] == "GET" for r in self.srv.recorded_requests))

            # Unsupported arbitrary next_url pagination -> NEVER follows next_url, marks partial, preserves absent models!
            self.srv.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "data": [{"id": "vendor/Exact-Model-128k"}],
                    "next_url": "https://evil.example.test/steal",
                }).encode(),
            )
            res_part, snap_part = sync_account_catalog(reg, instance_id=inst_a.instance_id, account_id=acct_a1.account_id)
            self.assertTrue(res_part.ok)
            self.assertFalse(res_part.catalog_complete)
            self.assertEqual(res_part.completeness_reason, "partial_pagination_unsupported")
            # vendor/Declared-Cap NOT marked missing_from_remote because catalog was partial!
            decl = next(e for e in snap_part.catalog_for_account(inst_a.instance_id, acct_a1.account_id) if e.raw_model_id == "vendor/Declared-Cap")
            self.assertEqual(decl.availability_state, "discovered_live")

            # Stale expected_revision refused
            with self.assertRaises(RegistryStaleRevisionError):
                sync_account_catalog(
                    reg,
                    instance_id=inst_a.instance_id,
                    account_id=acct_a1.account_id,
                    expected_revision=0,
                )

            _assert_zero_secrets_in_dir(self, Path(tmp), (KEY_A1, KEY_A2, KEY_B1))

    def test_completion_all_three_structured_modes_elf_pe_schemas_and_honest_receipts(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(
                display_name="Generic OpenAI",
                base_url=f"http://127.0.0.1:{self.srv.port}/v1",
                network_policy=_loopback_policy(),
            )
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Primary", raw_secret=KEY_A1)

            consent = CloudConsent(TARGET_SHA, allow_goal=True, allow_excerpts=True, allow_task_scope=True)
            elf_schema = decision_schema(claim_abis=(SYSV_ABI,))
            pe_schema = decision_schema(claim_abis=(WIN64_ABI,))

            modes_and_payloads = [
                ("json_schema_strict", json.dumps(_valid_elf_decision()), elf_schema),
                ("json_object_prompt_guided", json.dumps(_valid_elf_decision()), elf_schema),
                ("prompt_only_strict_parse", "```json\n" + json.dumps(_valid_pe_decision()) + "\n```", pe_schema),
            ]

            for idx, (mode, content_str, schema) in enumerate(modes_and_payloads):
                model_id = f"org/Model-{mode}"
                _, snap = reg.add_manual_model(
                    instance_id=inst.instance_id,
                    account_id=acct.account_id,
                    raw_model_id=model_id,
                    enabled_for_roles=True,
                    capabilities=ModelCapabilities(
                        context_window_tokens=16384,
                        context_window_provenance="user_declared",
                        max_output_tokens=1024,
                        max_output_provenance="user_declared",
                        structured_output_mode=mode,
                        structured_output_provenance="user_declared",
                        reasoning_mode="openai_reasoning_effort" if idx == 0 else None,
                        reasoning_provenance="user_declared" if idx == 0 else "unknown",
                        reasoning_allowed_efforts=("low", "high") if idx == 0 else (),
                        temperature_supported=True if idx == 0 else None,
                    ),
                    pricing=(
                        ModelPricing(
                            pricing_provenance="user_declared",
                            input_per_million_micros=2_000_000,
                            output_per_million_micros=6_000_000,
                        )
                        if idx == 0
                        else ModelPricing()
                    ),
                )

                pin = ApiProviderEndpointPin.from_registry_snapshot(
                    snap,
                    instance_id=inst.instance_id,
                    account_id=acct.account_id,
                    raw_model_id=model_id,
                    temperature=0.0 if idx == 0 else None,
                    reasoning_effort="low" if idx == 0 else None,
                    safety_reserve_tokens=512,  # Exact 14848 input budget!
                )
                self.assertEqual(pin.input_budget_tokens, 14848)

                def _make_handler(resp_model, resp_content, include_usage):
                    def _h(rec, _handler):
                        body = {
                            "id": "chatcmpl-test-1",
                            "model": resp_model,
                            "choices": [
                                {
                                    "index": 0,
                                    "finish_reason": "stop",
                                    "message": {
                                        "role": "assistant",
                                        "content": resp_content,
                                        "reasoning_content": "internal thought NEVER used as decision",
                                    },
                                }
                            ],
                        }
                        if include_usage:
                            body["usage"] = {
                                "prompt_tokens": 500,
                                "completion_tokens": 100,
                                "total_tokens": 600,
                                "completion_tokens_details": {"reasoning_tokens": 25},
                                "prompt_tokens_details": {"cached_tokens": 100},
                            }
                        return 200, {"Content-Type": "application/json"}, json.dumps(body).encode()
                    return _h

                self.srv.handler_fn = _make_handler(model_id, content_str, include_usage=(idx != 1))
                adapter = OpenAICompatibleApiAdapter(pin=pin, consent=consent, registry=reg)
                events: list[dict] = []
                with adapter.observing(events.append):
                    result = adapter.complete(_sample_messages(), schema)

                # Verify exact wire payload shape for each structured mode
                last_wire = json.loads(self.srv.recorded_requests[-1]["body_bytes"].decode("utf-8"))
                self.assertEqual(last_wire["model"], model_id)
                self.assertFalse(last_wire["stream"])
                self.assertNotIn("tools", last_wire)
                if mode == "json_schema_strict":
                    self.assertEqual(last_wire["response_format"]["type"], "json_schema")
                    self.assertEqual(last_wire["temperature"], 0.0)
                    self.assertEqual(last_wire["reasoning_effort"], "low")
                elif mode == "json_object_prompt_guided":
                    self.assertEqual(last_wire["response_format"], {"type": "json_object"})
                    self.assertNotIn("temperature", last_wire)
                    self.assertNotIn("reasoning_effort", last_wire)
                else:
                    self.assertNotIn("response_format", last_wire)

                # Decision passes authoritative validate_decision!
                validate_decision(result["value"], schema, required_refs=[1], allowed_actions=None)

                # Honest receipt invariants
                receipt = result["receipt"]
                self.assertEqual(receipt["schema"], RECEIPT_SCHEMA)
                self.assertEqual(receipt["requested_model"], model_id)
                self.assertEqual(receipt["response_observed_model"], model_id)
                self.assertTrue(receipt["model_id_matched"])
                self.assertIsNone(receipt["attested_model"])
                self.assertFalse(receipt["actual_model_verified"])
                self.assertFalse(receipt["account_cryptographically_attested"])
                self.assertTrue(receipt["has_separate_reasoning_text"])
                self.assertEqual(receipt["coordinator_reserved_tokens"], 16384 + 1024)
                if idx == 0:
                    self.assertEqual(receipt["provider_reported_usage"]["usage_status"], "reported")
                    self.assertEqual(receipt["provider_reported_usage"]["reasoning_tokens"], 25)
                    self.assertEqual(receipt["provider_reported_usage"]["cached_input_tokens"], 100)
                    self.assertEqual(receipt["cost"]["cost_status"], "computed")
                    self.assertEqual(receipt["cost"]["cost_usd_micros"], 1600)  # 500*2 + 100*6 = 1600
                elif idx == 1:
                    self.assertEqual(receipt["provider_reported_usage"]["usage_status"], "missing")
                    self.assertIsNone(receipt["provider_reported_usage"]["prompt_tokens"])
                    self.assertEqual(receipt["cost"]["cost_status"], "unknown_pricing")
                    self.assertIsNone(receipt["cost"]["cost_usd_micros"])
                else:
                    self.assertEqual(receipt["provider_reported_usage"]["usage_status"], "reported")
                    self.assertEqual(receipt["cost"]["cost_status"], "unknown_pricing")
                    self.assertIsNone(receipt["cost"]["cost_usd_micros"])

                # Zero raw key anywhere in result, receipt, events, or identity
                blob = json.dumps({"result": result, "events": events, "identity": adapter.identity})
                self.assertNotIn(KEY_A1, blob)

    def test_negative_responses_http_errors_unresolved_no_retry_no_tool_exec_and_key_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(
                display_name="NegTests",
                base_url=f"http://127.0.0.1:{self.srv.port}/v1",
                network_policy=_loopback_policy(),
            )
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Primary", raw_secret=KEY_A1)
            _, snap = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Strict-Model",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=16384,
                    context_window_provenance="user_declared",
                    max_output_tokens=1024,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
            )
            pin = ApiProviderEndpointPin.from_registry_snapshot(
                snap, instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id="org/Strict-Model"
            )
            consent = CloudConsent(TARGET_SHA, allow_goal=True, allow_excerpts=True, allow_task_scope=True)
            schema = decision_schema(claim_abis=(SYSV_ABI,))

            # 1) Tools argument rejected pre-dispatch
            ad = OpenAICompatibleApiAdapter(pin=pin, consent=consent, registry=reg)
            with self.assertRaises(ValueError):
                ad.complete(_sample_messages(), schema, tools=[{"type": "function"}])
            self.assertEqual(len(self.srv.recorded_requests), 0)

            # 2) Unexpected tool_calls in response rejected (never executed)
            self.srv.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "id": "cmpl-tc",
                    "model": "org/Strict-Model",
                    "choices": [{
                        "finish_reason": "tool_calls",
                        "message": {"role": "assistant", "content": None, "tool_calls": [{"id": "1", "function": {"name": "shell"}}]},
                    }],
                }).encode(),
            )
            with self.assertRaises(ModelOutputError) as ctx_tc:
                ad.complete(_sample_messages(), schema)
            self.assertIn("unexpected_tool_call", str(ctx_tc.exception))

            # 3) Refusal, content_filter, length, multiple choices, wrong content-type, hidden-reasoning-only
            neg_responses = [
                ("model_refusal", 200, "application/json", {"model": "org/Strict-Model", "choices": [{"finish_reason": "stop", "message": {"refusal": "nope", "content": ""}}]}),
                ("model_refusal", 200, "application/json", {"model": "org/Strict-Model", "choices": [{"finish_reason": "content_filter", "message": {"content": "{}"}}]}),
                ("output_truncated_length", 200, "application/json", {"model": "org/Strict-Model", "choices": [{"finish_reason": "length", "message": {"content": '{"rationale":"cut'}}]}),
                ("exactly one choice", 200, "application/json", {"model": "org/Strict-Model", "choices": [{"finish_reason": "stop", "message": {"content": "{}"}}, {"finish_reason": "stop", "message": {"content": "{}"}}]}),
                ("non-JSON", 200, "text/html", "<html>oops</html>"),
                ("Empty model decision content", 200, "application/json", {"model": "org/Strict-Model", "choices": [{"finish_reason": "stop", "message": {"content": "", "reasoning_content": json.dumps(_valid_elf_decision())}}]}),
            ]
            for expected_substr, status, ct, body in neg_responses:
                raw_b = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.srv.handler_fn = lambda rec, _h, s=status, c=ct, b=raw_b: (s, {"Content-Type": c}, b)
                ad_n = OpenAICompatibleApiAdapter(pin=pin, consent=consent, registry=reg)
                with self.assertRaises(ModelOutputError) as ctx_n:
                    ad_n.complete(_sample_messages(), schema)
                self.assertIn(expected_substr, str(ctx_n.exception))

            # 4) Model identity mismatch: strict fails closed; explicit alias opt-in records mismatch honestly
            self.srv.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "id": "cmpl-alias",
                    "model": "org/Different-Model-Alias",
                    "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(_valid_elf_decision())}}],
                }).encode(),
            )
            with self.assertRaises(ProviderRejected) as ctx_mm:
                OpenAICompatibleApiAdapter(pin=pin, consent=consent, registry=reg).complete(_sample_messages(), schema)
            self.assertEqual(ctx_mm.exception.provenance["error_code"], "model_identity_mismatch")

            alias_pin = ApiProviderEndpointPin.from_registry_snapshot(
                snap,
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Strict-Model",
                strict_model_id_match=False,
            )
            alias_res = OpenAICompatibleApiAdapter(pin=alias_pin, consent=consent, registry=reg).complete(_sample_messages(), schema)
            self.assertEqual(alias_res["receipt"]["requested_model"], "org/Strict-Model")
            self.assertEqual(alias_res["receipt"]["response_observed_model"], "org/Different-Model-Alias")
            self.assertFalse(alias_res["receipt"]["model_id_matched"])
            self.assertFalse(alias_res["receipt"]["actual_model_verified"])
            self.assertIsNone(alias_res["receipt"]["attested_model"])

            # 5) HTTP error classification (401 echoing raw key!, 429 Retry-After with ZERO retry, 400 no downgrade,
            #    404 proven model missing vs 404 generic endpoint, 503) -> NEVER echoes raw key!
            http_cases = [
                (401, {"Content-Type": "application/json"}, f'{{"error":{{"message":"Bad key {KEY_A1}"}}}}'.encode(), "auth_rejected_401", None),
                (429, {"Content-Type": "application/json", "Retry-After": "45"}, b'{"error":{"code":"rate_limit"}}', "rate_limited_429", 45),
                (400, {"Content-Type": "application/json"}, b'{"error":{"param":"response_format","message":"json_schema unsupported"}}', "structured_output_unsupported", None),
                (404, {"Content-Type": "application/json"}, b'{"error":{"code":"model_not_found","message":"model does not exist"}}', "model_not_found", None),
                (404, {"Content-Type": "text/plain"}, b"nginx 404 page not found", "endpoint_not_found_404", None),
                (503, {"Content-Type": "application/json"}, b'{"error":"overloaded"}', "upstream_server_error_5xx", None),
            ]
            for status, hdrs, body, expected_code, expected_ra in http_cases:
                reqs_before = len(self.srv.recorded_requests)
                self.srv.handler_fn = lambda rec, _h, s=status, hd=hdrs, b=body: (s, hd, b)
                ad_e = OpenAICompatibleApiAdapter(pin=pin, consent=consent, registry=reg)
                with self.assertRaises(ProviderRejected) as ctx_e:
                    ad_e.complete(_sample_messages(), schema)
                # Exactly 1 HTTP request: ZERO hidden retries!
                self.assertEqual(len(self.srv.recorded_requests), reqs_before + 1)
                self.assertEqual(ctx_e.exception.provenance["error_code"], expected_code)
                self.assertEqual(ctx_e.exception.provenance.get("retry_after_seconds"), expected_ra)
                rendered = f"{ctx_e.exception}\n{repr(ctx_e.exception)}\n{json.dumps(ctx_e.exception.provenance)}\n{traceback.format_exc()}"
                self.assertNotIn(KEY_A1, rendered)
                if expected_code == "model_not_found":
                    self.assertTrue(ctx_e.exception.provenance["model_not_found_proven"])
                elif expected_code == "endpoint_not_found_404":
                    self.assertFalse(ctx_e.exception.provenance["model_not_found_proven"])

            # 6) Post-send abrupt disconnect -> InferenceUnresolved, blocks subsequent call, zero retry!
            self.srv.handler_fn = lambda rec, _h: (None, {}, b"")
            ad_drop = OpenAICompatibleApiAdapter(pin=pin, consent=consent, registry=reg)
            reqs_before = len(self.srv.recorded_requests)
            with self.assertRaises(InferenceUnresolved):
                ad_drop.complete(_sample_messages(), schema)
            self.assertEqual(len(self.srv.recorded_requests), reqs_before + 1)
            self.assertIsNotNone(ad_drop.unresolved)
            with self.assertRaises(InferenceUnresolved):
                ad_drop.complete(_sample_messages(), schema)
            self.assertEqual(len(self.srv.recorded_requests), reqs_before + 1)

            # 7) Pre-send connect failure -> InferenceNotSent, _dispatch_seq stays 0!
            dead_port_inst, _ = reg.create_provider_instance(
                display_name="DeadPort",
                base_url="http://127.0.0.1:1/v1",
                network_policy=_loopback_policy(),
            )
            dead_acct, _ = reg.create_account(instance_id=dead_port_inst.instance_id, display_label="D", raw_secret=KEY_A1)
            _, dead_snap = reg.add_manual_model(
                instance_id=dead_port_inst.instance_id,
                account_id=dead_acct.account_id,
                raw_model_id="org/Dead",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=16384,
                    context_window_provenance="user_declared",
                    max_output_tokens=1024,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
            )
            dead_pin = ApiProviderEndpointPin.from_registry_snapshot(
                dead_snap, instance_id=dead_port_inst.instance_id, account_id=dead_acct.account_id, raw_model_id="org/Dead"
            )
            ad_dead = OpenAICompatibleApiAdapter(pin=dead_pin, consent=consent, registry=reg)
            with self.assertRaises(InferenceNotSent):
                ad_dead.complete(_sample_messages(), schema)
            self.assertEqual(ad_dead._dispatch_seq, 0)

    def test_frozen_snapshot_survives_mid_run_secret_rotation_and_endpoint_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, _ = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(
                display_name="PinTest",
                base_url=f"http://127.0.0.1:{self.srv.port}/v1",
                network_policy=_loopback_policy(),
            )
            acct, _ = reg.create_account(instance_id=inst.instance_id, display_label="Primary", raw_secret=KEY_A1)
            _, snap_v1 = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Pinned-Model",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=16384,
                    context_window_provenance="user_declared",
                    max_output_tokens=1024,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
            )

            # Freeze pin at v1 before mutations
            pin_v1 = ApiProviderEndpointPin.from_registry_snapshot(
                snap_v1, instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id="org/Pinned-Model"
            )
            consent = CloudConsent(TARGET_SHA, allow_goal=True, allow_excerpts=True, allow_task_scope=True)
            adapter_v1 = OpenAICompatibleApiAdapter(pin=pin_v1, consent=consent, registry=reg)

            # Mutate registry: rotate key v1 -> v2 AND explicitly change base_path to /v2!
            reg.rotate_account_secret(acct.account_id, new_raw_secret=KEY_A1_V2)
            reg.update_provider_instance(
                inst.instance_id,
                base_url=f"http://127.0.0.1:{self.srv.port}/v2",
                allow_endpoint_change_invalidating_bindings=True,
            )

            # Pinned adapter_v1 MUST still send v1 key to /v1/chat/completions!
            self.srv.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "id": "cmpl-pinned",
                    "model": "org/Pinned-Model",
                    "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(_valid_elf_decision())}}],
                }).encode(),
            )
            res = adapter_v1.complete(_sample_messages(), decision_schema(claim_abis=(SYSV_ABI,)))
            last_req = self.srv.recorded_requests[-1]
            self.assertEqual(last_req["path"], "/v1/chat/completions")
            self.assertEqual(last_req["headers"]["authorization"], f"Bearer {KEY_A1}")
            self.assertEqual(res["receipt"]["secret_ref_version"], 1)

    def test_discovery_pagination_auth_vs_connection_and_predispatch_boundaries_and_cross_abi_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, runner = _make_store()
            reg = ApiProviderRegistry(directory=Path(tmp) / "api_providers", secret_store=store)
            inst, _ = reg.create_provider_instance(
                display_name="EdgeCheck",
                base_url=f"http://127.0.0.1:{self.srv.port}/v1",
                network_policy=_loopback_policy(),
            )
            acct, snap0 = reg.create_account(instance_id=inst.instance_id, display_label="Primary", raw_secret=KEY_A1)

            # 1) Supported same-origin cursor pagination (2 pages -> complete!)
            def _paged_models(rec, _h):
                if rec["path"] == "/v1/models":
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "data": [{"id": "org/Page1-Model"}],
                        "has_more": True,
                        "last_id": "cursor_p1",
                    }).encode()
                if rec["path"] == "/v1/models?after=cursor_p1":
                    return 200, {"Content-Type": "application/json"}, json.dumps({
                        "data": [{"id": "org/Page2-Model"}],
                        "has_more": False,
                    }).encode()
                return 404, {"Content-Type": "application/json"}, b"{}"

            self.srv.handler_fn = _paged_models
            res_p, snap_p = sync_account_catalog(
                reg, instance_id=inst.instance_id, account_id=acct.account_id, allow_pagination=True
            )
            self.assertTrue(res_p.ok)
            self.assertTrue(res_p.catalog_complete)
            self.assertEqual(res_p.pages_fetched, 2)
            self.assertEqual(
                {e.raw_model_id for e in snap_p.catalog_for_account(inst.instance_id, acct.account_id)},
                {"org/Page1-Model", "org/Page2-Model"},
            )

            # 2) Auth error (401/403) distinct from connection error and 429 rate-limit
            self.srv.handler_fn = lambda rec, _h: (401, {"Content-Type": "application/json"}, b'{"error":"unauthorized"}')
            res_401, _ = sync_account_catalog(reg, instance_id=inst.instance_id, account_id=acct.account_id)
            self.assertEqual(res_401.status, "auth_failed")
            self.assertEqual(res_401.http_status, 401)

            self.srv.handler_fn = lambda rec, _h: (429, {"Content-Type": "application/json", "Retry-After": "12"}, b"{}")
            res_429, _ = sync_account_catalog(reg, instance_id=inst.instance_id, account_id=acct.account_id)
            self.assertEqual(res_429.status, "rate_limited")
            self.assertEqual(res_429.retry_after_seconds, 12)

            # 3) Unknown capacity model CANNOT be pinned for production admission
            with self.assertRaises(ValueError) as ctx_unk:
                ApiProviderEndpointPin.from_registry_snapshot(
                    snap_p, instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id="org/Page1-Model"
                )
            self.assertIn("unknown_context_window_capacity", str(ctx_unk.exception))

            # 4) Explicit capability declaration with temperature_supported=False & no reasoning_mode rejects unsupported params
            _, snap_strict = reg.add_manual_model(
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Strict-Params",
                enabled_for_roles=True,
                capabilities=ModelCapabilities(
                    context_window_tokens=16384,
                    context_window_provenance="user_declared",
                    max_output_tokens=1024,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                    temperature_supported=False,
                ),
            )
            with self.assertRaises(ValueError):
                ApiProviderEndpointPin.from_registry_snapshot(
                    snap_strict, instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id="org/Strict-Params", temperature=0.2
                )
            with self.assertRaises(ValueError):
                ApiProviderEndpointPin.from_registry_snapshot(
                    snap_strict, instance_id=inst.instance_id, account_id=acct.account_id, raw_model_id="org/Strict-Params", reasoning_effort="high"
                )

            pin = ApiProviderEndpointPin.from_registry_snapshot(
                snap_strict,
                instance_id=inst.instance_id,
                account_id=acct.account_id,
                raw_model_id="org/Strict-Params",
                safety_reserve_tokens=512,
            )

            # 5) CloudConsent refusal & 14848 input budget overflow fail BEFORE dispatch!
            reqs_before = len(self.srv.recorded_requests)
            bad_consent = CloudConsent(TARGET_SHA, allow_goal=False, allow_excerpts=False, allow_task_scope=False)
            with self.assertRaises(ValueError):
                OpenAICompatibleApiAdapter(pin=pin, consent=bad_consent, registry=reg).complete(
                    _sample_messages(), decision_schema(claim_abis=(SYSV_ABI,))
                )
            good_consent = CloudConsent(TARGET_SHA, allow_goal=True, allow_excerpts=True, allow_task_scope=True)
            huge_msgs = _sample_messages()
            huge_body = json.loads(huge_msgs[1]["content"])
            huge_body["evidence"][0]["data_excerpt"] = "X" * 16000
            huge_msgs[1]["content"] = json.dumps(huge_body)
            with self.assertRaises(ValueError) as ctx_bgt:
                OpenAICompatibleApiAdapter(pin=pin, consent=good_consent, registry=reg).complete(
                    huge_msgs, decision_schema(claim_abis=(SYSV_ABI,))
                )
            self.assertIn("input budget exceeded", str(ctx_bgt.exception))
            self.assertEqual(len(self.srv.recorded_requests), reqs_before)

            # 6) Keyring locked pre-send -> ProviderRejected(request_sent=False), zero HTTP requests!
            from rea_api_secrets import SubprocessResult
            runner.next_result = SubprocessResult(returncode=1, stdout=b"", stderr=b"keyring is locked")
            with self.assertRaises(ProviderRejected) as ctx_lk:
                OpenAICompatibleApiAdapter(pin=pin, consent=good_consent, registry=reg).complete(
                    _sample_messages(), decision_schema(claim_abis=(SYSV_ABI,))
                )
            self.assertFalse(ctx_lk.exception.provenance["request_sent"])
            self.assertEqual(ctx_lk.exception.provenance["error_code"], "secret_unavailable")
            self.assertEqual(len(self.srv.recorded_requests), reqs_before)

            # 7) Cross-ABI contamination rejected: WIN64_ABI claim against ELF64 SYSV_ABI schema fails validate()!
            self.srv.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "id": "cmpl-cross-abi",
                    "model": "org/Strict-Params",
                    "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(_valid_pe_decision())}}],
                }).encode(),
            )
            with self.assertRaises(ModelOutputError):
                OpenAICompatibleApiAdapter(pin=pin, consent=good_consent, registry=reg).complete(
                    _sample_messages(), decision_schema(claim_abis=(SYSV_ABI,))
                )

            # 8) Duplicate JSON keys inside decision content rejected by strict JSON parser!
            dup_content = '{"rationale":"a","rationale":"b","evidence_refs":[1],"hypotheses":[],"actions":[],"assessment":"insufficient"}'
            self.srv.handler_fn = lambda rec, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps({
                    "id": "cmpl-dup",
                    "model": "org/Strict-Params",
                    "choices": [{"finish_reason": "stop", "message": {"content": dup_content}}],
                }).encode(),
            )
            with self.assertRaises(ModelOutputError) as ctx_dup:
                OpenAICompatibleApiAdapter(pin=pin, consent=good_consent, registry=reg).complete(
                    _sample_messages(), decision_schema(claim_abis=(SYSV_ABI,))
                )
            self.assertIn("duplicate_json_key", str(ctx_dup.exception))


if __name__ == "__main__":
    unittest.main()
