"""Phase 1C tests: GATE-1C-01 fallback classification & GATE-1C-04 frozen pin, role policy, 1D contract & legacy compat.

Strictly offline using temporary directories, fake persistent libsecret store, and loopback HTTP/TLS servers.
Zero real API calls, zero real OS keyring calls, zero user config touches.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import ssl
import sys
import tempfile
import threading
import unittest

_APP_DIR = str(Path(__file__).resolve().parents[1] / "app")
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from rea_api_provider_registry import (
    ApiProviderRegistry,
    DiscoveredModelObservation,
    ModelCapabilities,
    ModelPolicyLimits,
    ModelPricing,
)
from rea_api_provider_runtime import (
    API_PROVIDER_CLOUD_SAFETY_RESERVE,
    ApiProviderRuntimeContext,
    api_provider_catalog,
    api_provider_runtime_scope,
    build_api_provider_adapter,
    build_api_provider_profile,
    enumerate_api_provider_role_candidates,
    inspect_api_provider_diagnostics,
    pin_from_api_provider_profile,
    validate_api_provider_profile,
    verify_pinned_api_provider_continuation,
)
from rea_api_secrets import LinuxLibsecretBackend, SecretStore, SubprocessResult
from rea_api_transport import HardenedApiTransport
from rea_api_url_policy import EndpointPaths, LOCAL_ACCESS_SCOPE_LOOPBACK, NetworkPolicy
from rea_claims import SYSV_ABI, WIN64_ABI
from rea_cloud_adapter import CloudConsent
from rea_engineer_gateway import (
    ENGINEER_PROVIDER_CONTRACTS,
    MODE_REVIEW_ONLY,
    SUPPORTED_ENGINEER_PROVIDERS,
    validate_engineer_policy,
)
from rea_inference import InferenceNotSent, InferenceUnresolved, ModelUnavailable, ProviderRejected
from rea_inference_receipts import NegativeInference
from rea_llm_orchestration import decision_schema
from rea_model_adapter import ModelOutputError
from rea_model_capabilities import LEGACY, enrich_profile, validate_profile
from rea_operations import fingerprint
from rea_role_models import RoleModels, classify_fallback_eligibility, transfer_direction
from rea_role_policy import (
    AUTHORITY,
    ROLES,
    SCHEMA as ROLE_POLICY_SCHEMA,
    build_role_adapter,
    inspect_provider_health,
    make_roles,
    profile_capability_summary,
    validate_policy,
)

TARGET_SHA = "69053581fb5a514424c27162dcfb5556a747595453642e1a990edd8c122512b4"
_CANARY_KEY_A = "sk-p1c-test-canary-alpha-" + "1" * 18 + "AAAA"
_CANARY_KEY_B = "sk-p1c-test-canary-bravo-" + "2" * 18 + "BBBB"
_CANARY_KEY_A2 = "sk-p1c-test-canary-alpha-v2-" + "3" * 16 + "CCCC"


class _MemoryFakeLibsecretRunner:
    def __init__(self) -> None:
        self.items: dict[str, str] = {}
        self.calls: list[str] = []

    @staticmethod
    def _key(argv: list[str], start: int) -> str:
        pairs = []
        i = start
        while i + 1 < len(argv):
            pairs.append((argv[i], argv[i + 1]))
            i += 2
        return json.dumps(sorted(pairs), separators=(",", ":"))

    def run(self, argv, *, stdin_bytes, env, timeout_seconds, max_output_bytes, cancel_event=None):
        argv_list = list(argv)
        cmd = argv_list[1]
        self.calls.append(cmd)
        if cmd == "store":
            self.items[self._key(argv_list, 3)] = stdin_bytes.decode("utf-8")
            return SubprocessResult(returncode=0, stdout=b"", stderr=b"")
        if cmd == "lookup":
            k = self._key(argv_list, 2)
            if k not in self.items:
                return SubprocessResult(returncode=1, stdout=b"", stderr=b"")
            return SubprocessResult(returncode=0, stdout=(self.items[k] + "\n").encode("utf-8"), stderr=b"")
        if cmd == "clear":
            self.items.pop(self._key(argv_list, 2), None)
            return SubprocessResult(returncode=0, stdout=b"", stderr=b"")
        return SubprocessResult(returncode=2, stdout=b"", stderr=b"unknown")


def _make_fake_store(service_name: str = "ankare.test1c.api_provider") -> tuple[SecretStore, _MemoryFakeLibsecretRunner]:
    runner = _MemoryFakeLibsecretRunner()
    backend = LinuxLibsecretBackend(
        executable_path="/usr/bin/secret-tool",
        runner=runner,
        timeout_seconds=2.0,
        env_provider=lambda: {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
        skip_executable_stat_check=True,
    )
    return SecretStore(backend=backend, service_name=service_name), runner


def _make_ephemeral_tls(tmpdir: Path) -> tuple[Path, Path, Path]:
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AnkaRe Phase 1C Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = tmpdir / "ca.pem"
    cert_pem = tmpdir / "srv.pem"
    key_pem = tmpdir / "srv.key"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, cert_pem, key_pem


class _LoopbackOpenAIServer:
    """Thread-safe local loopback HTTPS/HTTP OpenAI-compatible mock server."""

    def __init__(self, responder, *, tls_files: tuple[Path, Path] | None = None):
        self.responder = responder
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length else b""
                auth = self.headers.get("Authorization", "")
                try:
                    body_json = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    body_json = None
                req_rec = {
                    "path": self.path,
                    "auth": auth,
                    "body": body_json,
                    "raw_len": len(raw_body),
                }
                with parent._lock:
                    parent.requests.append(req_rec)
                    idx = len(parent.requests) - 1
                status, headers, payload = parent.responder(req_rec, idx)
                body_bytes = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                try:
                    self.send_response(status)
                    has_ct = any(k.lower() == "content-type" for k in headers)
                    if not has_ct:
                        self.send_header("Content-Type", "application/json")
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body_bytes)))
                    self.end_headers()
                    self.wfile.write(body_bytes)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                    pass

            def log_message(self, format, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls_files is not None:
            cert_pem, key_pem = tls_files
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert_pem), keyfile=str(key_pem))
            self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.scheme = "https" if tls_files is not None else "http"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.port}/v1"

    def start(self) -> "_LoopbackOpenAIServer":
        self._thread.start()
        return self

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)


def _valid_decision(evidence_refs=(1,), claims=None):
    return {
        "assessment": "insufficient",
        "rationale": "Scoped deterministic test decision citing observed evidence.",
        "hypotheses": ["Scoped hypothesis grounded in observed evidence."],
        "actions": [],
        "claims": list(claims) if claims is not None else [],
        "missing_requirements": ["more observations"],
        "evidence_refs": list(evidence_refs),
    }


def _envelope_messages(role: str = "planner", *, target_sha: str = TARGET_SHA, extra_pad: str = ""):
    body = {
        "target_sha256": target_sha,
        "goal": "Analyze test binary",
        "role": role,
        "instruction": "Return structured decision." + extra_pad,
        "evidence": [{"id": 1, "agent": "headers", "kind": "header_observation", "data_excerpt": "ELF64", "truncated": False}],
        "already_attempted": [],
    }
    return [
        {"role": "system", "content": "Return strict JSON decision. No tools."},
        {"role": "user", "content": json.dumps(body, separators=(",", ":"))},
    ]


def _setup_registry_with_two_accounts(
    reg_dir: Path,
    *,
    base_url_a: str,
    base_url_b: str | None = None,
    raw_model_id: str = "vendor-org/Exact-Case-Model:v1",
    structured_output_mode: str = "json_schema_strict",
    context_tokens: int = 16384,
    max_output_tokens: int = 1024,
    pricing: ModelPricing | None = None,
    network_policy: NetworkPolicy | None = None,
):
    store, runner = _make_fake_store()
    reg = ApiProviderRegistry(directory=reg_dir, secret_store=store)
    pol = network_policy or NetworkPolicy(
        require_https=True,
        local_http_opt_in=False,
        local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
    )
    inst_a, _ = reg.create_provider_instance(
        display_name="Shared Display Name",
        base_url=base_url_a,
        network_policy=pol,
    )
    acct_a, _ = reg.create_account(
        instance_id=inst_a.instance_id,
        display_label="Same Label",
        raw_secret=_CANARY_KEY_A,
    )
    caps = ModelCapabilities(
        context_window_tokens=context_tokens,
        context_window_provenance="user_declared",
        max_output_tokens=max_output_tokens,
        max_output_provenance="user_declared",
        structured_output_mode=structured_output_mode,
        structured_output_provenance="user_declared",
        temperature_supported=True,
    )
    prc = pricing if pricing is not None else ModelPricing()
    cat_a, _ = reg.add_manual_model(
        instance_id=inst_a.instance_id,
        account_id=acct_a.account_id,
        raw_model_id=raw_model_id,
        enabled_for_roles=True,
        capabilities=caps,
        pricing=prc,
    )

    if base_url_b is not None:
        inst_b, _ = reg.create_provider_instance(
            display_name="Shared Display Name",
            base_url=base_url_b,
            network_policy=pol,
        )
    else:
        inst_b = inst_a
    acct_b, _ = reg.create_account(
        instance_id=inst_b.instance_id,
        display_label="Same Label",
        raw_secret=_CANARY_KEY_B,
    )
    cat_b, snap = reg.add_manual_model(
        instance_id=inst_b.instance_id,
        account_id=acct_b.account_id,
        raw_model_id=raw_model_id,
        enabled_for_roles=True,
        capabilities=caps,
        pricing=prc,
    )
    return reg, store, runner, snap, inst_a, acct_a, cat_a, inst_b, acct_b, cat_b


class TestGate1C01FallbackClassification(unittest.TestCase):
    """GATE-1C-01: Proven model-not-found 404 vs generic endpoint 404 & complete error taxonomy."""

    def test_generic_404_never_triggers_fallback_direct_or_v2_wrapped(self):
        exc_generic = ProviderRejected(
            "API provider returned HTTP 404 without proving model missing",
            {
                "phase": "rejected",
                "http_status": 404,
                "error_code": "endpoint_not_found_404",
                "model_not_found_proven": False,
                "request_sent": True,
            },
        )
        self.assertEqual(classify_fallback_eligibility(exc_generic), (False, "provider_rejected_non_fallback"))

        # Even if error_code is empty/custom, model_not_found_proven=False MUST fail closed!
        exc_unproven = ProviderRejected(
            "HTTP 404 not found",
            {"phase": "rejected", "http_status": 404, "model_not_found_proven": False},
        )
        self.assertEqual(classify_fallback_eligibility(exc_unproven), (False, "provider_rejected_non_fallback"))

        # Wrapped through rea.inference-outcome/2 NegativeInference
        neg_generic = NegativeInference(
            str(exc_generic),
            {
                "outcome": {
                    "schema": "rea.inference-outcome/2",
                    "ok": False,
                    "status": "provider_rejected",
                    "provenance": exc_generic.provenance,
                },
                "provenance": exc_generic.provenance,
            },
        )
        self.assertEqual(classify_fallback_eligibility(neg_generic), (False, "provider_rejected_non_fallback"))

    def test_proven_model_not_found_404_and_legacy_404_eligible_only_under_explicit_policy(self):
        exc_proven = ProviderRejected(
            "API provider reported model not found (HTTP 404)",
            {
                "phase": "rejected",
                "http_status": 404,
                "error_code": "model_not_found",
                "model_not_found_proven": True,
                "request_sent": True,
            },
        )
        self.assertEqual(classify_fallback_eligibility(exc_proven), (True, "model_not_found"))

        neg_proven = NegativeInference(
            str(exc_proven),
            {
                "outcome": {
                    "schema": "rea.inference-outcome/2",
                    "ok": False,
                    "status": "provider_rejected",
                    "provenance": exc_proven.provenance,
                },
                "provenance": exc_proven.provenance,
            },
        )
        self.assertEqual(classify_fallback_eligibility(neg_proven), (True, "model_not_found"))

        # Legacy provider 404 without model_not_found_proven preserves legacy behavior
        legacy_404 = ProviderRejected("Legacy 404", {"http_status": 404})
        self.assertEqual(classify_fallback_eligibility(legacy_404), (True, "model_not_found"))

    def test_complete_api_provider_error_classification_matrix(self):
        # Eligible zero-side-effect unavailability (only used if operator set auto_fallback=True!)
        self.assertEqual(
            classify_fallback_eligibility(InferenceNotSent("DNS refused")),
            (True, "connection_not_sent"),
        )
        self.assertEqual(
            classify_fallback_eligibility(
                NegativeInference(
                    "not sent",
                    {"outcome": {"status": "not_sent", "terminal": None, "ok": False}},
                )
            ),
            (True, "connection_not_sent"),
        )
        self.assertEqual(
            classify_fallback_eligibility(
                ProviderRejected("HTTP 429", {"http_status": 429, "error_code": "rate_limited_429", "retry_after_seconds": 5})
            ),
            (True, "quota_exhausted"),
        )
        self.assertEqual(classify_fallback_eligibility(ModelUnavailable("not loaded")), (True, "model_not_loaded"))

        # Non-fallback fail-closed cases
        non_fallback_cases = [
            (ProviderRejected("401", {"http_status": 401, "error_code": "auth_rejected_401"}), "auth_failure"),
            (ProviderRejected("403", {"http_status": 403, "error_code": "auth_forbidden_403"}), "auth_failure"),
            (
                ProviderRejected(
                    "secret missing",
                    {"phase": "prepared", "http_status": 401, "error_code": "secret_unavailable", "request_sent": False},
                ),
                "auth_failure",
            ),
            (ProviderRejected("400", {"http_status": 400, "error_code": "structured_output_unsupported"}), "context_or_request_invalid"),
            (ProviderRejected("422", {"http_status": 422, "error_code": "invalid_request_422"}), "context_or_request_invalid"),
            (ProviderRejected("307", {"http_status": 307, "error_code": "redirect_not_allowed"}), "provider_rejected_non_fallback"),
            (ProviderRejected("502", {"http_status": 502, "error_code": "upstream_server_error_5xx"}), "provider_rejected_non_fallback"),
            (ProviderRejected("mismatch", {"phase": "completed", "error_code": "model_identity_mismatch"}), "identity_mismatch"),
            (
                ProviderRejected(
                    "disabled",
                    {"phase": "prepared", "error_code": "pin_revoked_account_disabled", "request_sent": False, "revoked": True},
                ),
                "provider_rejected_non_fallback",
            ),
            (ModelOutputError("model_refusal", {}), "model_output_error"),
            (ModelOutputError("output_truncated_length", {}), "model_output_error"),
            (ModelOutputError("unexpected_tool_call_in_decision_role", {}), "model_output_error"),
            (
                NegativeInference(
                    "bad schema",
                    {"outcome": {"status": "terminal_rejected", "ok": False, "terminal": {"schema": "rea.inference-outcome/2"}}},
                ),
                "model_output_error",
            ),
            (InferenceUnresolved("post_send_timeout", {"phase": "unresolved", "error_code": "post_send_timeout"}), "ambiguous_unresolved"),
            (TimeoutError("timeout"), "non_fallback_error"),
        ]
        for exc, expected_cat in non_fallback_cases:
            elig, cat = classify_fallback_eligibility(exc)
            self.assertFalse(elig, f"Expected non-fallback for {exc!r}")
            self.assertEqual(cat, expected_cat, f"Wrong category for {exc!r}")

    def test_transfer_direction_treats_api_provider_as_cloud(self):
        self.assertEqual(transfer_direction("api_provider", "api_provider"), "cloud_to_cloud")
        self.assertEqual(transfer_direction("api_provider", "lmstudio"), "cloud_to_local")
        self.assertEqual(transfer_direction("ollama", "api_provider"), "local_to_cloud")


class TestGate1C04FrozenPinRolePolicyAndModes(unittest.TestCase):
    """GATE-1C-04: Frozen run pins, multi-account same raw ID, 14848 ceiling, SYSV/WIN64 ABI, all 3 modes, continuation."""

    def test_multi_account_same_raw_model_id_distinct_identity_and_no_display_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg, _, _, snap, inst_a, acct_a, _, inst_b, acct_b, _ = _setup_registry_with_two_accounts(
                root / "reg",
                base_url_a="https://127.0.0.1:18443/tenant-a/v1",
                base_url_b="https://127.0.0.1:18444/tenant-b/v1",
                raw_model_id="org/Exact-Model-ID",
            )
            cands = enumerate_api_provider_role_candidates(reg, include_inadmissible=True)
            self.assertEqual(len(cands), 2)
            self.assertTrue(all(c.admissible for c in cands))
            # Display names/labels are identical, yet opaque IDs and profile fingerprints MUST stay distinct!
            self.assertEqual(cands[0].instance_display_name, cands[1].instance_display_name)
            self.assertEqual(cands[0].account_display_label, cands[1].account_display_label)
            self.assertEqual(cands[0].raw_model_id, cands[1].raw_model_id)
            self.assertNotEqual(cands[0].profile_id, cands[1].profile_id)
            self.assertNotEqual(cands[0].account_id, cands[1].account_id)

            # Verify zero secret/fingerprint leaks in serialized profiles and catalog
            cat_rows = api_provider_catalog(registry=reg, include_inadmissible=True)
            dumped = json.dumps(cat_rows)
            for secret in (_CANARY_KEY_A, _CANARY_KEY_B, "key_fingerprint_sha256", "masked_hint"):
                self.assertNotIn(secret, dumped)

            # Build full v2 role policy assigning Account A to planner/critic and Account B to analyst/analyst-review
            prof_a = cands[0].profile
            prof_b = cands[1].profile
            assert prof_a is not None and prof_b is not None
            pid_a = fingerprint(prof_a)
            pid_b = fingerprint(prof_b)
            policy_doc = {
                "schema": ROLE_POLICY_SCHEMA,
                "target_sha256": TARGET_SHA,
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                "profiles": {pid_a: prof_a, pid_b: prof_b},
                "roles": {
                    role: {
                        "profile": pid_a if role in ("planner", "critic", "semantic", "critic-final") else pid_b,
                        "mode": "manual",
                        "locked": True,
                        "reasoning": copy.deepcopy(LEGACY),
                        "calls": 2,
                        "full_intervention": False,
                        "rule": "manual-pinned",
                    }
                    for role in ROLES
                },
            }
            validated = validate_policy(policy_doc, TARGET_SHA)
            self.assertEqual(validated["schema"], ROLE_POLICY_SCHEMA)

            # Consent denial must fail closed!
            bad_consent = copy.deepcopy(policy_doc)
            bad_consent["transfer"]["allow_task_scope"] = False
            with self.assertRaisesRegex(ValueError, "consent"):
                validate_policy(bad_consent, TARGET_SHA)

            # Unknown metadata model must fail admission (no fictitious 16k/1k default!)
            _, snap2 = reg.add_manual_model(
                instance_id=inst_a.instance_id,
                account_id=acct_a.account_id,
                raw_model_id="org/unknown-limits-model",
                enabled_for_roles=True,
            )
            cands2 = enumerate_api_provider_role_candidates(reg, include_inadmissible=True)
            unk = next(c for c in cands2 if c.raw_model_id == "org/unknown-limits-model")
            self.assertFalse(unk.admissible)
            self.assertIsNone(unk.profile)
            self.assertIn("unknown_context_window_capacity", unk.blocking_reasons)
            self.assertIn("unknown_max_output_capacity", unk.blocking_reasons)
            self.assertIn("unknown_or_unsupported_structured_output_mode", unk.blocking_reasons)
            with self.assertRaises(ValueError):
                build_api_provider_profile(
                    snap2,
                    registry_dir=root / "reg",
                    instance_id=inst_a.instance_id,
                    account_id=acct_a.account_id,
                    raw_model_id="org/unknown-limits-model",
                )

    def test_exact_14848_ceiling_sysv_vs_win64_abi_and_all_three_output_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ca_pem, cert_pem, key_pem = _make_ephemeral_tls(root)

            def _make_tls_ctx(_endpoint=None):
                ctx = ssl.create_default_context(cafile=str(ca_pem))
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                return ctx

            mode_holder = {"mode": "json_schema_strict"}

            def responder(req_rec, idx):
                self.assertEqual(req_rec["auth"], f"Bearer {_CANARY_KEY_A}")
                body = req_rec["body"]
                self.assertNotIn("tools", body)
                mode = mode_holder["mode"]
                if mode == "json_schema_strict":
                    self.assertEqual(body["response_format"]["type"], "json_schema")
                    content = json.dumps(_valid_decision())
                elif mode == "json_object_prompt_guided":
                    self.assertEqual(body["response_format"], {"type": "json_object"})
                    content = json.dumps(_valid_decision())
                else:
                    self.assertNotIn("response_format", body)
                    content = "```json\n" + json.dumps(_valid_decision()) + "\n```"
                return (
                    200,
                    {},
                    {
                        "id": f"chatcmpl-{idx}",
                        "model": body["model"],
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
                    },
                )

            srv = _LoopbackOpenAIServer(responder, tls_files=(cert_pem, key_pem)).start()
            try:
                transport = HardenedApiTransport(tls_context_factory=_make_tls_ctx)
                transfer = {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True}
                for mode in ("json_schema_strict", "json_object_prompt_guided", "prompt_only_strict_parse"):
                    mode_holder["mode"] = mode
                    reg_dir = root / f"reg_{mode}"
                    reg, _, _, snap, inst_a, acct_a, _, _, _, _ = _setup_registry_with_two_accounts(
                        reg_dir,
                        base_url_a=srv.base_url,
                        raw_model_id=f"org/Mode-{mode}",
                        structured_output_mode=mode,
                        context_tokens=16384,
                        max_output_tokens=1024,
                    )
                    prof = build_api_provider_profile(
                        snap,
                        registry_dir=reg_dir,
                        instance_id=inst_a.instance_id,
                        account_id=acct_a.account_id,
                        raw_model_id=f"org/Mode-{mode}",
                        safety_reserve_tokens=API_PROVIDER_CLOUD_SAFETY_RESERVE,
                    )
                    rt_ctx = ApiProviderRuntimeContext(registries={reg_dir: reg}, transport=transport)
                    with api_provider_runtime_scope(rt_ctx):
                        adapter = build_role_adapter(prof, TARGET_SHA, transfer, modern=True)
                    self.assertEqual(adapter.pin.input_budget_tokens, 14848)
                    self.assertEqual(adapter.identity["receipt_schema"], "rea.inference-outcome/2")

                    # SYSV_ABI schema works
                    sysv_schema = decision_schema(claim_abis=(SYSV_ABI,))
                    res = adapter.complete(_envelope_messages("critic"), sysv_schema)
                    self.assertEqual(res["value"]["assessment"], "insufficient")
                    self.assertEqual(res["provenance"]["attested_model"], None)
                    self.assertIs(res["provenance"]["actual_model_verified"], False)
                    self.assertEqual(res["provenance"]["terminal_receipt"]["schema"], "rea.inference-outcome/2")

                    # WIN64_ABI schema works
                    win_schema = decision_schema(claim_abis=(WIN64_ABI,))
                    res_win = adapter.complete(_envelope_messages("critic"), win_schema)
                    self.assertEqual(res_win["value"]["assessment"], "insufficient")

                # Exact 14848 accepted vs 14849 rejected pre-send (ZERO network dispatch!)
                mode_holder["mode"] = "json_schema_strict"
                reg_dir = root / "reg_json_schema_strict"
                reg = ApiProviderRegistry(directory=reg_dir, secret_store=_make_fake_store()[0])
                # Reuse the existing adapter's exact payload sizing
                snap_strict = reg.load_snapshot()
                inst_s = snap_strict.instances[0]
                acct_s = snap_strict.accounts_for_instance(inst_s.instance_id)[0]
                prof_s = build_api_provider_profile(
                    snap_strict,
                    registry_dir=reg_dir,
                    instance_id=inst_s.instance_id,
                    account_id=acct_s.account_id,
                    raw_model_id="org/Mode-json_schema_strict",
                    safety_reserve_tokens=512,
                )
                # Use the store with _CANARY_KEY_A via original reg_dir setup
                reg2, _, _, snap2, inst2, acct2, _, _, _, _ = _setup_registry_with_two_accounts(
                    root / "reg_exact_bound",
                    base_url_a=srv.base_url,
                    raw_model_id="org/Bound-Model",
                    structured_output_mode="json_schema_strict",
                    context_tokens=16384,
                    max_output_tokens=1024,
                )
                prof_b = build_api_provider_profile(
                    snap2,
                    registry_dir=root / "reg_exact_bound",
                    instance_id=inst2.instance_id,
                    account_id=acct2.account_id,
                    raw_model_id="org/Bound-Model",
                    safety_reserve_tokens=512,
                )
                rt_ctx2 = ApiProviderRuntimeContext(registries={root / "reg_exact_bound": reg2}, transport=transport)
                with api_provider_runtime_scope(rt_ctx2):
                    ad = build_role_adapter(prof_b, TARGET_SHA, transfer, modern=True)
                sc = decision_schema(claim_abis=(SYSV_ABI,))
                base_msgs = _envelope_messages("critic")
                projected = ad.consent.project(list(base_msgs), sc)
                base_len = len(json.dumps(ad._build_request_payload(projected, sc), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                pad_14848 = "A" * (14848 - base_len)
                reqs_before = len(srv.requests)
                res_14848 = ad.complete(_envelope_messages("critic", extra_pad=pad_14848), sc)
                self.assertEqual(res_14848["value"]["assessment"], "insufficient")
                self.assertEqual(len(srv.requests), reqs_before + 1)
                self.assertEqual(srv.requests[-1]["raw_len"], 14848)

                pad_14849 = "A" * (14849 - base_len)
                with self.assertRaisesRegex(ValueError, "14848"):
                    ad.complete(_envelope_messages("critic", extra_pad=pad_14849), sc)
                self.assertEqual(len(srv.requests), reqs_before + 1)
            finally:
                srv.close()

    def test_registry_mutation_vs_pinned_run_continuation_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_dir = root / "reg"
            reg, store, _, snap, inst_a, acct_a, cat_a, _, _, _ = _setup_registry_with_two_accounts(
                reg_dir,
                base_url_a="https://127.0.0.1:19443/v1",
                raw_model_id="org/Pin-Model",
            )
            prof = build_api_provider_profile(
                snap,
                registry_dir=reg_dir,
                instance_id=inst_a.instance_id,
                account_id=acct_a.account_id,
                raw_model_id="org/Pin-Model",
            )
            pin = pin_from_api_provider_profile(prof)

            # 1) Display name / label rename -> ALLOWED
            reg.update_provider_instance(inst_a.instance_id, display_name="Renamed Instance")
            reg.update_account_metadata(acct_a.account_id, display_label="Renamed Account")
            info = verify_pinned_api_provider_continuation(pin, reg)
            self.assertEqual(info["state"], "pinned_api_provider_ready")
            self.assertFalse(info["secret_version_retained"])

            # 2) Key rotation v1 -> v2 (v1 retained) -> ALLOWED using pinned v1 (never silent v2!)
            reg.rotate_account_secret(acct_a.account_id, new_raw_secret=_CANARY_KEY_A2)
            info_rot = verify_pinned_api_provider_continuation(pin, reg)
            self.assertTrue(info_rot["secret_version_retained"])
            self.assertEqual(info_rot["secret_ref_version"], 1)

            # 3) Disable model -> FAIL CLOSED
            reg.update_catalog_entry(cat_a.catalog_entry_id, enabled_for_roles=False)
            with self.assertRaises(ProviderRejected) as cm:
                verify_pinned_api_provider_continuation(pin, reg)
            self.assertEqual(cm.exception.provenance["error_code"], "pin_revoked_model_disabled")
            self.assertEqual(classify_fallback_eligibility(cm.exception)[0], False)
            reg.update_catalog_entry(cat_a.catalog_entry_id, enabled_for_roles=True)

            # 4) Remote capacity drop below pinned context -> FAIL CLOSED
            reg.update_catalog_entry(
                cat_a.catalog_entry_id,
                capabilities=ModelCapabilities(
                    context_window_tokens=8192,
                    context_window_provenance="remote_declared",
                    max_output_tokens=1024,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
            )
            with self.assertRaises(ProviderRejected) as cm_cap:
                verify_pinned_api_provider_continuation(pin, reg)
            self.assertEqual(cm_cap.exception.provenance["error_code"], "pin_revoked_capacity_exceeded")
            reg.update_catalog_entry(
                cat_a.catalog_entry_id,
                capabilities=ModelCapabilities(
                    context_window_tokens=16384,
                    context_window_provenance="user_declared",
                    max_output_tokens=1024,
                    max_output_provenance="user_declared",
                    structured_output_mode="json_schema_strict",
                    structured_output_provenance="user_declared",
                ),
            )

            # 5) Account disabled -> FAIL CLOSED
            reg.update_account_metadata(acct_a.account_id, enabled=False)
            with self.assertRaises(ProviderRejected) as cm_acct:
                verify_pinned_api_provider_continuation(pin, reg)
            self.assertEqual(cm_acct.exception.provenance["error_code"], "pin_revoked_account_disabled")
            reg.update_account_metadata(acct_a.account_id, enabled=True)

            # 6) Instance disabled -> FAIL CLOSED
            reg.update_provider_instance(inst_a.instance_id, enabled=False)
            with self.assertRaises(ProviderRejected) as cm_inst:
                verify_pinned_api_provider_continuation(pin, reg)
            self.assertEqual(cm_inst.exception.provenance["error_code"], "pin_revoked_instance_disabled")
            reg.update_provider_instance(inst_a.instance_id, enabled=True)

            # 7) Endpoint tuple change (explicit rebind invalidates binding) -> FAIL CLOSED
            reg.update_provider_instance(
                inst_a.instance_id,
                base_url="https://127.0.0.1:19443/v2",
                allow_endpoint_change_invalidating_bindings=True,
            )
            with self.assertRaises(ProviderRejected) as cm_ep:
                verify_pinned_api_provider_continuation(pin, reg)
            self.assertEqual(cm_ep.exception.provenance["error_code"], "pin_revoked_endpoint_binding_changed")

    def test_diagnostics_health_engineer_and_legacy_coexistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg_dir = root / "reg"
            reg, _, runner, snap, inst_a, acct_a, _, _, _, _ = _setup_registry_with_two_accounts(
                reg_dir,
                base_url_a="https://127.0.0.1:19443/v1",
                raw_model_id="org/Diag-Model",
            )
            calls_before = len(runner.calls)
            diag = inspect_api_provider_diagnostics(reg)
            self.assertEqual(len(runner.calls), calls_before, "Diagnostics MUST NOT call keyring")
            self.assertFalse(diag["secret_leaks"])
            self.assertEqual(diag["admissible_role_models"], 2)
            self.assertTrue(diag["reconciliation"]["all_clean"])

            health = inspect_provider_health(
                api_provider_registry=reg,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            self.assertEqual(health["providers"]["api_provider"]["state"], "ready_api_provider_models_available")
            self.assertEqual(health["providers"]["api_provider"]["admissible_models_count"], 2)
            self.assertFalse(health["secret_leaks"])
            self.assertEqual(health["billable_calls_made"], 0)

            prof = build_api_provider_profile(
                snap,
                registry_dir=reg_dir,
                instance_id=inst_a.instance_id,
                account_id=acct_a.account_id,
                raw_model_id="org/Diag-Model",
            )
            summ = profile_capability_summary(
                prof,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            self.assertTrue(summ["supported"])
            self.assertTrue(summ["is_cloud"])
            self.assertIs(summ["actual_model_verified"], False)
            self.assertIsNone(summ["attested_model"])
            self.assertNotIn(_CANARY_KEY_A, json.dumps(summ))

            # Assistant Engineer accepts api_provider (zero ambient tools, advisory-only)
            from rea_engineer_gateway import default_engineer_policy
            self.assertIn("api_provider", SUPPORTED_ENGINEER_PROVIDERS)
            self.assertTrue(ENGINEER_PROVIDER_CONTRACTS["api_provider"]["zero_ambient_tools"])
            eng_doc = default_engineer_policy(
                TARGET_SHA,
                mode=MODE_REVIEW_ONLY,
                profile=prof,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                max_invocations=2,
                max_executed_actions=0,
                allowed_operations=[],
            )
            val_eng = validate_engineer_policy(eng_doc, target_sha256=TARGET_SHA)
            self.assertEqual(val_eng["profile"]["provider"], "api_provider")

            # Coexistence: api_provider + ollama + gemini in the SAME rea.role-policy/2 document!
            ollama_prof = enrich_profile({"provider": "ollama", "base": "http://127.0.0.1:11434", "model": "qwen-local", "context": 16384, "digest": None})
            gemini_prof = enrich_profile({"provider": "gemini", "base": None, "model": "gemini-2.5-pro", "context": 32768, "api_key_env": "GEMINI_API_KEY"})
            pid_api = fingerprint(prof)
            pid_oll = fingerprint(ollama_prof)
            pid_gem = fingerprint(gemini_prof)
            mixed_policy = {
                "schema": ROLE_POLICY_SCHEMA,
                "target_sha256": TARGET_SHA,
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                "profiles": {pid_api: prof, pid_oll: ollama_prof, pid_gem: gemini_prof},
                "roles": {
                    "planner": {"profile": pid_api, "mode": "manual", "locked": True, "reasoning": copy.deepcopy(LEGACY), "calls": 2, "full_intervention": False, "rule": "manual-pinned"},
                    "analyst": {"profile": pid_oll, "mode": "manual", "locked": True, "reasoning": copy.deepcopy(LEGACY), "calls": 2, "full_intervention": False, "rule": "manual-pinned"},
                    "analyst-review": {"profile": pid_gem, "mode": "manual", "locked": True, "reasoning": copy.deepcopy(LEGACY), "calls": 2, "full_intervention": False, "rule": "manual-pinned"},
                    "critic": {"profile": pid_api, "mode": "manual", "locked": True, "reasoning": copy.deepcopy(LEGACY), "calls": 2, "full_intervention": False, "rule": "manual-pinned"},
                    "semantic": {"profile": pid_oll, "mode": "manual", "locked": True, "reasoning": copy.deepcopy(LEGACY), "calls": 2, "full_intervention": False, "rule": "manual-pinned"},
                    "critic-final": {"profile": pid_api, "mode": "manual", "locked": True, "reasoning": copy.deepcopy(LEGACY), "calls": 2, "full_intervention": False, "rule": "manual-pinned"},
                },
            }
            validate_policy(mixed_policy, TARGET_SHA)
            rt_ctx = ApiProviderRuntimeContext(registries={reg_dir: reg})
            with api_provider_runtime_scope(rt_ctx):
                roles, _prepare = make_roles(mixed_policy, TARGET_SHA)
            self.assertEqual(roles.expected("planner").identity["provider"], "api_provider")
            self.assertEqual(roles.expected("analyst").identity["provider"], "ollama")
            self.assertEqual(roles.expected("analyst-review").identity["provider"], "gemini")


if __name__ == "__main__":
    unittest.main()
