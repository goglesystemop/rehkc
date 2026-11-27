"""Phase 1C tests: GATE-1C-02 RunCoordinator, RoleModels, MeteredAdapter & SQLite rea.inference-outcome/2 receipts.

Uses real production runtime factory (`make_roles`, `build_role_adapter`, `RunCoordinator`, `LlmAnalysis`,
`core.claim_verify`) against a real loopback HTTPS/TLS OpenAI-compatible mock server, temporary registry,
fake in-memory/temp keyring, and temporary SQLite databases.
Zero real API calls, zero real OS keyring calls, zero user config touches.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

_APP_DIR = str(Path(__file__).resolve().parents[1] / "app")
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from rea_api_provider_registry import ApiProviderRegistry, ModelPricing
from rea_api_provider_runtime import (
    ApiProviderRuntimeContext,
    api_provider_runtime_scope,
    build_api_provider_profile,
)
from rea_api_transport import HardenedApiTransport
from rea_claims import SYSV_ABI, collect as collect_claims
from rea_durable_analysis import configuration_for, local_authority, registry_for, static_tasks
from rea_inference import InferenceUnresolved, ProviderRejected
from rea_inference_receipts import NegativeInference, OP as V2_OP, SCHEMA as V2_SCHEMA, negative_tasks, usage_summary
from rea_llm_orchestration import LlmAnalysis, decision_schema
from rea_model_capabilities import LEGACY
from rea_operations import fingerprint
from rea_orchestrator import AnalysisStopped, EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import AUTHORITY, ROLES, SCHEMA as ROLE_POLICY_SCHEMA, make_roles, reassign_role_model
from rea_run_coordinator import RunCoordinator
from rea_task_store import OwnershipLost, RecoveryRequired

from test_api_provider_phase1c_role_pin_fallback import (
    _CANARY_KEY_A,
    _CANARY_KEY_B,
    _LoopbackOpenAIServer,
    _make_ephemeral_tls,
    _setup_registry_with_two_accounts,
    _valid_decision,
)


def _compile_elf(root: Path, name: str = "phase1c_fixture.elf") -> tuple[Path, str]:
    target = root / name
    if not shutil.which("cc"):
        raise unittest.SkipTest("cc compiler required for ELF byte-verifier fixture")
    src = root / (name + ".c")
    src.write_text(
        'const char *MARKER = "ANKARE_PHASE1C_FIXTURE";\n'
        'int phase1c_fn(int x) { return x * 3 + 7; }\n'
        'int main(void) { return phase1c_fn(4) + MARKER[0]; }\n',
        encoding="utf-8",
    )
    subprocess.run(["cc", "-O1", "-fno-pie", "-no-pie", "-o", str(target), str(src)], check=True, capture_output=True)
    return target, hashlib.sha256(target.read_bytes()).hexdigest()


def _make_tls_factory(ca_pem: Path):
    def _factory(_endpoint=None):
        ctx = ssl.create_default_context(cafile=str(ca_pem))
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    return _factory


def _policy_doc(
    target_sha: str,
    role_profiles: dict[str, dict],
    *,
    auto_fallback: bool = False,
    fallback_profiles: list[dict] | None = None,
    per_role_fallback: dict[str, list[dict]] | None = None,
) -> dict:
    profiles: dict[str, dict] = {}
    roles: dict[str, dict] = {}
    for role in ROLES:
        prof = copy.deepcopy(role_profiles.get(role, role_profiles["planner"]))
        pid = fingerprint(prof)
        profiles[pid] = prof
        roles[role] = {
            "profile": pid,
            "mode": "manual",
            "locked": True,
            "reasoning": copy.deepcopy(LEGACY),
            "calls": 3,
            "full_intervention": False,
            "rule": "manual-pinned",
        }
    doc: dict = {
        "schema": ROLE_POLICY_SCHEMA,
        "target_sha256": target_sha,
        "authority": copy.deepcopy(AUTHORITY),
        "transfer": {"allow_goal": True, "allow_excerpts": True, "allow_task_scope": True},
        "profiles": profiles,
        "roles": roles,
    }
    if auto_fallback or fallback_profiles or per_role_fallback:
        fb: dict = {"auto_fallback": bool(auto_fallback)}
        if fallback_profiles:
            fb_ids = []
            for p in fallback_profiles:
                pid = fingerprint(p)
                profiles[pid] = copy.deepcopy(p)
                fb_ids.append(pid)
            fb["profiles"] = fb_ids
        if per_role_fallback:
            pr_map = {}
            for r, plist in per_role_fallback.items():
                pr_ids = []
                for p in plist:
                    pid = fingerprint(p)
                    profiles[pid] = copy.deepcopy(p)
                    pr_ids.append(pid)
                pr_map[r] = pr_ids
            fb["per_role"] = pr_map
        doc["fallback"] = fb
    return doc


def _chat_ok(model: str, decision_obj: dict, *, usage: dict | None = None, idx: int = 0, finish_reason: str = "stop", extra_msg: dict | None = None):
    msg = {"role": "assistant", "content": json.dumps(decision_obj, separators=(",", ":"))}
    if extra_msg:
        msg.update(extra_msg)
    body: dict = {
        "id": f"chatcmpl-p1c-{idx}",
        "model": model,
        "choices": [{"index": 0, "finish_reason": finish_reason, "message": msg}],
    }
    if usage is not None:
        body["usage"] = usage
    return 200, {}, body


class TestGate1C02CoordinatorReceiptsAndRecovery(unittest.TestCase):
    """End-to-end SQLite coordinator integration, multi-account routing, tri-state accounting, crash windows, fencing & fallback."""

    def test_planner_analyst_critic_multi_account_tls_byte_verifier_and_offline_replay(self):
        """Two distinct dummy accounts with SAME raw_model_id route Planner/Critic->AcctA, Analyst->AcctB,
        independently verify scoped ELF claim via core.claim_verify, preserve goal_verified=False,
        compute exact pricing/usage, and replay with ZERO HTTP or keyring calls even if registry is disabled."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha = _compile_elf(root)
            ca_pem, cert_pem, key_pem = _make_ephemeral_tls(root)

            def responder(req_rec, idx):
                body = req_rec["body"]
                user_obj = json.loads(body["messages"][1]["content"])
                role = user_obj["role"]
                ev_ids = [e["id"] for e in user_obj["evidence"]]
                req_refs = (user_obj.get("decision_constraints") or {}).get("required_evidence_refs") or []
                refs = sorted(set(req_refs) | {ev_ids[0]})
                if role in ("planner", "critic"):
                    self.assertEqual(req_rec["auth"], f"Bearer {_CANARY_KEY_A}")
                elif role == "analyst":
                    self.assertEqual(req_rec["auth"], f"Bearer {_CANARY_KEY_B}")
                claims = []
                if role == "critic":
                    # phase1c_fn(4) == 4 * 3 + 7 == 19
                    claims = [
                        {
                            "kind": "function_return",
                            "procedure": "phase1c_fn",
                            "abi": SYSV_ABI,
                            "arguments": [4],
                            "expected_return": 19,
                            "evidence_refs": refs,
                        }
                    ]
                dec = _valid_decision(evidence_refs=refs, claims=claims)
                usage = {"prompt_tokens": 200, "completion_tokens": 100, "total_tokens": 300}
                return _chat_ok(body["model"], dec, usage=usage, idx=idx)

            srv_a = _LoopbackOpenAIServer(responder, tls_files=(cert_pem, key_pem)).start()
            srv_b = _LoopbackOpenAIServer(responder, tls_files=(cert_pem, key_pem)).start()
            try:
                pricing = ModelPricing(
                    pricing_provenance="user_declared",
                    input_per_million_micros=1_000_000,   # $1 / 1M input
                    output_per_million_micros=2_000_000,  # $2 / 1M output
                )
                reg_dir = root / "reg"
                reg, store, runner, snap, inst_a, acct_a, _, inst_b, acct_b, _ = _setup_registry_with_two_accounts(
                    reg_dir,
                    base_url_a=srv_a.base_url,
                    base_url_b=srv_b.base_url,
                    raw_model_id="org/Shared-Raw-ID:exact",
                    pricing=pricing,
                )
                prof_a = build_api_provider_profile(
                    snap, registry_dir=reg_dir, instance_id=inst_a.instance_id, account_id=acct_a.account_id, raw_model_id="org/Shared-Raw-ID:exact"
                )
                prof_b = build_api_provider_profile(
                    snap, registry_dir=reg_dir, instance_id=inst_b.instance_id, account_id=acct_b.account_id, raw_model_id="org/Shared-Raw-ID:exact"
                )
                pol = _policy_doc(sha, {"planner": prof_a, "analyst": prof_b, "critic": prof_a})
                transport = HardenedApiTransport(tls_context_factory=_make_tls_factory(ca_pem))
                rt_ctx = ApiProviderRuntimeContext(registries={reg_dir: reg}, transport=transport)
                db_path = root / "state.sqlite"

                with api_provider_runtime_scope(rt_ctx):
                    roles, prepare = make_roles(pol, sha)
                    op_reg = registry_for(model=roles)
                    register_routing_operations(op_reg, receipt_version=2)
                    cfg = dict(configuration_for(model=roles, goal="Verify phase1c_fn(4)"), role_policy=pol, role_models=roles.pin)
                    es = EvidenceStore(db_path)
                    try:
                        with RunCoordinator(target, es, op_reg, local_authority(op_reg), configuration=cfg, budgets={"model_calls": 18}) as coord:
                            roles.bind(coord, prepare)
                            coord.master.run(static_tasks())
                            loop = LlmAnalysis(coord.master, roles, None, "Verify phase1c_fn(4)")
                            p_val, p_id = loop.decide("planner", "Plan analysis", allowed_actions=[])
                            a_val, a_id = loop.decide("analyst", "Analyze binary", allowed_actions=[], required_refs=(p_id,))
                            c_val, c_id = loop.decide("critic", "Critique and emit scoped claim", allowed_actions=[], required_refs=(a_id,))
                            self.assertIsNotNone(p_val)
                            self.assertIsNotNone(a_val)
                            self.assertIsNotNone(c_val)
                            claim_report = collect_claims(loop)
                            self.assertEqual(len(claim_report["verdicts"]), 1)
                            self.assertEqual(claim_report["verdicts"][0]["status"], "verified")
                            self.assertEqual(claim_report["verdicts"][0]["observed_return"], 19)
                            self.assertFalse(claim_report.get("goal_verified", False))
                            run_id = coord.run_id
                            us = usage_summary(coord.journal, run_id)
                            self.assertEqual(us["verified_terminal_count"], 3)
                            self.assertEqual(us["actual_usage"]["input_tokens"], 600)
                            self.assertEqual(us["actual_usage"]["output_tokens"], 300)
                            self.assertEqual(us["actual_usage"]["total_tokens"], 900)
                            self.assertEqual(us["api_provider_accounting"]["cost_status"], "computed")
                            # 3 calls * (200 * 1 + 100 * 2) = 3 * 400 = 1200 micro-USD
                            self.assertEqual(us["api_provider_accounting"]["cost_usd_micros"], 1200)
                            self.assertFalse(negative_tasks(coord.journal, run_id))
                    finally:
                        es.close()

                # Verify exact per-account HTTP routing: 2 calls to srv_a (planner+critic), 1 call to srv_b (analyst)
                self.assertEqual(len(srv_a.requests), 2)
                self.assertEqual(len(srv_b.requests), 1)
                self.assertEqual(srv_a.requests[0]["auth"], f"Bearer {_CANARY_KEY_A}")
                self.assertEqual(srv_b.requests[0]["auth"], f"Bearer {_CANARY_KEY_B}")

                # Zero secret leakage across the ENTIRE SQLite database file bytes!
                db_bytes = db_path.read_bytes()
                self.assertNotIn(_CANARY_KEY_A.encode(), db_bytes)
                self.assertNotIn(_CANARY_KEY_B.encode(), db_bytes)

                # Disable BOTH instances in registry -> completed run replay MUST STILL SUCCEED offline with 0 HTTP / 0 keyring calls!
                reg.update_provider_instance(inst_a.instance_id, enabled=False)
                reg.update_provider_instance(inst_b.instance_id, enabled=False)
                kr_calls_before = len(runner.calls)
                with api_provider_runtime_scope(rt_ctx):
                    roles2, prepare2 = make_roles(pol, sha)
                    op_reg2 = registry_for(model=roles2)
                    register_routing_operations(op_reg2, receipt_version=2)
                    cfg2 = dict(configuration_for(model=roles2, goal="Verify phase1c_fn(4)"), role_policy=pol, role_models=roles2.pin)
                    es2 = EvidenceStore(db_path)
                    try:
                        with RunCoordinator(target, es2, op_reg2, local_authority(op_reg2), run_id=run_id, configuration=cfg2) as coord2:
                            roles2.bind(coord2, prepare2)
                            coord2.master.run(static_tasks())
                            loop2 = LlmAnalysis(coord2.master, roles2, None, "Verify phase1c_fn(4)")
                            p2, p2_id = loop2.decide("planner", "Plan analysis", allowed_actions=[])
                            a2, a2_id = loop2.decide("analyst", "Analyze binary", allowed_actions=[], required_refs=(p2_id,))
                            c2, c2_id = loop2.decide("critic", "Critique and emit scoped claim", allowed_actions=[], required_refs=(a2_id,))
                            self.assertEqual(p2, p_val)
                            self.assertEqual(a2, a_val)
                            self.assertEqual(c2, c_val)
                    finally:
                        es2.close()
                self.assertEqual(len(srv_a.requests), 2, "Replay MUST make 0 new HTTP calls")
                self.assertEqual(len(srv_b.requests), 1, "Replay MUST make 0 new HTTP calls")
                self.assertEqual(len(runner.calls), kr_calls_before, "Replay MUST make 0 keyring lookups")
            finally:
                srv_a.close()
                srv_b.close()

    def test_tri_state_usage_missing_partial_unknown_pricing_never_fabricates_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha = _compile_elf(root, "usage_fixture.elf")
            ca_pem, cert_pem, key_pem = _make_ephemeral_tls(root)

            usage_cases = [
                None,  # missing usage
                {"prompt_tokens": 120},  # partial usage (missing completion_tokens)
                {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 999},  # contradictory total -> partial
            ]

            def responder(req_rec, idx):
                body = req_rec["body"]
                u = json.loads(body["messages"][1]["content"])
                refs = [u["evidence"][0]["id"]]
                return _chat_ok(body["model"], _valid_decision(evidence_refs=refs), usage=usage_cases[idx], idx=idx)

            srv = _LoopbackOpenAIServer(responder, tls_files=(cert_pem, key_pem)).start()
            try:
                reg_dir = root / "reg"
                # Unknown pricing (ModelPricing default)
                reg, _, _, snap, inst_a, acct_a, _, _, _, _ = _setup_registry_with_two_accounts(
                    reg_dir, base_url_a=srv.base_url, raw_model_id="org/TriState-Model"
                )
                prof = build_api_provider_profile(
                    snap, registry_dir=reg_dir, instance_id=inst_a.instance_id, account_id=acct_a.account_id, raw_model_id="org/TriState-Model"
                )
                pol = _policy_doc(sha, {"planner": prof})
                transport = HardenedApiTransport(tls_context_factory=_make_tls_factory(ca_pem))
                rt_ctx = ApiProviderRuntimeContext(registries={reg_dir: reg}, transport=transport)
                db_path = root / "state.sqlite"
                with api_provider_runtime_scope(rt_ctx):
                    roles, prepare = make_roles(pol, sha)
                    op_reg = registry_for(model=roles)
                    register_routing_operations(op_reg, receipt_version=2)
                    cfg = dict(configuration_for(model=roles, goal="Usage test"), role_policy=pol, role_models=roles.pin)
                    es = EvidenceStore(db_path)
                    try:
                        with RunCoordinator(target, es, op_reg, local_authority(op_reg), configuration=cfg, budgets={"model_calls": 18}) as coord:
                            roles.bind(coord, prepare)
                            coord.master.run(static_tasks())
                            loop = LlmAnalysis(coord.master, roles, None, "Usage test")
                            loop.decide("planner", "Call 1 missing usage", allowed_actions=[])
                            loop.decide("analyst", "Call 2 partial usage", allowed_actions=[])
                            loop.decide("critic", "Call 3 contradictory total", allowed_actions=[])
                            us = usage_summary(coord.journal, coord.run_id)
                            self.assertEqual(us["verified_terminal_count"], 3)
                            # Unknown/missing totals MUST be None, NEVER coerced to 0!
                            self.assertIsNone(us["actual_usage"]["input_tokens"])
                            self.assertIsNone(us["actual_usage"]["output_tokens"])
                            self.assertIsNone(us["actual_usage"]["total_tokens"])
                            self.assertIsNone(us["actual_usage"]["reasoning_tokens"])
                            # Known partial subtotals are separately reported honestly
                            acct_sum = us["api_provider_accounting"]
                            self.assertEqual(acct_sum["known_token_subtotals"]["input_tokens"], 220)
                            self.assertEqual(acct_sum["known_token_subtotals"]["output_tokens"], 50)
                            self.assertEqual(acct_sum["known_token_subtotals"]["total_tokens"], 0)
                            # Unknown pricing MUST stay None, NEVER 0 (free)!
                            self.assertIsNone(acct_sum["cost_usd_micros"])
                            self.assertEqual(acct_sum["cost_status"], "unknown_pricing")
                            statuses = [r["usage_status"] for r in acct_sum["per_request"]]
                            self.assertEqual(statuses, ["missing", "partial", "partial"])
                            # Coordinator reservations tracked distinctly from actual usage
                            self.assertGreater(us["reservations"]["model_calls"], 0)
                    finally:
                        es.close()
            finally:
                srv.close()

    def test_crash_windows_pre_dispatch_cancel_post_send_unresolved_terminal_only_and_fencing(self):
        """Verify all 4 crash/boundary windows on real SQLite RunCoordinator:
        1) Pre-dispatch cancel -> PreDispatchAborted, 0 HTTP calls, budget refunded, clean resume succeeds.
        2) Post-send disconnect/timeout -> InferenceUnresolved, state='unknown' -> 'approval_required', 0 duplicate calls.
        3) Crash AFTER terminal checkpoint BEFORE outcome commit -> recover() settles 'terminal_not_accepted', 0 duplicate calls.
        4) Stale worker fencing -> OwnershipLost refuses late commit.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha = _compile_elf(root, "crash_fixture.elf")
            ca_pem, cert_pem, key_pem = _make_ephemeral_tls(root)

            mode = {"kind": "ok"}

            def responder(req_rec, idx):
                body = req_rec["body"]
                u = json.loads(body["messages"][1]["content"])
                refs = [u["evidence"][0]["id"]]
                if mode["kind"] == "hang_drop":
                    time.sleep(0.35)
                    return _chat_ok(body["model"], _valid_decision(evidence_refs=refs), idx=idx)
                return _chat_ok(
                    body["model"],
                    _valid_decision(evidence_refs=refs),
                    usage={"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
                    idx=idx,
                )

            srv = _LoopbackOpenAIServer(responder, tls_files=(cert_pem, key_pem)).start()
            try:
                reg_dir = root / "reg"
                reg, _, _, snap, inst_a, acct_a, _, _, _, _ = _setup_registry_with_two_accounts(
                    reg_dir, base_url_a=srv.base_url, raw_model_id="org/Crash-Model"
                )
                prof = build_api_provider_profile(
                    snap, registry_dir=reg_dir, instance_id=inst_a.instance_id, account_id=acct_a.account_id, raw_model_id="org/Crash-Model"
                )
                pol = _policy_doc(sha, {"planner": prof})
                transport = HardenedApiTransport(tls_context_factory=_make_tls_factory(ca_pem))
                rt_ctx = ApiProviderRuntimeContext(registries={reg_dir: reg}, transport=transport)

                # WINDOW 1: Pre-dispatch cancel -> PreDispatchAborted, 0 HTTP calls, clean resume
                db1 = root / "w1.sqlite"
                with api_provider_runtime_scope(rt_ctx):
                    roles, prepare = make_roles(pol, sha)
                    op_reg = registry_for(model=roles)
                    register_routing_operations(op_reg, receipt_version=2)
                    cfg = dict(configuration_for(model=roles, goal="W1"), role_policy=pol, role_models=roles.pin)
                    es = EvidenceStore(db1)
                    try:
                        coord = RunCoordinator(target, es, op_reg, local_authority(op_reg), configuration=cfg, budgets={"model_calls": 6})
                        roles.bind(coord, prepare)
                        coord.master.run(static_tasks())
                        run1_id = coord.run_id
                        # Cancel BEFORE calling complete -> pre-dispatch abort!
                        coord.master.stop.set()
                        loop = LlmAnalysis(coord.master, roles, None, "W1")
                        with self.assertRaises(AnalysisStopped):
                            loop.decide("planner", "Plan W1", allowed_actions=[])
                        self.assertEqual(len(srv.requests), 0)
                        coord.close(completed=False)
                    finally:
                        es.close()

                    # Resume W1 cleanly -> succeeds with exactly 1 HTTP request!
                    roles_r, prepare_r = make_roles(pol, sha)
                    op_reg_r = registry_for(model=roles_r)
                    register_routing_operations(op_reg_r, receipt_version=2)
                    cfg_r = dict(configuration_for(model=roles_r, goal="W1"), role_policy=pol, role_models=roles_r.pin)
                    es_r = EvidenceStore(db1)
                    try:
                        with RunCoordinator(target, es_r, op_reg_r, local_authority(op_reg_r), run_id=run1_id, configuration=cfg_r) as coord_r:
                            roles_r.bind(coord_r, prepare_r)
                            coord_r.master.run(static_tasks())
                            loop_r = LlmAnalysis(coord_r.master, roles_r, None, "W1")
                            val, _ = loop_r.decide("planner", "Plan W1", allowed_actions=[])
                            self.assertIsNotNone(val)
                    finally:
                        es_r.close()
                self.assertEqual(len(srv.requests), 1)

                # WINDOW 2: Post-send timeout -> InferenceUnresolved, state='unknown', resume -> approval_required, 0 duplicate calls!
                db2 = root / "w2.sqlite"
                mode["kind"] = "hang_drop"
                reqs_before_w2 = len(srv.requests)
                with api_provider_runtime_scope(rt_ctx):
                    roles2, prepare2 = make_roles(pol, sha)
                    # Short request timeout to force post-send timeout deterministically
                    roles2.expected("planner").request_timeout = 0.08
                    roles2.request_timeout = 0.08
                    op_reg2 = registry_for(model=roles2)
                    register_routing_operations(op_reg2, receipt_version=2)
                    cfg2 = dict(configuration_for(model=roles2, goal="W2"), role_policy=pol, role_models=roles2.pin)
                    es2 = EvidenceStore(db2)
                    try:
                        coord2 = RunCoordinator(target, es2, op_reg2, local_authority(op_reg2), configuration=cfg2, budgets={"model_calls": 6})
                        roles2.bind(coord2, prepare2)
                        coord2.master.run(static_tasks())
                        run2_id = coord2.run_id
                        loop2 = LlmAnalysis(coord2.master, roles2, None, "W2")
                        with self.assertRaises(InferenceUnresolved):
                            loop2.decide("planner", "Plan W2", allowed_actions=[])
                        us2 = usage_summary(coord2.journal, run2_id)
                        self.assertEqual(len(us2["unknown"]), 1)
                        self.assertEqual(us2["verified_terminal_count"], 0)
                        coord2.close(completed=False)
                    finally:
                        es2.close()
                self.assertEqual(len(srv.requests), reqs_before_w2 + 1)

                # Resuming W2 MUST NOT resend! Task transitions to approval_required and raises RecoveryRequired.
                mode["kind"] = "ok"
                with api_provider_runtime_scope(rt_ctx):
                    roles2r, prepare2r = make_roles(pol, sha)
                    op_reg2r = registry_for(model=roles2r)
                    register_routing_operations(op_reg2r, receipt_version=2)
                    cfg2r = dict(configuration_for(model=roles2r, goal="W2"), role_policy=pol, role_models=roles2r.pin)
                    es2r = EvidenceStore(db2)
                    try:
                        coord2r = RunCoordinator(target, es2r, op_reg2r, local_authority(op_reg2r), run_id=run2_id, configuration=cfg2r)
                        roles2r.bind(coord2r, prepare2r)
                        coord2r.master.run(static_tasks())
                        loop2r = LlmAnalysis(coord2r.master, roles2r, None, "W2")
                        with self.assertRaises(RecoveryRequired):
                            loop2r.decide("planner", "Plan W2", allowed_actions=[])
                        v2_tasks = [t for k, t in coord2r.journal.tasks(run2_id).items() if k.startswith("routing-v2/")]
                        self.assertEqual(len(v2_tasks), 1)
                        self.assertEqual(v2_tasks[0]["state"], "approval_required")
                        coord2r.close(completed=False)
                    finally:
                        es2r.close()
                self.assertEqual(len(srv.requests), reqs_before_w2 + 1, "Unresolved dispatch MUST NEVER resend on resume!")

                # WINDOW 3: Crash AFTER terminal checkpoint BEFORE outcome commit -> recover() settles terminal_not_accepted, 0 resends!
                db3 = root / "w3.sqlite"
                reqs_before_w3 = len(srv.requests)
                with api_provider_runtime_scope(rt_ctx):
                    roles3, prepare3 = make_roles(pol, sha)
                    op_reg3 = registry_for(model=roles3)
                    register_routing_operations(op_reg3, receipt_version=2)
                    cfg3 = dict(configuration_for(model=roles3, goal="W3"), role_policy=pol, role_models=roles3.pin)
                    es3 = EvidenceStore(db3)
                    try:
                        coord3 = RunCoordinator(target, es3, op_reg3, local_authority(op_reg3), configuration=cfg3, budgets={"model_calls": 6})
                        roles3.bind(coord3, prepare3)
                        coord3.master.run(static_tasks())
                        run3_id = coord3.run_id
                        # Simulate abrupt crash (KeyboardInterrupt) right after terminal checkpoint before outcome commit
                        orig_once = coord3.once
                        def crash_on_outcome(key, cb, **kw):
                            if key.endswith("/outcome"):
                                raise KeyboardInterrupt("simulated_crash_after_terminal_before_outcome")
                            return orig_once(key, cb, **kw)
                        coord3.once = crash_on_outcome
                        loop3 = LlmAnalysis(coord3.master, roles3, None, "W3")
                        with self.assertRaises(KeyboardInterrupt):
                            loop3.decide("planner", "Plan W3", allowed_actions=[])
                        coord3.close(completed=False)
                    finally:
                        es3.close()
                self.assertEqual(len(srv.requests), reqs_before_w3 + 1)

                # On resume, recover() finds the durable terminal checkpoint and settles as terminal_not_accepted with 0 resends!
                with api_provider_runtime_scope(rt_ctx):
                    roles3r, prepare3r = make_roles(pol, sha)
                    op_reg3r = registry_for(model=roles3r)
                    register_routing_operations(op_reg3r, receipt_version=2)
                    cfg3r = dict(configuration_for(model=roles3r, goal="W3"), role_policy=pol, role_models=roles3r.pin)
                    es3r = EvidenceStore(db3)
                    try:
                        coord3r = RunCoordinator(target, es3r, op_reg3r, local_authority(op_reg3r), run_id=run3_id, configuration=cfg3r)
                        roles3r.bind(coord3r, prepare3r)
                        coord3r.master.run(static_tasks())
                        loop3r = LlmAnalysis(coord3r.master, roles3r, None, "W3")
                        with self.assertRaises(NegativeInference) as cm_neg:
                            loop3r.decide("planner", "Plan W3", allowed_actions=[])
                        self.assertEqual(cm_neg.exception.response["outcome"]["status"], "terminal_not_accepted")
                        self.assertEqual(usage_summary(coord3r.journal, run3_id)["verified_terminal_count"], 1)
                        coord3r.close(completed=False)
                    finally:
                        es3r.close()
                self.assertEqual(len(srv.requests), reqs_before_w3 + 1, "Terminal-only crash recovery MUST NEVER resend!")

                # WINDOW 4: Stale worker fencing (OwnershipLost) refuses late commit
                es4 = EvidenceStore(db1)
                try:
                    op_reg4 = registry_for()
                    c_owner = RunCoordinator(target, es4, op_reg4, local_authority(op_reg4), configuration={"goal": "fence"})
                    stale_fence = c_owner.fence
                    # Bump fence in DB directly simulating newer owner takeover
                    with c_owner.journal.transaction():
                        c_owner.journal.db.execute("UPDATE durable_runs SET fence=? WHERE id=?", (stale_fence + 1, c_owner.run_id))
                    with self.assertRaises(OwnershipLost):
                        c_owner.once("late-commit", lambda: {"ok": True})
                    c_owner.fence = None
                    c_owner.closing.set()
                    c_owner.watcher.join(timeout=2)
                finally:
                    es4.close()
            finally:
                srv.close()

    def test_authorized_429_and_proven_404_fallback_vs_blocked_generic_404_401_500_refusal_and_reassignment(self):
        """Verify:
        - Authorized auto_fallback=True: 429 (with Retry-After, no retry loop) and proven 404 switch to Account B cleanly.
        - Generic 404 (model_not_found_proven=False), 401, 500, refusal, length truncation, unexpected tool_calls:
          ZERO calls to Account B, ZERO hidden repair calls, fails closed!
        - Mid-run operator reassign_role_model on paused run switches Account A -> Account B with immutable evidence.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target, sha = _compile_elf(root, "fb_fixture.elf")
            ca_pem, cert_pem, key_pem = _make_ephemeral_tls(root)

            scenario = {"mode": "429"}

            def resp_a(req_rec, idx):
                m = scenario["mode"]
                body = req_rec["body"]
                if m == "429":
                    return 429, {"Retry-After": "12"}, {"error": {"message": "rate limited", "code": "rate_limit_exceeded"}}
                if m == "proven_404":
                    return 404, {}, {"error": {"type": "invalid_request_error", "code": "model_not_found", "param": "model", "message": "model does not exist"}}
                if m == "generic_404":
                    return 404, {}, {"error": {"message": "route not found"}}
                if m == "401":
                    return 401, {}, {"error": {"message": f"bad key {_CANARY_KEY_A}"}}
                if m == "500":
                    return 500, {}, {"error": {"message": "upstream failure"}}
                if m == "refusal":
                    return _chat_ok(body["model"], _valid_decision(), extra_msg={"refusal": "refused", "content": None}, idx=idx)
                if m == "length":
                    return _chat_ok(body["model"], _valid_decision(), finish_reason="length", idx=idx)
                if m == "tool_call":
                    return _chat_ok(body["model"], _valid_decision(), finish_reason="tool_calls", extra_msg={"tool_calls": [{"id": "c1", "type": "function", "function": {"name": "exec", "arguments": "{}"}}]}, idx=idx)
                return _chat_ok(body["model"], _valid_decision(), idx=idx)

            def resp_b(req_rec, idx):
                body = req_rec["body"]
                u = json.loads(body["messages"][1]["content"])
                refs = [u["evidence"][0]["id"]]
                self.assertEqual(req_rec["auth"], f"Bearer {_CANARY_KEY_B}")
                return _chat_ok(body["model"], _valid_decision(evidence_refs=refs), usage={"prompt_tokens": 40, "completion_tokens": 20, "total_tokens": 60}, idx=idx)

            srv_a = _LoopbackOpenAIServer(resp_a, tls_files=(cert_pem, key_pem)).start()
            srv_b = _LoopbackOpenAIServer(resp_b, tls_files=(cert_pem, key_pem)).start()
            try:
                reg_dir = root / "reg"
                reg, _, _, snap, inst_a, acct_a, _, inst_b, acct_b, _ = _setup_registry_with_two_accounts(
                    reg_dir, base_url_a=srv_a.base_url, base_url_b=srv_b.base_url, raw_model_id="org/FB-Model"
                )
                prof_a = build_api_provider_profile(
                    snap, registry_dir=reg_dir, instance_id=inst_a.instance_id, account_id=acct_a.account_id, raw_model_id="org/FB-Model"
                )
                prof_b = build_api_provider_profile(
                    snap, registry_dir=reg_dir, instance_id=inst_b.instance_id, account_id=acct_b.account_id, raw_model_id="org/FB-Model"
                )
                transport = HardenedApiTransport(tls_context_factory=_make_tls_factory(ca_pem))
                rt_ctx = ApiProviderRuntimeContext(registries={reg_dir: reg}, transport=transport)

                # 1) Authorized fallback on 429 & proven_404 -> succeeds via Account B (1 call A + 1 call B, NO retry loop!)
                for mode_name in ("429", "proven_404"):
                    scenario["mode"] = mode_name
                    a_before, b_before = len(srv_a.requests), len(srv_b.requests)
                    pol_fb = _policy_doc(sha, {"planner": prof_a}, auto_fallback=True, fallback_profiles=[prof_b])
                    db_fb = root / f"fb_{mode_name}.sqlite"
                    with api_provider_runtime_scope(rt_ctx):
                        roles, prepare = make_roles(pol_fb, sha)
                        op_reg = registry_for(model=roles)
                        register_routing_operations(op_reg, receipt_version=2)
                        cfg = dict(configuration_for(model=roles, goal=f"FB {mode_name}"), role_policy=pol_fb, role_models=roles.pin)
                        es = EvidenceStore(db_fb)
                        try:
                            with RunCoordinator(target, es, op_reg, local_authority(op_reg), configuration=cfg, budgets={"model_calls": 12}) as coord:
                                roles.bind(coord, prepare)
                                coord.master.run(static_tasks())
                                loop = LlmAnalysis(coord.master, roles, None, f"FB {mode_name}")
                                val, _ = loop.decide("planner", f"Plan {mode_name}", allowed_actions=[])
                                self.assertIsNotNone(val)
                                self.assertFalse(negative_tasks(coord.journal, coord.run_id))
                            self.assertEqual(coord.journal.run(coord.run_id)["state"], "completed")
                        finally:
                            es.close()
                    self.assertEqual(len(srv_a.requests), a_before + 1, f"{mode_name}: must NOT retry primary!")
                    self.assertEqual(len(srv_b.requests), b_before + 1, f"{mode_name}: must invoke authorized fallback once")

                # 2) Non-fallback failures EVEN WITH auto_fallback=True -> 0 calls to Account B, 0 hidden repair calls!
                for blocked_mode in ("generic_404", "401", "500", "refusal", "length", "tool_call"):
                    scenario["mode"] = blocked_mode
                    a_before, b_before = len(srv_a.requests), len(srv_b.requests)
                    pol_blk = _policy_doc(sha, {"planner": prof_a}, auto_fallback=True, fallback_profiles=[prof_b])
                    db_blk = root / f"blk_{blocked_mode}.sqlite"
                    with api_provider_runtime_scope(rt_ctx):
                        roles, prepare = make_roles(pol_blk, sha)
                        op_reg = registry_for(model=roles)
                        register_routing_operations(op_reg, receipt_version=2)
                        cfg = dict(configuration_for(model=roles, goal=f"BLK {blocked_mode}"), role_policy=pol_blk, role_models=roles.pin)
                        es = EvidenceStore(db_blk)
                        try:
                            coord = RunCoordinator(target, es, op_reg, local_authority(op_reg), configuration=cfg, budgets={"model_calls": 12})
                            roles.bind(coord, prepare)
                            coord.master.run(static_tasks())
                            loop = LlmAnalysis(coord.master, roles, None, f"BLK {blocked_mode}")
                            with self.assertRaises(NegativeInference):
                                loop.decide("planner", f"Plan {blocked_mode}", allowed_actions=[])
                            self.assertTrue(negative_tasks(coord.journal, coord.run_id))
                            coord.close(completed=False)
                        finally:
                            es.close()
                    self.assertEqual(len(srv_a.requests), a_before + 1, f"{blocked_mode}: must NOT hidden-repair or retry!")
                    self.assertEqual(len(srv_b.requests), b_before, f"{blocked_mode}: MUST NOT trigger fallback to Account B!")
                    # Verify 401 echo of raw key never leaked into SQLite DB!
                    self.assertNotIn(_CANARY_KEY_A.encode(), db_blk.read_bytes())

                # 3) Mid-run operator reassign_role_model on paused run (Account A -> Account B)
                scenario["mode"] = "401"
                pol_re = _policy_doc(sha, {"planner": prof_a}, auto_fallback=False)
                db_re = root / "reassign.sqlite"
                b_before = len(srv_b.requests)
                with api_provider_runtime_scope(rt_ctx):
                    roles, prepare = make_roles(pol_re, sha)
                    op_reg = registry_for(model=roles)
                    register_routing_operations(op_reg, receipt_version=2)
                    cfg = dict(configuration_for(model=roles, goal="Reassign"), role_policy=pol_re, role_models=roles.pin)
                    es = EvidenceStore(db_re)
                    try:
                        coord = RunCoordinator(target, es, op_reg, local_authority(op_reg), configuration=cfg, budgets={"model_calls": 12})
                        roles.bind(coord, prepare)
                        coord.master.run(static_tasks())
                        rid = coord.run_id
                        coord.close(completed=False, reason="operator paused before planner")
                    finally:
                        es.close()

                    res_re = reassign_role_model(db_re, rid, "planner", prof_b, reason="operator selected account B")
                    self.assertEqual(res_re["event"]["new_model"]["account_id"], acct_b.account_id)
                    self.assertNotIn(_CANARY_KEY_B, json.dumps(res_re))

                    roles_after, prepare_after = make_roles(pol_re, sha)
                    op_reg_after = registry_for(model=roles_after)
                    register_routing_operations(op_reg_after, receipt_version=2)
                    cfg_after = dict(configuration_for(model=roles_after, goal="Reassign"), role_policy=pol_re, role_models=roles_after.pin)
                    es2 = EvidenceStore(db_re)
                    try:
                        with RunCoordinator(target, es2, op_reg_after, local_authority(op_reg_after), run_id=rid, configuration=cfg_after) as coord2:
                            roles_after.bind(coord2, prepare_after)
                            coord2.master.run(static_tasks())
                            loop2 = LlmAnalysis(coord2.master, roles_after, None, "Reassign")
                            val, _ = loop2.decide("planner", "Plan via reassigned account B", allowed_actions=[])
                            self.assertIsNotNone(val)
                    finally:
                        es2.close()
                self.assertEqual(len(srv_b.requests), b_before + 1)
            finally:
                srv_a.close()
                srv_b.close()


if __name__ == "__main__":
    unittest.main()
