"""Stage 6B focused unit, contract, adversarial & GUI tests for Antigravity v4 bridge & role integration."""
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from rea_agent_tools import AgentTools
from rea_analysis import digest_file
from rea_antigravity_adapter import (
    AntigravityMcpAdapter,
    BRIDGE_SHA256,
    BRIDGE_VERSION,
    DEFAULT_BRIDGE,
    LEGACY_BRIDGE,
    LEGACY_BRIDGE_SHA256,
    MCP_TRANSPORT,
    PREVIOUS_BRIDGE,
    PREVIOUS_BRIDGE_SHA256,
    V3_BRIDGE,
    V3_BRIDGE_SHA256,
    bridge_digest,
    list_models,
    mcp_call,
    probe_health,
    trusted_bridge,
)
from rea_cloud_adapter import CloudConsent
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_engineer_gateway import (
    MODE_REVIEW_ONLY,
    MODE_SCOPED_CODE_EDIT,
    default_engineer_policy,
    invoke_engineer,
    probe_engineer_providers,
    reassign_engineer_model,
)
from rea_inference import InferenceNotSent, InferenceUnresolved, ProviderRejected
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, object_schema
from rea_model_capabilities import LEGACY, enrich_profile
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_models import classify_fallback_eligibility
from rea_role_policy import (
    AUTHORITY,
    ROLES,
    SCHEMA,
    antigravity_catalog,
    inspect_provider_health,
    make_roles,
    profile_capability_summary,
    reassign_role_model,
    validate_policy,
)
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rehkc_goal_state import (
    build_prerun_readiness_summary,
    format_evidence_drilldown_text,
    read_state,
    summarize_engineer_activity,
    summarize_evidence_drilldown,
    summarize_role_monitor,
)


V4_SPEC = importlib.util.spec_from_file_location("ankare_antigravity_bridge_v4_testmod", DEFAULT_BRIDGE)
v4_bridge = importlib.util.module_from_spec(V4_SPEC)
V4_SPEC.loader.exec_module(v4_bridge)

TARGET = "c" * 64
CATALOG_FIXTURE = {
    "gemini-4-neon-high": "Gemini 4 Neon (High)",
    "gemini-4-neon-medium": "Gemini 4 Neon (Medium)",
    "gemini-3.8-flash-low": "Gemini 3.8 Flash (Low)",
    "gemini-pro-orchestrator-neon": "Orchestrator (Neon)",
    "claude-opus-5-5-high": "Claude Opus 5.5 (High)",
    "claude-sonnet-5-5-medium": "Claude Sonnet 5.5 (Medium)",
    "gpt-oss-120b-medium": "GPT-OSS 120B (Medium)",
}


def _ag_profile(model):
    return enrich_profile(dict(
        provider="antigravity",
        base=None,
        model=model,
        context=32768,
        bridge_path=str(DEFAULT_BRIDGE.resolve()),
        bridge_sha256=BRIDGE_SHA256,
    ))


def _role_policy_for(target_sha, role_models, *, auto_fallback=False, per_role=None, allow_excerpts=False):
    profiles = {}
    roles = {}
    for role in ROLES:
        m = role_models.get(role, role_models["analyst"])
        prof = _ag_profile(m) if isinstance(m, str) else copy.deepcopy(m)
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
    doc = {
        "schema": SCHEMA,
        "target_sha256": target_sha,
        "roles": roles,
        "profiles": profiles,
        "authority": copy.deepcopy(AUTHORITY),
        "transfer": {
            "allow_goal": True,
            "allow_task_scope": True,
            "allow_excerpts": allow_excerpts,
        },
    }
    if per_role:
        pr_map = {}
        for r_name, cands in per_role.items():
            ids = []
            for cand in cands:
                prof = _ag_profile(cand) if isinstance(cand, str) else copy.deepcopy(cand)
                pid = fingerprint(prof)
                profiles[pid] = prof
                ids.append(pid)
            pr_map[r_name] = ids
        doc["fallback"] = {"auto_fallback": auto_fallback, "profiles": [], "per_role": pr_map}
    return validate_policy(doc, target_sha)


def _jsonrpc_reply(text, *, is_error=False):
    init = {
        "jsonrpc": "2.0", "id": 1,
        "result": {"protocolVersion": "2025-06-18", "serverInfo": {"name": "ankare-antigravity-bridge", "version": "0.4.0"}},
    }
    res = {
        "jsonrpc": "2.0", "id": 2,
        "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
    }
    return json.dumps(init) + "\n" + json.dumps(res) + "\n"


class Stage6BAntigravityBridgeRoleTests(unittest.TestCase):
    def setUp(self):
        self._old_cat = v4_bridge._catalog
        self._old_sb = v4_bridge.SANDBOX
        v4_bridge._catalog = (0.0, {}, {}, None)
        self.addCleanup(self._restore_bridge)

    def _restore_bridge(self):
        v4_bridge._catalog = self._old_cat
        v4_bridge.SANDBOX = self._old_sb

    def test_01_v4_bridge_pins_env_isolation_and_secret_hygiene(self):
        self.assertEqual(BRIDGE_VERSION, "v4")
        for path, digest in (
            (LEGACY_BRIDGE, LEGACY_BRIDGE_SHA256),
            (PREVIOUS_BRIDGE, PREVIOUS_BRIDGE_SHA256),
            (V3_BRIDGE, V3_BRIDGE_SHA256),
            (DEFAULT_BRIDGE, BRIDGE_SHA256),
        ):
            self.assertEqual(bridge_digest(path), digest)
            self.assertEqual(trusted_bridge(path), path.resolve())

        contaminated = {
            "HOME": "/home/operator",
            "USER": "operator",
            "PATH": "/tmp/.mount_T3-Fake/usr/bin:/usr/bin:/bin",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "SSH_CONNECTION": "10.0.0.1 12345 10.0.0.2 22",
            "SSH_CLIENT": "10.0.0.1 12345 22",
            "SSH_TTY": "/dev/pts/1",
            "SSH_AUTH_SOCK": "/tmp/ssh-fake/agent",
            "GEMINI_HOME": "/home/operator/.t3/userdata/providers/antigravity/fake",
            "ANTIGRAVITY_APP_DATA_DIR": "/home/operator/.t3/fake",
            "ANTIGRAVITY_CSRF_TOKEN": "FAKE_CSRF_SECRET_123",
            "AGY_ACP_FORCE_FILE_STORAGE": "1",
            "T3_ACP_MCP_AUTHORIZATION": "Bearer FAKE_T3_SECRET_456",
            "T3CODE_THREAD_ID": "thread-123",
            "CODEX_HOME": "/home/operator/.codex",
            "GEMINI_API_KEY": "FAKE_GEMINI_SECRET_789",
            "OPENAI_API_KEY": "sk-FAKE_OPENAI_SECRET_000",
            "ANTHROPIC_API_KEY": "sk-ant-FAKE_ANTHROPIC_SECRET",
            "APPDIR": "/tmp/.mount_T3-Fake",
            "APPIMAGE": "/home/operator/Downloads/T3.AppImage",
        }
        clean, meta = v4_bridge.sanitized_cli_env(contaminated)
        for forbidden in (
            "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SSH_AUTH_SOCK",
            "GEMINI_HOME", "ANTIGRAVITY_APP_DATA_DIR", "ANTIGRAVITY_CSRF_TOKEN",
            "AGY_ACP_FORCE_FILE_STORAGE", "T3_ACP_MCP_AUTHORIZATION", "T3CODE_THREAD_ID",
            "CODEX_HOME", "GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
            "APPDIR", "APPIMAGE",
        ):
            self.assertNotIn(forbidden, clean)
        self.assertEqual(clean["HOME"], "/home/operator")
        self.assertEqual(clean["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
        self.assertNotIn("/tmp/.mount_T3-Fake", clean["PATH"])
        self.assertTrue(meta["stripped_ssh_env"])
        self.assertTrue(meta["stripped_host_session_env"])
        self.assertTrue(meta["stripped_foreign_api_keys"])
        # Zero secret leakage in metadata
        meta_dump = json.dumps(meta)
        for secret in ("FAKE_CSRF_SECRET_123", "FAKE_T3_SECRET_456", "FAKE_GEMINI_SECRET_789", "FAKE_OPENAI_SECRET_000"):
            self.assertNotIn(secret, meta_dump)

        # Unreviewed bridge copy is rejected fail-closed
        with tempfile.TemporaryDirectory() as tmp:
            fake_b = Path(tmp) / "fake_bridge.py"
            fake_b.write_bytes(DEFAULT_BRIDGE.read_bytes())
            with self.assertRaisesRegex(RecoveryRequired, "Unreviewed"):
                trusted_bridge(fake_b)

    def test_02_typed_errors_401_403_404_429_and_hardened_cli_flags(self):
        # Verify v4 bridge classifies 401/403/404/429 without echoing raw prompts/secrets
        cases = [
            (1, "Error: Please sign in to view available models. PRIVATE_PROMPT_TEXT", 401, "unauthorized", False, "auth_failure"),
            (1, "HTTP 403 PERMISSION_DENIED access forbidden PRIVATE_PROMPT_TEXT", 403, "permission_denied", False, "auth_failure"),
            (1, "HTTP 404 NOT_FOUND model not found PRIVATE_PROMPT_TEXT", 404, "model_not_found", True, "model_not_found"),
            (3, "HTTP 429 RESOURCE_EXHAUSTED Individual quota reached PRIVATE_PROMPT_TEXT", 429, "resource_exhausted", True, "quota_exhausted"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            v4_bridge.SANDBOX = Path(tmp)
            for rc, stderr, exp_status, exp_code, exp_elig, exp_cat in cases:
                with self.subTest(http_status=exp_status):
                    with patch.object(v4_bridge, "catalog", return_value=CATALOG_FIXTURE), \
                         patch.object(v4_bridge.subprocess, "run", return_value=subprocess.CompletedProcess([], rc, "", stderr)) as runner:
                        with self.assertRaises(v4_bridge.TerminalProviderRejection) as raised:
                            v4_bridge.completion({
                                "model": "claude-sonnet-5-5-medium",
                                "role": "critic",
                                "input": "PRIVATE_PROMPT_TEXT",
                                "schema": object_schema({"ok": {"type": "boolean"}}),
                            })
                    # Verify hardened CLI flags + isolated env
                    cmd = runner.call_args.args[0]
                    self.assertIn("--disable-slash-commands", cmd)
                    self.assertIn("--mode", cmd)
                    self.assertEqual(cmd[cmd.index("--mode") + 1], "plan")
                    self.assertIn("--print-timeout", cmd)
                    env_passed = runner.call_args.kwargs["env"]
                    self.assertNotIn("SSH_CONNECTION", env_passed)
                    self.assertNotIn("T3_ACP_MCP_AUTHORIZATION", env_passed)

                    meta = raised.exception.metadata
                    self.assertEqual(meta["http_status"], exp_status)
                    self.assertEqual(meta["error_code"], exp_code)
                    self.assertNotIn("PRIVATE_PROMPT_TEXT", json.dumps(meta))

                    # Verify adapter decodes typed envelope through mcp_call
                    with patch("rea_antigravity_adapter.subprocess.Popen") as popen:
                        proc = popen.return_value
                        proc.returncode = 0
                        proc.communicate.return_value = (_jsonrpc_reply(json.dumps(meta), is_error=True), "")
                        with self.assertRaises(ProviderRejected) as adapter_err:
                            mcp_call(DEFAULT_BRIDGE, "antigravity_complete", {
                                "model": "claude-sonnet-5-5-medium", "role": "critic", "input": "x",
                            })
                    elig, cat = classify_fallback_eligibility(adapter_err.exception)
                    self.assertEqual((elig, cat), (exp_elig, exp_cat))

        # Verify health tool returns structured auth_required on sign-in error (0 billable calls)
        with tempfile.TemporaryDirectory() as tmp:
            v4_bridge.SANDBOX = Path(tmp)
            fake_agy = Path(tmp) / "agy"
            fake_agy.write_text("#!/bin/sh\nexit 0\n")
            fake_agy.chmod(0o755)
            with patch.object(v4_bridge, "AGY", fake_agy), \
                 patch.object(v4_bridge.subprocess, "run", side_effect=[
                     subprocess.CompletedProcess([], 0, "1.5.14\n", ""),
                     subprocess.CompletedProcess([], 1, "", "Error: Please sign in to view available models."),
                 ]):
                h = v4_bridge.health()
            self.assertEqual(h["status"], "auth_required")
            self.assertFalse(h["authenticated"])
            self.assertEqual(h["cli_version"], "1.5.14")
            self.assertEqual(h["billable_calls_made"], 0)
            self.assertIs(h["actual_model_verified"], False)

    def test_03_full_4role_antigravity_orchestration_evidence_replay_and_fallback_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "stage6b_synth.c"
            elf = root / "stage6b_synth.elf"
            src.write_text("int s6b_add(int x) { return x * 3 + 7; }\nint main(void) { return s6b_add(4); }\n")
            subprocess.run(["gcc", "-O0", "-fno-inline", "-o", str(elf), str(src)], check=True)
            sha = digest_file(elf)
            eng = Path(__file__).resolve().parents[1] / "app" / "rea-engine"

            role_map = {
                "planner": "gemini-4-neon-medium",
                "analyst": "claude-sonnet-5-5-medium",
                "analyst-review": "gemini-3.8-flash-low",
                "critic": "claude-opus-5-5-high",
            }
            policy = _role_policy_for(
                sha, role_map,
                auto_fallback=False,
                per_role={"critic": ["gemini-4-neon-high"]},
                allow_excerpts=False,
            )

            dispatches = []
            def fake_mcp_call(path, name, arguments=None, *, timeout=40):
                if name == "antigravity_models":
                    return {"models": copy.deepcopy(CATALOG_FIXTURE), "cli_version": "1.5.14"}
                self.assertEqual(name, "antigravity_complete")
                req_model = arguments["model"]
                role = arguments["role"]
                body = json.loads(arguments["input"])
                # Verify excerpts withheld when allow_excerpts=False
                user_msg = json.loads(body["messages"][1]["content"])
                for ev in user_msg.get("evidence") or ():
                    if "data_excerpt" in ev:
                        self.assertEqual(ev["data_excerpt"], "[withheld by transfer policy]")
                dispatches.append((role, req_model))
                dc = user_msg.get("decision_constraints") or {}
                ev_ids = [e["id"] for e in (user_msg.get("evidence") or ()) if isinstance(e.get("id"), int)]
                req_refs = list(dict.fromkeys([*(dc.get("required_evidence_refs") or ()), *(ev_ids[-2:] if ev_ids else [])]))
                if not req_refs:
                    req_refs = [1]
                attempted = {tuple(x) for x in (user_msg.get("already_attempted") or ())}
                picked_actions = []
                claims = []
                if role in ("planner", "analyst"):
                    if ("functions", "") not in attempted:
                        picked_actions = [{"operation": "functions", "procedure": ""}]
                    elif ("radare_disassemble", "s6b_add") not in attempted:
                        picked_actions = [{"operation": "radare_disassemble", "procedure": "s6b_add"}]
                elif role == "critic":
                    claims = [{
                        "kind": "function_return",
                        "abi": "sysv_amd64_int32_1arg",
                        "procedure": "s6b_add",
                        "arguments": [4],
                        "expected_return": 19,
                        "evidence_refs": req_refs[:2],
                    }]
                out = {
                    "rationale": f"[STAGE6B_MOCK:{req_model}] {role} grounded on {req_refs[:3]}",
                    "evidence_refs": req_refs,
                    "hypotheses": [f"Bounded static hypothesis from {req_model}"],
                    "actions": picked_actions,
                    "assessment": "sufficient" if role == "critic" else "insufficient",
                    "claims": claims,
                    "missing_requirements": [] if role == "critic" else ["Need disassembly"],
                }
                return {
                    "requested_model": req_model,
                    "attested_model": None,
                    "role": role,
                    "structured_output": out,
                    "usage": {"input_tokens": 120, "output_tokens": 45, "total_tokens": 165},
                    "duration_seconds": 0.42,
                    "cli_version": "1.5.14",
                }

            state_path = root / "state.sqlite"
            ev_store = EvidenceStore(state_path)
            tools = AgentTools(str(eng))
            with patch("rea_antigravity_adapter.mcp_call", side_effect=fake_mcp_call):
                models, prepare = make_roles(policy, sha)
                reg = registry_for(tools, models)
                register_routing_operations(reg)
                cfg = configuration_for(tools, models, "Inspect synthetic ELF function s6b_add(4).", rounds=2)
                cfg.update(
                    workflow="rea.goal-static/1",
                    role_policy=policy,
                    role_models=models.identity,
                    review_order="analysis_before_critic",
                    native_dispatch_limit=2,
                )
                auth = local_authority(reg)
                budgets = dict(model_calls=24, tokens=1048576, active_ms=14400000)
                coord = RunCoordinator(elf, ev_store, reg, auth, configuration=cfg, window_seconds=60, budgets=budgets)
                run_id = coord.run_id
                try:
                    models.bind(coord, prepare)
                    loop = LlmAnalysis(coord.master, models, tools, "Inspect synthetic ELF function s6b_add(4).", rounds=2, ordered_review=True)
                    report = loop.run()
                    coord.close(completed=True)
                finally:
                    tools.close()
                    ev_store.close()

            self.assertEqual(report["status"], "partial")
            self.assertFalse(report["goal_verified"])
            roles_seen = {r: m for r, m in dispatches}
            self.assertEqual(roles_seen["planner"], "gemini-4-neon-medium")
            self.assertEqual(roles_seen["analyst"], "claude-sonnet-5-5-medium")
            self.assertEqual(roles_seen["analyst-review"], "gemini-3.8-flash-low")
            self.assertEqual(roles_seen["critic"], "claude-opus-5-5-high")

            # Verify SQLite evidence trail has model_provider_event + claim_verdict + attested_model=None
            snap = read_state(state_path)
            self.assertEqual(snap["state"], "completed")
            verdicts = [e for e in snap["evidence"] if e["kind"] == "claim_verdict"]
            self.assertTrue(any(v["payload"]["status"] == "verified" and v["payload"]["observed_return"] == 19 for v in verdicts))
            # Verify crash/restart replay produces ZERO duplicate mcp_call dispatches!
            before_count = len(dispatches)
            ev_store_r = EvidenceStore(state_path)
            tools_r = AgentTools(str(eng))
            with patch("rea_antigravity_adapter.mcp_call", side_effect=fake_mcp_call):
                m_r, p_r = make_roles(policy, sha)
                r_r = registry_for(tools_r, m_r)
                register_routing_operations(r_r)
                c_r = RunCoordinator(elf, ev_store_r, r_r, local_authority(r_r), run_id=run_id, configuration=cfg, window_seconds=60, budgets=budgets)
                try:
                    m_r.bind(c_r, p_r)
                    LlmAnalysis(c_r.master, m_r, tools_r, "Inspect synthetic ELF function s6b_add(4).", rounds=2, ordered_review=True).run()
                finally:
                    c_r.close(completed=True)
                    tools_r.close()
                    ev_store_r.close()
            self.assertEqual(len(dispatches), before_count)
            prov_events = [e for e in snap["evidence"] if e["kind"] == "model_provider_event"]
            self.assertGreaterEqual(len(prov_events), 3)
            self.assertTrue(all(e["payload"]["actual_model_verified"] is False for e in prov_events))
            self.assertTrue(all(e["payload"]["attested_model"] is None for e in prov_events))
            monitor = {r["role"]: r for r in summarize_role_monitor(snap)}
            self.assertEqual(monitor["planner"]["model"], "gemini-4-neon-medium")
            self.assertEqual(monitor["analyst"]["model"], "claude-sonnet-5-5-medium")
            self.assertEqual(monitor["critic"]["model"], "claude-opus-5-5-high")
            self.assertIs(monitor["critic"]["actual_model_verified"], False)
            self.assertIsNone(monitor["critic"]["attested_model"])
            self.assertIn("attested_model=None", monitor["critic"]["validation_tooltip"])

            # Now test Quota 429 on critic with auto_fallback=OFF -> pauses + manual reassignment,
            # 401 auth error with auto_fallback=ON -> STILL fails closed without fallback,
            # AND Quota 429 with explicit opt-in auto_fallback=ON -> controlled fallback to per_role['critic']!
            for err_mode in ("quota_429_fb_off", "auth_401_fb_on", "quota_429_fb_on"):
                with self.subTest(err_mode=err_mode):
                    sp = root / f"{err_mode}.sqlite"
                    es = EvidenceStore(sp)
                    t2 = AgentTools(str(eng))
                    pol2 = _role_policy_for(
                        sha, role_map,
                        auto_fallback=(err_mode in ("auth_401_fb_on", "quota_429_fb_on")),
                        per_role={"critic": ["gemini-4-neon-high"]},
                        allow_excerpts=False,
                    )
                    calls_seen = []
                    def failing_mcp(path, name, arguments=None, *, timeout=40):
                        if name == "antigravity_models":
                            return {"models": copy.deepcopy(CATALOG_FIXTURE), "cli_version": "1.5.14"}
                        calls_seen.append((arguments["role"], arguments["model"]))
                        if arguments["role"] == "critic" and arguments["model"] == "claude-opus-5-5-high":
                            if err_mode in ("quota_429_fb_off", "quota_429_fb_on"):
                                raise ProviderRejected(
                                    "Antigravity provider quota exhausted (HTTP 429)",
                                    {"http_status": 429, "error_code": "resource_exhausted", "terminal_event": "error"},
                                )
                            raise ProviderRejected(
                                "Antigravity CLI authentication/permission rejected (HTTP 401)",
                                {"http_status": 401, "error_code": "unauthorized", "terminal_event": "error"},
                            )
                        return fake_mcp_call(path, name, arguments, timeout=timeout)

                    with patch("rea_antigravity_adapter.mcp_call", side_effect=failing_mcp):
                        m2, p2 = make_roles(pol2, sha)
                        r2 = registry_for(t2, m2)
                        register_routing_operations(r2)
                        c2_cfg = configuration_for(t2, m2, "Inspect synthetic ELF function s6b_add(4).", rounds=2)
                        c2_cfg.update(
                            workflow="rea.goal-static/1",
                            role_policy=pol2,
                            role_models=m2.identity,
                            review_order="analysis_before_critic",
                            native_dispatch_limit=2,
                        )
                        c2 = RunCoordinator(elf, es, r2, local_authority(r2), configuration=c2_cfg, window_seconds=60, budgets=budgets)
                        rid2 = c2.run_id
                        try:
                            m2.bind(c2, p2)
                            loop2 = LlmAnalysis(c2.master, m2, t2, "Inspect synthetic ELF function s6b_add(4).", rounds=2, ordered_review=True)
                            rep2 = loop2.run()
                            c2.close(completed=(err_mode == "quota_429_fb_on"))
                        finally:
                            t2.close()
                            es.close()
                    st2 = read_state(sp)
                    if err_mode == "quota_429_fb_on":
                        self.assertEqual(rep2["status"], "partial")
                        self.assertTrue(any(r == "critic" and m == "gemini-4-neon-high" for r, m in calls_seen))
                        fbs = [e for e in st2["evidence"] if e["kind"] == "role_explicit_fallback"]
                        self.assertEqual(len(fbs), 1)
                        self.assertEqual(fbs[0]["payload"]["category"], "quota_exhausted")
                        self.assertEqual(fbs[0]["payload"]["to_model"]["model"], "gemini-4-neon-high")
                    else:
                        # Backup model gemini-4-neon-high MUST NOT have been called!
                        self.assertEqual(rep2["status"], "paused")
                        self.assertFalse(any(m == "gemini-4-neon-high" for _, m in calls_seen))
                        blocked = [e for e in st2["evidence"] if e["kind"] == "role_fallback_blocked"]
                        self.assertEqual(len(blocked), 1)
                        if err_mode == "quota_429_fb_off":
                            self.assertEqual(blocked[0]["payload"]["block_reason"], "auto_fallback_disabled")
                            # Explicit manual reassignment to gemini-4-neon-high succeeds cleanly
                            reass = reassign_role_model(sp, rid2, "critic", _ag_profile("gemini-4-neon-high"), reason="operator_manual_switch")
                            self.assertIsInstance(reass["evidence_ref"], int)
                        else:
                            self.assertEqual(blocked[0]["payload"]["category"], "auth_failure")
                            self.assertFalse(blocked[0]["payload"]["eligible"])
                            self.assertIn(
                                blocked[0]["payload"]["block_reason"],
                                ("ineligible_failure:auth_failure", "primary_outcome_unknown_fail_closed"),
                            )

    def test_04_yardimci_muhendis_antigravity_and_gui_coherence(self):
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication
        from rehkc_role_panel import RolePanel

        # 1. Yardımcı Mühendis invocation + manual reassignment (Claude -> Gemini)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            elf = root / "benign.elf"
            elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
            sha = digest_file(elf)
            eng_bin = root / "noop"
            eng_bin.write_text("#!/bin/sh\nexit 0\n")
            eng_bin.chmod(0o755)
            sp = root / "eng.sqlite"
            es = EvidenceStore(sp)
            tools = AgentTools(str(eng_bin))
            local_stub = LocalModelAdapter("lmstudio", "http://127.0.0.1:1234", "unused", context=16384, output_tokens=1024)
            reg = registry_for(tools, local_stub)
            register_routing_operations(reg)
            pol = default_engineer_policy(
                sha, mode=MODE_REVIEW_ONLY,
                profile=_ag_profile("claude-sonnet-5-5-medium"),
                transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
                max_invocations=2, max_executed_actions=0,
            )
            cfg = configuration_for(tools, local_stub, "Synthetic review", rounds=1)
            cfg.update(workflow="rea.goal-static/1", engineer_policy=pol)
            coord = RunCoordinator(elf, es, reg, local_authority(reg), configuration=cfg, window_seconds=60)
            try:
                ev1 = coord.master.record("headers", "header_observation", {"format": "ELF64"})
                def fake_eng_mcp(path, name, arguments=None, *, timeout=40):
                    if name == "antigravity_models":
                        return {"models": copy.deepcopy(CATALOG_FIXTURE), "cli_version": "1.5.14"}
                    return {
                        "requested_model": arguments["model"],
                        "attested_model": None,
                        "role": arguments["role"],
                        "structured_output": {
                            "diagnosis": "Synthetic ELF header confirmed.",
                            "critique": "No disassembly yet.",
                            "evidence_refs": [ev1],
                            "proposed_actions": [],
                            "recommended_next_steps": ["Inspect functions"],
                            "limitations": ["Read-only synthetic review"],
                        },
                        "usage": {"input_tokens": 90, "output_tokens": 30, "total_tokens": 120},
                        "duration_seconds": 0.3,
                        "cli_version": "1.5.14",
                    }
                with patch("rea_antigravity_adapter.mcp_call", side_effect=fake_eng_mcp):
                    res = invoke_engineer(coord, "Brief review", focus_refs=(ev1,), request_nonce="n1")
                    self.assertEqual(res["proposal"]["provider"], "antigravity")
                    self.assertEqual(res["proposal"]["model"], "claude-sonnet-5-5-medium")
                    self.assertIs(res["proposal"]["provider_provenance"]["actual_model_verified"], False)
                    self.assertIsNone(res["proposal"]["provider_provenance"]["attested_model"])
                coord.close(completed=False)
                # Manual swap to Gemini 4 Neon
                sw = reassign_engineer_model(sp, coord.run_id, _ag_profile("gemini-4-neon-high"), reason="operator_switch_to_gemini")
                self.assertIsInstance(sw["evidence_ref"], int)
            finally:
                tools.close()
                es.close()

            snap = read_state(sp)
            ea = summarize_engineer_activity(snap)
            self.assertEqual(ea["active_model"]["model"], "gemini-4-neon-high")
            self.assertEqual(ea["proposals"][0]["model"], "claude-sonnet-5-5-medium")
            self.assertIs(ea["proposals"][0]["actual_model_verified"], False)
            self.assertIsNone(ea["proposals"][0]["attested_model"])
            drill = format_evidence_drilldown_text(summarize_evidence_drilldown(snap))
            self.assertIn("attested=None", drill)

        # 2. Capability & Health summaries (honest Thinking + catalog counts + auth_required onboarding)
        cap_neon = profile_capability_summary(_ag_profile("gemini-4-neon-high"), transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False})
        self.assertEqual(cap_neon["model_family"], "gemini")
        self.assertEqual(cap_neon["catalog_effort"], "high")
        self.assertFalse(cap_neon["thinking_supported"])
        self.assertIn("Katalog: high", cap_neon["thinking_label"])

        cap_orch = profile_capability_summary(_ag_profile("gemini-pro-orchestrator-neon"))
        self.assertIsNone(cap_orch["catalog_effort"])
        self.assertEqual(cap_orch["thinking_label"], "Desteklenmiyor")

        from rea_antigravity_accounts import AntigravityAccountStore, expected_account_binding
        exp_acct = expected_account_binding("normal-stage6b@example.test", label="Normal", kind="normal")
        ag_ready_state = {
            "status": "ready", "cli_version": "1.5.16", "models_count": 23,
            "gemini_models_count": 14, "claude_models_count": 6,
            "account_status": "verified", "account_verified": True,
            "account_sha256": exp_acct["account_sha256"],
            "account_masked": exp_acct["masked_email"],
            "account_identity_attestation": "cli_invocation_log_observed",
            "account_match": True,
        }
        h_ready = inspect_provider_health(
            transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
            antigravity_state=ag_ready_state,
            antigravity_expected_account=exp_acct,
        )
        self.assertEqual(h_ready["providers"]["antigravity"]["state"], "ready_cli_catalog_verified")
        self.assertEqual(h_ready["providers"]["antigravity"]["bridge_version"], "v5")
        self.assertTrue(h_ready["providers"]["antigravity"]["legacy_bridge_v4_pinned"])
        self.assertEqual(h_ready["providers"]["antigravity"]["billable_calls_made"] if "billable_calls_made" in h_ready["providers"]["antigravity"] else h_ready["billable_calls_made"], 0)
        readiness_txt = build_prerun_readiness_summary(
            provider="lmstudio", base="http://127.0.0.1:1234", model="local",
            provider_health=h_ready,
        )["text"]
        # DIAG-1D-02: all 23 models must be reconciled dynamically (14G + 6C + 3Diğer = 23)
        self.assertIn("Antigravity=ready_cli_catalog_verified (23 model: 14G/6C/3Diğer)", readiness_txt)

        h_auth = inspect_provider_health(
            transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
            antigravity_state={"status": "auth_required", "cli_version": "1.5.16"},
            antigravity_expected_account=exp_acct,
        )
        self.assertEqual(h_auth["providers"]["antigravity"]["state"], "blocked_cli_auth_required")
        self.assertFalse(h_auth["providers"]["antigravity"]["available"])
        self.assertIn("resmi agy", h_auth["providers"]["antigravity"]["onboarding"].lower())

        eng_mat = probe_engineer_providers(
            transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
            antigravity_state=ag_ready_state,
            antigravity_expected_account=exp_acct,
        )
        self.assertTrue(eng_mat["providers"]["antigravity"]["eligible_for_engineer"])
        self.assertEqual(eng_mat["providers"]["antigravity"]["cli_version"], "1.5.16")

        # 3. Qt RolePanel catalog load + independent Gemini & Claude role selection
        self.qt_app = app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as acct_tmp:
            acct_store = AntigravityAccountStore(Path(acct_tmp))
            acct_store.add_account("Normal", "normal-stage6b@example.test", kind="normal", select=True)
            panel = RolePanel(
                lambda: ("lmstudio", "http://127.0.0.1:1234", "local-stub"),
                antigravity_account_store=acct_store,
            )
            self.addCleanup(panel.close)
            local_stub_p = enrich_profile(dict(
                provider="lmstudio", base="http://127.0.0.1:1234", model="local-stub",
                context=16384, runtime=dict(id="local-stub", config=dict(context_length=16384)),
            ))
            panel.set_catalog([dict(id=fingerprint(local_stub_p), label="local", profile=local_stub_p)])
            with patch("rea_antigravity_adapter.list_models", return_value=copy.deepcopy(CATALOG_FIXTURE)):
                panel.antigravity_button.click()
                deadline = time.monotonic() + 3
                while "Antigravity MCP karar modeli seçilebilir" not in panel.notice.text():
                    if time.monotonic() > deadline:
                        self.fail(panel.notice.text())
                    QTest.qWait(20)
                panel.worker.wait(1000)

            self.assertIsNotNone(panel.antigravity_state())
            self.assertEqual(panel.antigravity_state()["models_count"], len(CATALOG_FIXTURE))
            self.assertEqual(panel.antigravity_state()["gemini_models_count"], 3)
            self.assertEqual(panel.antigravity_state()["claude_models_count"], 2)
            self.assertFalse(panel.auto_fallback.isChecked())

            # Assign Gemini to planner and Claude to critic independently
            for role, model_slug in (("planner", "gemini-4-neon-high"), ("critic", "claude-opus-5-5-high")):
                row = panel.rows[role]
                row["mode"].setCurrentIndex(1)
                row["provider"].setCurrentIndex(row["provider"].findData("antigravity"))
                idx = row["model"].findText(model_slug)
                self.assertGreaterEqual(idx, 0)
                row["model"].setCurrentIndex(idx)
                row["pin"].setChecked(True)
                self.assertFalse(row["thinking"].isEnabled())
                self.assertIn("Katalog: high", row["thinking"].currentText())

            # Without cloud consent, document() fails closed
            with self.assertRaises(ValueError):
                panel.document(TARGET)
            panel.goal_grant.setChecked(True)
            panel.scope_grant.setChecked(True)
            doc = panel.document(TARGET)
            self.assertEqual(doc["profiles"][doc["roles"]["planner"]["profile"]]["model"], "gemini-4-neon-high")
            self.assertEqual(doc["profiles"][doc["roles"]["critic"]["profile"]]["model"], "claude-opus-5-5-high")
            self.assertEqual(
                doc["profiles"][doc["roles"]["planner"]["profile"]]["expected_account"]["account_sha256"],
                exp_acct["account_sha256"],
            )


if __name__ == "__main__":
    unittest.main()
