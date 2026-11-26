"""Comprehensive offline/subprocess/GUI/CLI tests for AG-ACCT-ATTR-01 remediation:
explicit Antigravity account selection, fresh invocation-scoped CLI account verification,
pre/post-dispatch account safety gate, concurrency lease, R6 preservation, privacy & migration.

Note: All CLI executions use a controlled local fake `agy` executable in a temp dir.
Zero live cloud inference, zero real OAuth, zero paid API calls, zero credential reads.
"""
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from rea_agent_tools import AgentTools
from rea_analysis import digest_file
from rea_antigravity_accounts import (
    AntigravityAccountStore,
    account_sha256,
    expected_account_binding,
    inspect_legacy_antigravity_profiles,
    launch_official_cli_login,
    mask_email,
    official_cli_switch_plan,
    require_production_antigravity_account_binding,
)
from rea_antigravity_adapter import (
    ACCOUNT_VERIFIED_BRIDGE,
    ACCOUNT_VERIFIED_BRIDGE_SHA256,
    AntigravityMcpAdapter,
    BRIDGE_SHA256,
    DEFAULT_BRIDGE,
    V4_BRIDGE,
    V4_BRIDGE_SHA256,
    V5_BRIDGE,
    V5_BRIDGE_SHA256,
    bridge_digest,
    is_account_verifying_bridge,
    list_models_detailed,
    mcp_call,
    probe_health,
    trusted_bridge,
)
from rea_cloud_adapter import CloudConsent
from rea_cloud_live_acceptance import run_single_provider_live_acceptance
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_engineer_gateway import (
    MODE_REVIEW_ONLY,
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
from rea_task_store import RecoveryRequired, TaskStore


NORMAL_EMAIL = "normal.operator@example.test"
GOG_EMAIL = "gog.alternate@example.test"
OTHER_EMAIL = "third.account@example.test"
TARGET = "d" * 64
MODEL = "gemini-4-neon-low"
MODEL_B = "claude-sonnet-5-5-medium"
SCHEMA_ONE = object_schema({"marker": {"type": "string", "enum": ["OK"]}})


def _envelope(role="planner", target=TARGET):
    return [
        {"role": "system", "content": "Return exact JSON."},
        {"role": "user", "content": json.dumps({
            "target_sha256": target, "goal": "Account gate test", "role": role,
            "instruction": "Return marker OK", "evidence": [],
        })},
    ]


def _write_fake_agy(directory: Path, control_path: Path, dispatch_log: Path) -> Path:
    """Create a controlled fake `agy` executable that behaves like official agy v1.5.16.

    Reads JSON directives from `control_path` on every invocation so tests can simulate:
    - normal/wrong/missing/conflicting/auth_required/quota_429 accounts
    - TOCTOU swap between `models` (pre-dispatch) and `--print` (completion)
    - slow in-flight completion for concurrency / lease testing
    """
    script = directory / "agy"
    script.write_text(
        f"""#!/usr/bin/env python3
import json, os, pathlib, sys, time

control = json.loads(pathlib.Path({str(control_path)!r}).read_text(encoding="utf-8"))
dlog = pathlib.Path({str(dispatch_log)!r})
argv = sys.argv[1:]

if "--version" in argv:
    print(control.get("version", "1.5.16"))
    sys.exit(0)

log_file = None
for idx, tok in enumerate(argv):
    if tok == "--log-file" and idx + 1 < len(argv):
        log_file = pathlib.Path(argv[idx + 1])

def write_auth_log(mode_key):
    if log_file is None:
        return
    mode = control.get(mode_key, control.get("auth_mode", "verified"))
    email = control.get(mode_key + "_email", control.get("email", ""))
    lines = ["I1125 03:49:33.407326 1 model_configs.go:230] startup"]
    if mode == "verified":
        lines.append("I1125 03:49:33.696295 1 auth.go:157] ChainedAuth: authenticated via keyring (effective: keyring)")
        lines.append(f"I1125 03:49:33.696323 1 server_oauth.go:221] applyAuthResult: email={{email}}, authMethod=consumer, quotaProject=")
        lines.append(f"I1125 03:49:33.696327 1 server_oauth.go:226] OAuth: authenticated successfully as {{email}}")
    elif mode == "conflicting":
        e2 = control.get("conflict_email", "conflict@example.test")
        lines.append(f"I1125 03:49:33.696323 1 server_oauth.go:221] applyAuthResult: email={{email}}, authMethod=consumer, quotaProject=")
        lines.append(f"I1125 03:49:33.696327 1 server_oauth.go:226] OAuth: authenticated successfully as {{e2}}")
    elif mode == "missing_log":
        return
    elif mode == "no_auth_lines":
        lines.append("I1125 03:49:33.500000 1 server.go:10] models fetched without auth line")
    elif mode == "malformed":
        lines.append("I1125 03:49:33.696323 1 server_oauth.go:221] applyAuthResult: email=not-an-email, authMethod=consumer")
    log_file.write_text("\\n".join(lines) + "\\n", encoding="utf-8")

if "models" in argv:
    with dlog.open("a", encoding="utf-8") as fh:
        fh.write("models\\n")
    if control.get("models_error") == "auth_required":
        sys.stderr.write("Error: Please sign in to view available models.\\n")
        sys.exit(1)
    if control.get("models_error") == "quota_429":
        sys.stderr.write("HTTP 429 RESOURCE_EXHAUSTED: Individual quota reached\\n")
        sys.exit(3)
    write_auth_log("models_auth_mode")
    models = control.get("models", {{
        "gemini-4-neon-low": "Gemini 4 Neon (Low)",
        "claude-sonnet-5-5-medium": "Claude Sonnet 5.5 (Medium)",
    }})
    for slug, lbl in models.items():
        print(f"{{slug}}\\t{{lbl}}")
    sys.exit(0)

# Completion call (--print=...)
with dlog.open("a", encoding="utf-8") as fh:
    fh.write("complete\\n")
delay = float(control.get("complete_delay", 0.0))
if delay > 0:
    time.sleep(delay)
write_auth_log("complete_auth_mode")
if control.get("complete_error") == "quota_429":
    sys.stderr.write("HTTP 429 RESOURCE_EXHAUSTED: Individual quota reached\\n")
    sys.exit(3)
if control.get("complete_error") == "auth_401":
    sys.stderr.write("HTTP 401 UNAUTHENTICATED: invalid_token\\n")
    sys.exit(1)
out_obj = control.get("structured_output", {{"marker": "OK"}})
print(json.dumps({{
    "status": "SUCCESS",
    "response": json.dumps(out_obj),
    "structured_output": out_obj,
    "usage": {{"input_tokens": 50, "output_tokens": 15, "total_tokens": 65}},
    "duration_seconds": 0.12,
}}))
sys.exit(0)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _make_v5_bridge_runner(fake_agy: Path, sandbox_dir: Path):
    """Build a test bridge wrapper script that imports real v5 bridge code with AGY & SANDBOX pointed to temp."""
    wrapper = sandbox_dir / "v5_runner.py"
    wrapper.write_text(
        f"""#!/usr/bin/env python3
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("v5_real", {str(V5_BRIDGE.resolve())!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.AGY = pathlib.Path({str(fake_agy)!r})
mod.SANDBOX = pathlib.Path({str(sandbox_dir)!r})
mod.main()
""",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def _v5_profile(model, expected_acct):
    return enrich_profile(dict(
        provider="antigravity",
        base=None,
        model=model,
        context=32768,
        bridge_path=str(V5_BRIDGE.resolve()),
        bridge_sha256=V5_BRIDGE_SHA256,
        expected_account=copy.deepcopy(expected_account_binding(expected_acct)),
    ))


def _v4_legacy_profile(model):
    return enrich_profile(dict(
        provider="antigravity",
        base=None,
        model=model,
        context=32768,
        bridge_path=str(V4_BRIDGE.resolve()),
        bridge_sha256=V4_BRIDGE_SHA256,
    ))


def _role_policy(target_sha, role_profiles, *, auto_fallback=False, per_role=None, shared_fb=None):
    profiles = {}
    roles = {}
    for role in ROLES:
        prof = copy.deepcopy(role_profiles.get(role, role_profiles["planner"]))
        pid = fingerprint(prof)
        profiles[pid] = prof
        roles[role] = {
            "profile": pid,
            "mode": "manual",
            "locked": True,
            "reasoning": copy.deepcopy(LEGACY),
            "calls": 2,
            "full_intervention": False,
            "rule": "manual-pinned",
        }
    doc = {
        "schema": SCHEMA,
        "target_sha256": target_sha,
        "roles": roles,
        "profiles": profiles,
        "authority": copy.deepcopy(AUTHORITY),
        "transfer": {"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
    }
    if per_role or shared_fb:
        fb = {"auto_fallback": auto_fallback, "profiles": []}
        if shared_fb:
            for p in shared_fb:
                pid = fingerprint(p)
                profiles[pid] = copy.deepcopy(p)
                fb["profiles"].append(pid)
        if per_role:
            pr_map = {}
            for rn, lst in per_role.items():
                ids = []
                for p in lst:
                    pid = fingerprint(p)
                    profiles[pid] = copy.deepcopy(p)
                    ids.append(pid)
                pr_map[rn] = ids
            fb["per_role"] = pr_map
        doc["fallback"] = fb
    return validate_policy(doc, target_sha)


class AntigravityAccountSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.sandbox = self.root / "sandbox"
        self.sandbox.mkdir(mode=0o700)
        self.ctrl = self.root / "control.json"
        self.dlog = self.root / "dispatch.log"
        self.fake_agy = _write_fake_agy(self.root, self.ctrl, self.dlog)
        self.v5_wrapper = _make_v5_bridge_runner(self.fake_agy, self.sandbox)

    def _set_ctrl(self, **kw):
        self.ctrl.write_text(json.dumps(kw), encoding="utf-8")

    def _dispatches(self):
        if not self.dlog.exists():
            return []
        return [x.strip() for x in self.dlog.read_text(encoding="utf-8").splitlines() if x.strip()]

    def _patch_v5_subprocess(self):
        """Redirect real subprocess.Popen calls targeting V5_BRIDGE to our controlled v5_wrapper."""
        real_popen = subprocess.Popen
        wrapper_str = str(self.v5_wrapper)
        v5_str = str(V5_BRIDGE.resolve())

        def _popen(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(Path(cmd[1]).resolve()) == v5_str:
                cmd = [cmd[0], wrapper_str, *cmd[2:]]
            return real_popen(cmd, *args, **kwargs)

        return patch("rea_antigravity_adapter.subprocess.Popen", side_effect=_popen)

    def test_01_v4_bridge_untouched_and_v5_bridge_pinned(self):
        self.assertEqual(
            bridge_digest(V4_BRIDGE),
            "342192206417289416ad79dcb63f732af54b7a7c50b71006db8c0423f0c2d5be",
        )
        self.assertEqual(bridge_digest(V5_BRIDGE), V5_BRIDGE_SHA256)
        self.assertEqual(trusted_bridge(V5_BRIDGE), V5_BRIDGE.resolve())
        self.assertTrue(is_account_verifying_bridge(V5_BRIDGE))
        self.assertFalse(is_account_verifying_bridge(V4_BRIDGE))
        # v5 adapter MUST refuse missing expected_account; v4 MUST refuse expected_account
        with self.assertRaises(ValueError):
            AntigravityMcpAdapter(MODEL, CloudConsent(TARGET, True, False, True), bridge_path=V5_BRIDGE)
        with self.assertRaises(ValueError):
            AntigravityMcpAdapter(
                MODEL, CloudConsent(TARGET, True, False, True),
                bridge_path=V4_BRIDGE, expected_account=NORMAL_EMAIL,
            )

    def test_02_real_v5_bridge_match_mismatch_unverified_conflicting_stale_auth_quota(self):
        exp_normal = expected_account_binding(NORMAL_EMAIL, label="Normal", kind="normal")
        exp_sha = exp_normal["account_sha256"]

        # Create a deceptive stale global cli.log with NORMAL_EMAIL to prove v5 ignores global logs!
        fake_home = self.root / "fake_home"
        stale_dir = fake_home / ".gemini" / "antigravity-cli"
        stale_dir.mkdir(parents=True)
        (stale_dir / "cli.log").write_text(
            f"applyAuthResult: email={NORMAL_EMAIL}, authMethod=consumer\n"
            f"OAuth: authenticated successfully as {NORMAL_EMAIL}\n",
            encoding="utf-8",
        )

        with self._patch_v5_subprocess():
            # A) Wrong active CLI account (GOG active, Normal expected) -> fail-closed pre-dispatch, 0 complete calls!
            self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
            h_mis = probe_health(V5_BRIDGE, expected_account=exp_normal)
            self.assertEqual(h_mis["schema"], "ankare.antigravity-health/2")
            self.assertTrue(h_mis["authenticated"])
            self.assertEqual(h_mis["status"], "account_mismatch")
            self.assertTrue(h_mis["account_verified"])
            self.assertIs(h_mis["account_match"], False)
            self.assertEqual(h_mis["account_sha256"], account_sha256(GOG_EMAIL))
            self.assertEqual(h_mis["account_masked"], mask_email(GOG_EMAIL))
            self.assertIs(h_mis["account_cryptographically_attested"], False)
            self.assertIs(h_mis["actual_model_verified"], False)
            self.assertIs(h_mis["cli_multi_account_api_supported"], False)
            self.assertIs(h_mis["atomic_cli_account_binding"], False)
            # Zero raw email in payload!
            self.assertNotIn(GOG_EMAIL, json.dumps(h_mis))
            self.assertNotIn(NORMAL_EMAIL, json.dumps(h_mis))

            a_mis = AntigravityMcpAdapter(
                MODEL, CloudConsent(TARGET, True, False, True),
                bridge_path=V5_BRIDGE, expected_account=exp_normal,
            )
            with self.assertRaises(ProviderRejected) as cm_mis:
                a_mis.complete(_envelope(), SCHEMA_ONE)
            self.assertEqual(cm_mis.exception.provenance["error_code"], "account_mismatch")
            self.assertEqual(a_mis.calls, 0)
            self.assertEqual(self._dispatches().count("complete"), 0)
            self.assertEqual(classify_fallback_eligibility(cm_mis.exception), (False, "account_identity_gate"))

            # B) authenticated=true with NO auth lines in fresh invocation log (even with stale global log!) -> fail-closed!
            self._set_ctrl(auth_mode="no_auth_lines", email=NORMAL_EMAIL)
            h_unv = probe_health(V5_BRIDGE, expected_account=exp_normal)
            self.assertTrue(h_unv["authenticated"])
            self.assertEqual(h_unv["status"], "account_unverified")
            self.assertFalse(h_unv["account_verified"])
            with self.assertRaises(ProviderRejected) as cm_unv:
                a_mis.complete(_envelope(), SCHEMA_ONE)
            self.assertEqual(cm_unv.exception.provenance["error_code"], "account_unverified")
            self.assertEqual(self._dispatches().count("complete"), 0)

            # C) Conflicting emails in one invocation log -> fail-closed!
            self._set_ctrl(auth_mode="conflicting", email=NORMAL_EMAIL, conflict_email=GOG_EMAIL)
            h_conf = probe_health(V5_BRIDGE, expected_account=exp_normal)
            self.assertEqual(h_conf["status"], "account_conflicting")
            self.assertEqual(h_conf["account_status"], "conflicting_identity")
            self.assertFalse(h_conf["account_verified"])
            with self.assertRaises(ProviderRejected) as cm_conf:
                a_mis.complete(_envelope(), SCHEMA_ONE)
            self.assertEqual(cm_conf.exception.provenance["error_code"], "account_conflicting")
            self.assertEqual(self._dispatches().count("complete"), 0)

            # D) Auth required (401) & Quota (429) -> fail-closed!
            self._set_ctrl(models_error="auth_required")
            h_401 = probe_health(V5_BRIDGE, expected_account=exp_normal)
            self.assertEqual(h_401["status"], "auth_required")
            with self.assertRaises(ProviderRejected) as cm_401:
                a_mis.complete(_envelope(), SCHEMA_ONE)
            self.assertEqual(cm_401.exception.provenance["http_status"], 401)
            self.assertFalse(classify_fallback_eligibility(cm_401.exception)[0])

            self._set_ctrl(models_error="quota_429")
            h_429 = probe_health(V5_BRIDGE, expected_account=exp_normal)
            self.assertEqual(h_429["status"], "quota_exhausted")
            with self.assertRaises(ProviderRejected) as cm_429:
                a_mis.complete(_envelope(), SCHEMA_ONE)
            self.assertEqual(cm_429.exception.provenance["http_status"], 429)
            self.assertEqual(self._dispatches().count("complete"), 0)

            # E) Correct matching account -> succeeds with honest provenance and ZERO raw email!
            self._set_ctrl(auth_mode="verified", email=NORMAL_EMAIL)
            h_ok = probe_health(V5_BRIDGE, expected_account=exp_normal)
            self.assertEqual(h_ok["status"], "ready")
            self.assertTrue(h_ok["account_verified"])
            self.assertIs(h_ok["account_match"], True)
            a_ok = AntigravityMcpAdapter(
                MODEL, CloudConsent(TARGET, True, False, True),
                bridge_path=V5_BRIDGE, expected_account=exp_normal,
            )
            res = a_ok.complete(_envelope(), SCHEMA_ONE)
            self.assertEqual(res["value"], {"marker": "OK"})
            self.assertEqual(res["provenance"]["observed_account_sha256"], exp_sha)
            self.assertTrue(res["provenance"]["account_verified"])
            self.assertEqual(res["provenance"]["account_identity_attestation"], "cli_invocation_log_observed")
            self.assertIs(res["provenance"]["account_cryptographically_attested"], False)
            self.assertIs(res["provenance"]["actual_model_verified"], False)
            self.assertIsNone(res["provenance"]["attested_model"])
            self.assertNotIn(NORMAL_EMAIL, json.dumps(res))
            self.assertEqual(self._dispatches().count("complete"), 1)

    def test_03_toctou_session_swap_during_dispatch_rejected_and_budget_kept(self):
        """Simulate external CLI session swap between pre-dispatch `models` and `--print` completion."""
        exp_normal = expected_account_binding(NORMAL_EMAIL, label="Normal", kind="normal")
        self._set_ctrl(
            models_auth_mode="verified", models_auth_mode_email=NORMAL_EMAIL,
            complete_auth_mode="verified", complete_auth_mode_email=GOG_EMAIL,
        )
        with self._patch_v5_subprocess():
            a = AntigravityMcpAdapter(
                MODEL, CloudConsent(TARGET, True, False, True),
                bridge_path=V5_BRIDGE, expected_account=exp_normal,
            )
            with self.assertRaises(InferenceUnresolved):
                a.complete(_envelope(), SCHEMA_ONE)
            # Post-dispatch call ran: budget MUST NOT be refunded and adapter stays unresolved!
            self.assertEqual(a.calls, 1)
            self.assertIsNotNone(a.unresolved)
            self.assertEqual(self._dispatches().count("complete"), 1)
            # Second call is refused without re-dispatching
            with self.assertRaises(InferenceUnresolved):
                a.complete(_envelope(), SCHEMA_ONE)
            self.assertEqual(self._dispatches().count("complete"), 1)

    def test_04_concurrency_different_account_blocked_in_process_and_cross_process(self):
        exp_normal = expected_account_binding(NORMAL_EMAIL, label="Normal", kind="normal")
        exp_gog = expected_account_binding(GOG_EMAIL, label="GOG", kind="gog")

        # Part A: In-process concurrent thread attempting different account while Thread 1 is dispatching
        self._set_ctrl(auth_mode="verified", email=NORMAL_EMAIL, complete_delay=0.6)
        t1_out = {}
        t2_out = {}
        started_t1 = threading.Event()

        with self._patch_v5_subprocess():
            a1 = AntigravityMcpAdapter(
                MODEL, CloudConsent(TARGET, True, False, True),
                bridge_path=V5_BRIDGE, expected_account=exp_normal,
            )
            a2 = AntigravityMcpAdapter(
                MODEL, CloudConsent(TARGET, True, False, True),
                bridge_path=V5_BRIDGE, expected_account=exp_gog,
            )
            # Pre-verify a1 so it enters dispatch immediately
            a1.prepare()
            # Pre-seed a2's proof with matching fake proof so a2 reaches lease check directly
            with a2.lock:
                a2._prepared_proof = {
                    "model": MODEL, "bridge_path": a2.bridge_path, "bridge_sha256": a2.bridge_sha256,
                    "target_sha256": TARGET, "expected_account_sha256": exp_gog["account_sha256"],
                    "observed_account_sha256": exp_gog["account_sha256"], "catalog_models_count": 2,
                    "verified_at": time.monotonic(), "emitted_to_observer": True, "event": {},
                }

            def _run1():
                with a1.observing(lambda ev: started_t1.set() if ev.get("phase") == "mcp_dispatch_started" else None):
                    t1_out["res"] = a1.complete(_envelope(), SCHEMA_ONE)

            def _run2():
                started_t1.wait(timeout=3.0)
                try:
                    a2.complete(_envelope(), SCHEMA_ONE)
                except Exception as exc:
                    t2_out["exc"] = exc

            th1 = threading.Thread(target=_run1)
            th2 = threading.Thread(target=_run2)
            th1.start(); th2.start()
            th1.join(timeout=10); th2.join(timeout=10)

        self.assertEqual(t1_out["res"]["value"], {"marker": "OK"})
        self.assertIsInstance(t2_out.get("exc"), ProviderRejected)
        self.assertEqual(t2_out["exc"].provenance["error_code"], "concurrent_different_account_blocked")
        self.assertEqual(a2.calls, 0)
        self.assertEqual(self._dispatches().count("complete"), 1)

        # Part B: Cross-process lock held by Account A blocks v5 bridge subprocess for Account B!
        lock_file = self.sandbox / "cli_session.lock"
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.ftruncate(fd, 0)
            os.write(fd, json.dumps({"pid": os.getpid(), "account_sha256": exp_normal["account_sha256"]}).encode())
            with self._patch_v5_subprocess():
                with self.assertRaises(ProviderRejected) as cm_x:
                    mcp_call(V5_BRIDGE, "antigravity_complete", {
                        "model": MODEL, "role": "planner", "input": "test",
                        "expected_account_sha256": exp_gog["account_sha256"],
                    })
                self.assertEqual(cm_x.exception.provenance["error_code"], "concurrent_different_account_blocked")
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def test_05_account_store_persistence_restart_privacy_and_official_login_honesty(self):
        store_dir = self.root / "acct_store"
        st1 = AntigravityAccountStore(store_dir)
        self.assertIsNone(st1.selected_account())
        e_norm = st1.add_account("Normal Hesap", NORMAL_EMAIL, kind="normal", select=False)
        e_gog = st1.add_account("GOG Hesap", GOG_EMAIL, kind="gog", select=False)
        # Adding never silently selects!
        self.assertIsNone(st1.selected_account())
        st1.select_account(e_norm["id"])
        # File permissions 0600, ZERO raw emails on disk!
        mode = stat.S_IMODE(st1.path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        raw_disk = st1.path.read_text(encoding="utf-8")
        self.assertNotIn(NORMAL_EMAIL, raw_disk)
        self.assertNotIn(GOG_EMAIL, raw_disk)
        self.assertIn(mask_email(NORMAL_EMAIL), raw_disk)

        # Simulated restart loads exact explicit selection
        st2 = AntigravityAccountStore(store_dir)
        self.assertEqual(st2.selected_account()["id"], e_norm["id"])
        self.assertEqual(st2.selected_binding()["account_sha256"], account_sha256(NORMAL_EMAIL))

        # Removing selected account clears selection to None (never auto-selects GOG!)
        self.assertTrue(st2.remove_account(e_norm["id"]))
        self.assertIsNone(st2.selected_account())
        self.assertEqual(len(st2.list_accounts()), 1)

        # Insecure permissions rejected fail-closed
        os.chmod(st2.path, 0o644)
        with self.assertRaises(ValueError):
            st2.load()
        os.chmod(st2.path, 0o600)

        # Official switch plan & launcher honesty
        plan = official_cli_switch_plan(self.fake_agy)
        self.assertFalse(plan["multi_account_api_supported"])
        self.assertFalse(plan["auto_switch_supported"])
        self.assertTrue(plan["requires_interactive_user_action"])
        called_env = {}
        def _fake_launcher(cmd, env):
            called_env.update(env)
            return {"launched": True}
        launch_res = launch_official_cli_login(
            self.fake_agy, launcher=_fake_launcher,
            environ={"HOME": str(self.root), "T3_SECRET": "NOPE", "SSH_CONNECTION": "1 2 3 4"},
        )
        self.assertTrue(launch_res["launched"])
        self.assertFalse(launch_res["verified"])
        self.assertTrue(launch_res["requires_reprobe"])
        self.assertNotIn("T3_SECRET", called_env)
        self.assertNotIn("SSH_CONNECTION", called_env)

        # Cancelled / failed login launcher stays unverified
        fail_res = launch_official_cli_login(
            self.fake_agy, launcher=lambda cmd, env: {"launched": False, "reason": "Kullanıcı iptal etti"},
        )
        self.assertFalse(fail_res["launched"])
        self.assertFalse(fail_res["verified"])
        self.assertTrue(fail_res["requires_reprobe"])

    def test_06_production_roles_engineer_fallback_and_account_reassignment_journal_isolation(self):
        elf = self.root / "sample.elf"
        elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
        sha = digest_file(elf)
        eng = self.root / "noop"
        eng.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        eng.chmod(0o755)

        exp_norm = expected_account_binding(NORMAL_EMAIL, label="Normal", kind="normal")
        exp_gog = expected_account_binding(GOG_EMAIL, label="GOG", kind="gog")
        lm_fb = enrich_profile(dict(
            provider="lmstudio", base="http://127.0.0.1:1234", model="local-fb",
            context=16384, runtime=dict(id="local-fb", config=dict(context_length=16384)),
        ))

        # 1) RoleModels with auto_fallback=True MUST NOT fall back on account_mismatch!
        pol = _role_policy(
            sha, {"planner": _v5_profile(MODEL, exp_norm)},
            auto_fallback=True, per_role={"planner": [lm_fb]},
        )
        sp1 = self.root / "r_mis.sqlite"
        es1 = EvidenceStore(sp1)
        t1 = AgentTools(str(eng))
        self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
        with self._patch_v5_subprocess():
            models, prep = make_roles(pol, sha)
            reg = registry_for(t1, models)
            register_routing_operations(reg)
            cfg = configuration_for(t1, models, "Verify fail-closed", rounds=1)
            cfg.update(workflow="rea.goal-static/1", role_policy=pol, role_models=models.identity)
            coord = RunCoordinator(elf, es1, reg, local_authority(reg), configuration=cfg, window_seconds=30)
            try:
                models.bind(coord, prep)
                with self.assertRaises(ProviderRejected) as cm:
                    models.complete(_envelope("planner", sha), SCHEMA_ONE)
                self.assertEqual(cm.exception.provenance["error_code"], "account_mismatch")
                self.assertEqual(self._dispatches().count("complete"), 0)
            finally:
                coord.close(completed=False)
                t1.close(); es1.close()

        # Verify ZERO raw emails stored in SQLite!
        con = sqlite3.connect(str(sp1))
        dump = "\n".join(str(r) for r in con.execute("SELECT payload FROM evidence").fetchall())
        con.close()
        self.assertNotIn(NORMAL_EMAIL, dump)
        self.assertNotIn(GOG_EMAIL, dump)

        # 2) Receipt / journal isolation across account change & R6 temporal fencing preserved!
        sp2 = self.root / "r_iso.sqlite"
        es2 = EvidenceStore(sp2)
        t2 = AgentTools(str(eng))
        pol2 = _role_policy(sha, {"planner": _v5_profile(MODEL, exp_norm)})
        self._set_ctrl(auth_mode="verified", email=NORMAL_EMAIL)
        with self._patch_v5_subprocess():
            m2, p2 = make_roles(pol2, sha)
            r2 = registry_for(t2, m2)
            register_routing_operations(r2)
            cfg2 = configuration_for(t2, m2, "Account isolation", rounds=1)
            cfg2.update(workflow="rea.goal-static/1", role_policy=pol2, role_models=m2.identity)
            c2 = RunCoordinator(elf, es2, r2, local_authority(r2), configuration=cfg2, window_seconds=30)
            run_id = c2.run_id
            try:
                m2.bind(c2, p2)
                # Account A completes once
                res_a = m2.complete(_envelope("planner", sha), SCHEMA_ONE)
                self.assertEqual(res_a["provenance"]["observed_account_sha256"], exp_norm["account_sha256"])
                tk_a = m2.inspect_dispatch_state(_envelope("planner", sha), SCHEMA_ONE)["task_key"]
                # Active running task blocks reassignment!
                with self.assertRaises(RecoveryRequired):
                    # Simulate live running task on planner
                    c2.journal.db.execute(
                        "UPDATE durable_tasks SET state='running' WHERE run=? AND id=?", (run_id, tk_a),
                    )
                    c2.journal.db.commit()
                    try:
                        reassign_role_model(sp2, run_id, "planner", _v5_profile(MODEL, exp_gog), reason="blocked_active")
                    finally:
                        c2.journal.db.execute(
                            "UPDATE durable_tasks SET state='completed' WHERE run=? AND id=?", (run_id, tk_a),
                        )
                        c2.journal.db.commit()
            finally:
                c2.close(completed=False)
                t2.close(); es2.close()

        # Reassign paused run from Account A -> Account B (same model slug, different expected_account!)
        reass = reassign_role_model(sp2, run_id, "planner", _v5_profile(MODEL, exp_gog), reason="operator_switch_account")
        self.assertIsInstance(reass["evidence_ref"], int)

        # Resume: Account B has a DIFFERENT task_key and MUST NOT replay Account A's receipt!
        es2b = EvidenceStore(sp2)
        t2b = AgentTools(str(eng))
        self._set_ctrl(auth_mode="verified", email=NORMAL_EMAIL)  # CLI still on Normal while B expects GOG!
        with self._patch_v5_subprocess():
            m2b, p2b = make_roles(pol2, sha)
            r2b = registry_for(t2b, m2b)
            register_routing_operations(r2b)
            c2b = RunCoordinator(elf, es2b, r2b, local_authority(r2b), run_id=run_id, configuration=cfg2, window_seconds=30)
            try:
                m2b.bind(c2b, p2b)
                tk_b = m2b.inspect_dispatch_state(_envelope("planner", sha), SCHEMA_ONE)["task_key"]
                self.assertNotEqual(tk_a, tk_b)
                self.assertFalse(m2b.has_response(_envelope("planner", sha), SCHEMA_ONE))
                # Fails closed because CLI is still Normal while role now expects GOG!
                with self.assertRaises(ProviderRejected) as cm_sw:
                    m2b.complete(_envelope("planner", sha), SCHEMA_ONE)
                self.assertEqual(cm_sw.exception.provenance["error_code"], "account_mismatch")
                # Now switch fake CLI to GOG -> succeeds for Account B!
                self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
                res_b = m2b.complete(_envelope("planner", sha), SCHEMA_ONE)
                self.assertEqual(res_b["provenance"]["observed_account_sha256"], exp_gog["account_sha256"])
            finally:
                c2b.close(completed=False)
                t2b.close(); es2b.close()

        # 3) Yardımcı Mühendis (Engineer) pre-dispatch account mismatch blocks at 0 dispatches!
        sp3 = self.root / "eng_mis.sqlite"
        es3 = EvidenceStore(sp3)
        t3 = AgentTools(str(eng))
        stub = LocalModelAdapter("lmstudio", "http://127.0.0.1:1234", "unused", context=16384, output_tokens=1024)
        epol = default_engineer_policy(
            sha, mode=MODE_REVIEW_ONLY,
            profile=_v5_profile(MODEL, exp_norm),
            transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
            max_invocations=2, max_executed_actions=0,
        )
        reg3 = registry_for(t3, stub)
        register_routing_operations(reg3)
        cfg3 = configuration_for(t3, stub, "Engineer account gate", rounds=1)
        cfg3.update(workflow="rea.goal-static/1", engineer_policy=epol)
        c3 = RunCoordinator(elf, es3, reg3, local_authority(reg3), configuration=cfg3, window_seconds=30)
        before_complete = self._dispatches().count("complete")
        self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
        try:
            ev1 = c3.master.record("headers", "header_observation", {"format": "ELF64"})
            with self._patch_v5_subprocess():
                with self.assertRaises(ProviderRejected) as cm_e:
                    invoke_engineer(c3, "Review header", focus_refs=(ev1,), request_nonce="eng-n1")
                self.assertEqual(cm_e.exception.provenance["error_code"], "account_mismatch")
                self.assertEqual(self._dispatches().count("complete"), before_complete)
        finally:
            c3.close(completed=False)
            t3.close(); es3.close()

    def test_07_production_cli_and_live_acceptance_legacy_migration_fail_closed(self):
        # Legacy v4 profile without expected_account is detected and refused in production entrypoints!
        elf = self.root / "legacy.elf"
        elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
        sha = digest_file(elf)
        leg_role_pol = _role_policy(sha, {"planner": _v4_legacy_profile(MODEL)})
        issues = inspect_legacy_antigravity_profiles(leg_role_pol)
        self.assertGreaterEqual(len(issues), 1)
        self.assertEqual(issues[0]["code"], "legacy_antigravity_account_unpinned")
        with self.assertRaises(RecoveryRequired):
            require_production_antigravity_account_binding(leg_role_pol)

        # CLI rea_llm_orchestration.main() rejects legacy v4 role-policy without expected_account!
        from rea_llm_orchestration import main as orch_main
        rp_path = self.root / "legacy-role-policy.json"
        rp_path.write_text(json.dumps(leg_role_pol), encoding="utf-8")
        os.chmod(rp_path, 0o600)
        eng = self.root / "noop"
        eng.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        eng.chmod(0o755)
        with self.assertRaises(RecoveryRequired):
            orch_main([
                str(elf), "--state", str(self.root / "cli_leg.sqlite"),
                "--engine", str(eng), "--goal", "Legacy test",
                "--provider", "lmstudio", "--base", "http://127.0.0.1:1234", "--model", "stub",
                "--durable", "--role-policy", str(rp_path),
            ])

        # CLI rea_cloud_live_acceptance refuses Antigravity without explicit expected_account!
        rec_no_acct = run_single_provider_live_acceptance(
            "antigravity", work_dir=self.root / "acc1", explicit_consent=True,
        )
        self.assertEqual(rec_no_acct["status"], "BLOCKED_NO_EXPECTED_ACCOUNT")
        self.assertEqual(rec_no_acct["live_calls_attempted"], 0)

        # CLI rea_cloud_live_acceptance with mismatched account fails closed at 0 live calls!
        self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
        with self._patch_v5_subprocess():
            rec_mis = run_single_provider_live_acceptance(
                "antigravity", work_dir=self.root / "acc2", explicit_consent=True,
                expected_account=NORMAL_EMAIL,
            )
        self.assertEqual(rec_mis["status"], "BLOCKED_ACCOUNT_MISMATCH")
        self.assertEqual(rec_mis["live_calls_attempted"], 0)
        self.assertNotIn(NORMAL_EMAIL, json.dumps(rec_mis))
        self.assertNotIn(GOG_EMAIL, json.dumps(rec_mis))

    def test_08_gui_role_panel_explicit_selection_mismatch_reprobe_lock_and_legacy_notice(self):
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication
        from rehkc_role_panel import RolePanel

        self.qt_app = QApplication.instance() or QApplication([])
        store_dir = self.root / "gui_acct_store"
        acct_store = AntigravityAccountStore(store_dir)
        e_norm = acct_store.add_account("Normal Hesap", NORMAL_EMAIL, kind="normal", select=False)
        e_gog = acct_store.add_account("GOG Hesap", GOG_EMAIL, kind="gog", select=False)

        panel = RolePanel(
            lambda: ("lmstudio", "http://127.0.0.1:1234", "local-stub"),
            antigravity_account_store=acct_store,
        )
        self.addCleanup(panel.close)
        local_p = enrich_profile(dict(
            provider="lmstudio", base="http://127.0.0.1:1234", model="local-stub",
            context=16384, runtime=dict(id="local-stub", config=dict(context_length=16384)),
        ))
        panel.set_catalog([dict(id=fingerprint(local_p), label="local", profile=local_p)])

        # 1. Initially NO account selected -> health blocked & document() fails closed for Antigravity!
        self.assertIsNone(panel.selected_antigravity_account())
        h0 = panel.provider_health_snapshot()["providers"]["antigravity"]
        self.assertEqual(h0["state"], "blocked_expected_account_not_selected")
        self.assertFalse(h0["available"])

        # Load Antigravity catalog via real v5 bridge with GOG active
        self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
        with self._patch_v5_subprocess():
            panel.antigravity_button.click()
            deadline = time.monotonic() + 5.0
            while panel.antigravity_state() is None:
                if time.monotonic() > deadline:
                    self.fail("Antigravity catalogue worker timed out")
                QTest.qWait(20)
            panel.worker.wait(1000)

        row = panel.rows["planner"]
        row["mode"].setCurrentIndex(1)
        row["provider"].setCurrentIndex(row["provider"].findData("antigravity"))
        row["model"].setCurrentIndex(row["model"].findText(MODEL))
        row["pin"].setChecked(True)
        panel.goal_grant.setChecked(True)
        panel.scope_grant.setChecked(True)

        # Without selecting an account, document() MUST fail closed!
        with self.assertRaisesRegex(ValueError, "beklenen hesap"):
            panel.document(TARGET)

        # 2. User explicitly selects Normal -> mismatch with active GOG CLI clearly shown!
        panel.select_antigravity_account(e_norm["id"])
        self.assertIn("UYUŞMAZLIK", panel.antigravity_session_label.text())
        self.assertNotIn(NORMAL_EMAIL, panel.antigravity_session_label.text())
        self.assertNotIn(GOG_EMAIL, panel.antigravity_session_label.text())
        h_mis = panel.provider_health_snapshot()["providers"]["antigravity"]
        self.assertEqual(h_mis["state"], "blocked_account_mismatch")
        self.assertFalse(h_mis["available"])

        # 3. After fake CLI switches to Normal, user clicks verify -> EŞLEŞTİ!
        self._set_ctrl(auth_mode="verified", email=NORMAL_EMAIL)
        with self._patch_v5_subprocess():
            panel.verify_antigravity_session()
            panel._antigravity_health_worker.wait(5000)
            deadline = time.monotonic() + 5.0
            while panel.antigravity_state().get("status") != "ready":
                if time.monotonic() > deadline:
                    self.fail(f"Verify did not become ready: {panel.antigravity_state()}")
                QTest.qWait(20)

        self.assertIn("EŞLEŞTİ", panel.antigravity_session_label.text())
        h_ok = panel.provider_health_snapshot()["providers"]["antigravity"]
        self.assertEqual(h_ok["state"], "ready_cli_catalog_verified")
        self.assertTrue(h_ok["available"])
        doc = panel.document(TARGET)
        p_prof = doc["profiles"][doc["roles"]["planner"]["profile"]]
        self.assertEqual(p_prof["bridge_path"], str(V5_BRIDGE.resolve()))
        self.assertEqual(p_prof["expected_account"]["account_sha256"], account_sha256(NORMAL_EMAIL))

        # 4. Locked (active run) disables all Antigravity account controls & refuses programmatic change!
        panel.set_locked(True)
        self.assertFalse(panel.antigravity_account_combo.isEnabled())
        self.assertFalse(panel.antigravity_manage_accounts_button.isEnabled())
        self.assertFalse(panel.antigravity_login_button.isEnabled())
        with self.assertRaises(ValueError):
            panel.select_antigravity_account(e_gog["id"])
        panel.set_locked(False)

        # 5. Legacy v4 role_policy loaded via set_document shows migration notice & never silently mutates!
        leg_doc = _role_policy(TARGET, {"planner": _v4_legacy_profile(MODEL)})
        panel.set_document(leg_doc)
        self.assertIn("Eski Antigravity profili", panel.antigravity_session_label.text())

    def test_09_r6_unknown_account_fencing_and_engineer_cli_v5_vs_legacy(self):
        """Verify R6 unknown-task temporal fencing survives account reassignment AND rea_engineer_cli
        enforces legacy-v4 refusal while completing v5 account-bound invocations via real v5 bridge."""
        import io
        from contextlib import redirect_stderr, redirect_stdout
        import rea_engineer_cli as eng_cli
        from rea_operations import fingerprint
        from rea_role_policy import NATIVE_DISPATCH_LIMIT

        elf = self.root / "fence_cli.elf"
        elf.write_bytes(b"\x7fELF" + b"\x00" * 64)
        sha = digest_file(elf)
        eng = self.root / "noop_cli"
        eng.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        eng.chmod(0o755)
        exp_norm = expected_account_binding(NORMAL_EMAIL, label="Normal", kind="normal")
        exp_gog = expected_account_binding(GOG_EMAIL, label="GOG", kind="gog")

        # 1) R6 unknown task on Account A MUST NOT refund budget or close task when reassigning to Account B!
        from rea_task_store import BudgetExhausted
        sp_u = self.root / "unknown_fence.sqlite"
        es_u = EvidenceStore(sp_u)
        t_u = AgentTools(str(eng))
        pol_u = _role_policy(sha, {"planner": _v5_profile(MODEL, exp_norm)})
        pol_u["roles"]["planner"]["calls"] = 1
        pol_u = validate_policy(pol_u, sha)
        self._set_ctrl(
            auth_mode="verified", email=NORMAL_EMAIL,
            complete_auth_mode="verified", complete_auth_mode_email=GOG_EMAIL,
        )
        with self._patch_v5_subprocess():
            m_u, p_u = make_roles(pol_u, sha)
            r_u = registry_for(t_u, m_u)
            register_routing_operations(r_u)
            cfg_u = configuration_for(t_u, m_u, "Unknown fence across account swap", rounds=1)
            cfg_u.update(workflow="rea.goal-static/1", role_policy=pol_u, role_models=m_u.identity)
            c_u = RunCoordinator(elf, es_u, r_u, local_authority(r_u), configuration=cfg_u, window_seconds=30)
            run_u = c_u.run_id
            try:
                m_u.bind(c_u, p_u)
                with self.assertRaises(InferenceUnresolved):
                    m_u.complete(_envelope("planner", sha), SCHEMA_ONE)
            finally:
                c_u.close(completed=False)
                t_u.close(); es_u.close()

        # Reassigning to Account B MUST NOT refund Account A's consumed unknown budget slot or reconcile it!
        reassign_role_model(sp_u, run_u, "planner", _v5_profile(MODEL, exp_gog), reason="try_bypass_unknown")
        es_u2 = EvidenceStore(sp_u)
        t_u2 = AgentTools(str(eng))
        self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
        before_b = self._dispatches().count("complete")
        with self._patch_v5_subprocess():
            m_u2, p_u2 = make_roles(pol_u, sha)
            r_u2 = registry_for(t_u2, m_u2)
            register_routing_operations(r_u2)
            c_u2 = RunCoordinator(elf, es_u2, r_u2, local_authority(r_u2), run_id=run_u, configuration=cfg_u, window_seconds=30)
            try:
                m_u2.bind(c_u2, p_u2)
                with self.assertRaises(BudgetExhausted):
                    m_u2.complete(_envelope("planner", sha), SCHEMA_ONE)
                self.assertEqual(self._dispatches().count("complete"), before_b)
                # Account A's unknown task stays unknown (NOT closed/reconciled)!
                tasks_u = TaskStore(es_u2).tasks(run_u)
                self.assertTrue(any(row["state"] == "unknown" for row in tasks_u.values()))
            finally:
                c_u2.close(completed=False)
                t_u2.close(); es_u2.close()

        # 2) Real rea_engineer_cli.main(): refuses legacy v4 engineer-policy, succeeds with v5 + expected_account!
        job_dir = self.root / "eng_cli_job"
        job_dir.mkdir(mode=0o700)
        db_cli = job_dir / "state.sqlite"
        prof_v5 = _v5_profile(MODEL, exp_norm)
        prof_v4 = _v4_legacy_profile(MODEL)
        pol_v5 = _role_policy(sha, {"planner": prof_v5})
        epol_v4 = default_engineer_policy(
            sha, mode=MODE_REVIEW_ONLY, profile=prof_v4,
            transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
            max_invocations=1, max_executed_actions=0,
        )
        epol_v5 = default_engineer_policy(
            sha, mode=MODE_REVIEW_ONLY, profile=prof_v5,
            transfer={"allow_goal": True, "allow_task_scope": True, "allow_excerpts": False},
            max_invocations=2, max_executed_actions=0,
        )
        es_c = EvidenceStore(db_cli)
        t_c = AgentTools(str(eng))
        m_c, _ = make_roles(pol_v5, sha)
        r_c = registry_for(t_c, m_c)
        register_routing_operations(r_c)
        cfg_c = configuration_for(t_c, m_c, "CLI v5 account test", rounds=2)
        cfg_c.update(
            workflow="rea.goal-static/1", role_policy=pol_v5, role_models=m_c.identity,
            review_order="analysis_before_critic",
            native_dispatch_limit=NATIVE_DISPATCH_LIMIT, engineer_policy=epol_v5,
        )
        c_c = RunCoordinator(elf, es_c, r_c, local_authority(r_c), configuration=cfg_c, window_seconds=30)
        run_c = c_c.run_id
        ev_c = c_c.once("seed", lambda: c_c.master.record("operator", "header_observation", {"ok": True}))
        c_c.close(completed=False)
        t_c.close(); es_c.close()

        (job_dir / "role-policy.json").write_text(json.dumps(pol_v5), encoding="utf-8")
        (job_dir / "role-policy.json").chmod(0o600)
        (job_dir / "engineer-policy.json").write_text(json.dumps(epol_v4), encoding="utf-8")
        (job_dir / "engineer-policy.json").chmod(0o600)
        (job_dir / "run.json").write_text(json.dumps({
            "run_id": run_c, "target": str(elf), "engine": str(eng), "goal": "CLI v5 account test",
            "provider": "lmstudio", "base": "http://127.0.0.1:1234", "model": "local-stub",
            "role_policy": pol_v5, "role_policy_sha256": fingerprint(pol_v5),
            "engineer_policy": epol_v4, "engineer_policy_sha256": fingerprint(epol_v4),
            "native_dispatch_limit": NATIVE_DISPATCH_LIMIT,
        }), encoding="utf-8")
        (job_dir / "run.json").chmod(0o600)

        # Legacy v4 engineer-policy -> refused fail-closed!
        out_leg, err_leg = io.StringIO(), io.StringIO()
        with redirect_stdout(out_leg), redirect_stderr(err_leg):
            with self.assertRaises(SystemExit) as sx_leg:
                eng_cli.main(["invoke", "--job-dir", str(job_dir), "--purpose", "Legacy check", "--focus-refs", str(ev_c)])
        self.assertEqual(sx_leg.exception.code, 1)
        self.assertIn("RecoveryRequired", err_leg.getvalue())

        # Now switch to v5 engineer-policy -> mismatch blocks, matching succeeds!
        (job_dir / "engineer-policy.json").write_text(json.dumps(epol_v5), encoding="utf-8")
        (job_dir / "engineer-policy.json").chmod(0o600)
        (job_dir / "run.json").write_text(json.dumps({
            "run_id": run_c, "target": str(elf), "engine": str(eng), "goal": "CLI v5 account test",
            "provider": "lmstudio", "base": "http://127.0.0.1:1234", "model": "local-stub",
            "role_policy": pol_v5, "role_policy_sha256": fingerprint(pol_v5),
            "engineer_policy": epol_v5, "engineer_policy_sha256": fingerprint(epol_v5),
            "native_dispatch_limit": NATIVE_DISPATCH_LIMIT,
        }), encoding="utf-8")
        (job_dir / "run.json").chmod(0o600)

        self._set_ctrl(auth_mode="verified", email=GOG_EMAIL)
        out_m, err_m = io.StringIO(), io.StringIO()
        with self._patch_v5_subprocess(), redirect_stdout(out_m), redirect_stderr(err_m):
            with self.assertRaises(SystemExit) as sx_m:
                eng_cli.main(["invoke", "--job-dir", str(job_dir), "--purpose", "Mismatch check", "--focus-refs", str(ev_c)])
        self.assertEqual(sx_m.exception.code, 1)
        self.assertIn("ProviderRejected", err_m.getvalue())
        self.assertNotIn(NORMAL_EMAIL, err_m.getvalue())
        self.assertNotIn(GOG_EMAIL, err_m.getvalue())

        eng_json = {
            "diagnosis": "Matched v5 CLI account verified.",
            "critique": "Clean.",
            "evidence_refs": [int(ev_c)],
            "proposed_actions": [],
            "recommended_next_steps": ["Done"],
            "limitations": ["Fixture"],
        }
        self._set_ctrl(auth_mode="verified", email=NORMAL_EMAIL, structured_output=eng_json)
        out_ok, err_ok = io.StringIO(), io.StringIO()
        with self._patch_v5_subprocess(), redirect_stdout(out_ok), redirect_stderr(err_ok):
            eng_cli.main(["invoke", "--job-dir", str(job_dir), "--purpose", "Matched check", "--focus-refs", str(ev_c)])
        res_cli = json.loads(out_ok.getvalue())
        self.assertEqual(res_cli["proposal"]["diagnosis"], "Matched v5 CLI account verified.")
        self.assertNotIn(NORMAL_EMAIL, out_ok.getvalue())


class AntigravityGuiLoginLaunchTests(unittest.TestCase):
    """Focused AG-GUI-LAUNCH-01 tests: validated Wayland/X11 terminal launch, child CLI env -i
    isolation, empty temp workdir, honest early-exit/timeout/unverified observation, active job &
    shared lock/lease enforcement, argv/env injection rejection, privacy redaction, and Qt async UI."""

    def setUp(self):
        # Keep AF_UNIX socket fixtures under a short private /tmp directory so long
        # harness TMPDIR values never exceed Linux's 108-byte sockaddr_un.sun_path limit.
        short_base = "/tmp" if Path("/tmp").is_dir() else None
        self._tmp = tempfile.TemporaryDirectory(prefix="ag-gui-", dir=short_base)
        os.chmod(self._tmp.name, 0o700)
        self.root = Path(self._tmp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir(mode=0o700)
        self.runtime_dir = self.root / "xdg_runtime"
        self.runtime_dir.mkdir(mode=0o700)
        self.x11_dir = self.root / "x11_unix"
        self.x11_dir.mkdir(mode=0o700)
        self.sandbox = self.root / "sandbox"
        self.sandbox.mkdir(mode=0o700)
        self.workdir_base = self.root / "workdirs"
        self.workdir_base.mkdir(mode=0o700)
        self._sockets = []
        self._pids_to_kill = []

    def tearDown(self):
        from rea_antigravity_accounts import terminate_login_session, wait_for_login_session_cleanup
        terminate_login_session(timeout=3.0)
        for pid in self._pids_to_kill:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        wait_for_login_session_cleanup(timeout=3.0)
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._tmp.cleanup()

    def _make_unix_socket(self, path: Path):
        import socket
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(path))
        s.listen(1)
        self._sockets.append(s)
        return path

    def _make_fake_agy(self, *, obs_file: Path, sleep_s: float = 5.0, exit_code: int = 0) -> Path:
        p = self.bin_dir / "agy"
        p.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys, time\n"
            f"obs = {{'argv': sys.argv, 'cwd': os.getcwd(), 'env': dict(os.environ)}}\n"
            f"open({str(obs_file)!r}, 'w', encoding='utf-8').write(json.dumps(obs))\n"
            f"if {sleep_s} > 0: time.sleep({sleep_s})\n"
            f"sys.exit({exit_code})\n",
            encoding="utf-8",
        )
        p.chmod(0o755)
        return p

    def _make_fake_konsole(
        self,
        *,
        term_obs_file: Path,
        mode: str = "exec_child",
        exit_code: int = 1,
        stderr_msg: str = "",
        sleep_s: float = 5.0,
    ) -> Path:
        p = self.bin_dir / "konsole"
        p.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, subprocess, sys, time\n"
            f"obs = {{'argv': sys.argv, 'cwd': os.getcwd(), 'env': dict(os.environ)}}\n"
            f"open({str(term_obs_file)!r}, 'w', encoding='utf-8').write(json.dumps(obs))\n"
            f"mode = {mode!r}\n"
            "if mode == 'require_display_and_exec':\n"
            "    if not os.environ.get('WAYLAND_DISPLAY') and not os.environ.get('DISPLAY'):\n"
            "        sys.stderr.write('qt.qpa.xcb: could not connect to display\\n')\n"
            "        sys.exit(1)\n"
            "    idx = sys.argv.index('-e') + 1\n"
            "    os.execv(sys.argv[idx], sys.argv[idx:])\n"
            "elif mode == 'exec_child':\n"
            "    idx = sys.argv.index('-e') + 1\n"
            "    os.execv(sys.argv[idx], sys.argv[idx:])\n"
            "elif mode == 'early_exit':\n"
            f"    if {stderr_msg!r}:\n"
            f"        sys.stderr.write({stderr_msg!r} + '\\n')\n"
            f"    sys.exit({exit_code})\n"
            "elif mode == 'stay_alive':\n"
            f"    time.sleep({sleep_s})\n"
            "    sys.exit(0)\n",
            encoding="utf-8",
        )
        p.chmod(0o755)
        return p

    def _contaminated_wayland_env(self):
        self._make_unix_socket(self.runtime_dir / "wayland-0")
        return {
            "HOME": str(self.root),
            "USER": os.environ.get("USER", "user"),
            "PATH": f"{self.bin_dir}:/usr/bin:/bin",
            "XDG_RUNTIME_DIR": str(self.runtime_dir),
            "WAYLAND_DISPLAY": "wayland-0",
            "XDG_SESSION_TYPE": "wayland",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={self.runtime_dir}/bus",
            "LC_ALL": "C.UTF-8",
            # Forbidden / untrusted injection variables that MUST be stripped:
            "T3_SECRET": "t3-super-secret",
            "T3CODE_TOKEN": "t3code-token",
            "AGY_API_KEY": "agy-secret",
            "ANTIGRAVITY_SESSION": "stolen",
            "SSH_AUTH_SOCK": "/tmp/fake-ssh.sock",
            "SSH_CONNECTION": "1.2.3.4 1111 5.6.7.8 22",
            "GEMINI_API_KEY": "AIzaFakeSecretKey1234567890",
            "OPENAI_API_KEY": "sk-FakeOpenAiSecret1234567890",
            "ANTHROPIC_API_KEY": "sk-ant-FakeAnthropicSecret123",
            "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "GNOME_KEYRING_CONTROL": "/run/user/1000/keyring",
            "KWALLET_TOKEN": "kw-secret",
            "LD_PRELOAD": "/tmp/evil.so",
            "PYTHONPATH": "/tmp/evil_py",
            "BASH_ENV": "/tmp/evil.sh",
            "PROMPT_COMMAND": "id",
            "QT_QPA_PLATFORM": "offscreen",
            "QT_QPA_PLATFORM_PLUGIN_PATH": "/tmp/evil_qt",
            "LC_API_KEY": "lc-injected-secret",
            "MY_CUSTOM_TOKEN": "tok-1234",
            "CUSTOM_PASSWORD": "pw-1234",
            "KONSOLE_DBUS_SESSION": "/Sessions/99",
        }

    def test_10_wayland_real_subprocess_outer_vs_inner_env_and_empty_workdir(self):
        term_obs = self.root / "term_obs.json"
        cli_obs = self.root / "cli_obs.json"
        fake_agy = self._make_fake_agy(obs_file=cli_obs, sleep_s=5.0)
        self._make_fake_konsole(term_obs_file=term_obs, mode="require_display_and_exec")
        env = self._contaminated_wayland_env()

        res = launch_official_cli_login(
            fake_agy,
            environ=env,
            sandbox_dir=self.sandbox,
            startup_probe_seconds=0.25,
            workdir_base=self.workdir_base,
            _x11_socket_dir=self.x11_dir,
        )
        if res.get("pid"):
            self._pids_to_kill.append(res["pid"])

        self.assertTrue(res["launched"])
        self.assertEqual(res["launch_state"], "launched_unverified")
        self.assertFalse(res["window_verified"])
        self.assertFalse(res["verified"])
        self.assertTrue(res["requires_reprobe"])
        self.assertEqual(res["terminal"], "konsole")
        self.assertEqual(res["env_isolation"]["terminal_gui_vars_preserved"], ["WAYLAND_DISPLAY", "XDG_SESSION_TYPE"])
        self.assertTrue(res["env_isolation"]["child_cli_gui_vars_stripped"])
        self.assertFalse(res["env_isolation"]["production_inference_env_relaxed"])

        # Wait for fake_agy inside fake_konsole to write its observation
        deadline = time.monotonic() + 3.0
        while not cli_obs.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(term_obs.exists())
        self.assertTrue(cli_obs.exists())

        t_data = json.loads(term_obs.read_text(encoding="utf-8"))
        c_data = json.loads(cli_obs.read_text(encoding="utf-8"))

        # Outer terminal received validated Wayland vars + --separate + --workdir + empty 0700 dir != HOME
        self.assertEqual(t_data["env"].get("WAYLAND_DISPLAY"), "wayland-0")
        self.assertEqual(t_data["env"].get("XDG_SESSION_TYPE"), "wayland")
        self.assertIn("--separate", t_data["argv"])
        self.assertIn("--workdir", t_data["argv"])
        wd = Path(res["workdir"])
        self.assertEqual(t_data["cwd"], str(wd))
        self.assertEqual(c_data["cwd"], str(wd))
        self.assertNotEqual(wd.resolve(), Path.home().resolve())
        self.assertEqual(stat.S_IMODE(wd.stat().st_mode), 0o700)
        self.assertEqual(list(wd.iterdir()), [])

        # Inner child CLI (`agy --mode plan`) ran via `env -i` with ZERO GUI vars and ZERO forbidden vars!
        self.assertEqual(c_data["argv"][1:], ["--mode", "plan"])
        for gk in ("WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE"):
            self.assertNotIn(gk, c_data["env"])
        forbidden = (
            "T3_SECRET", "T3CODE_TOKEN", "AGY_API_KEY", "ANTIGRAVITY_SESSION",
            "SSH_AUTH_SOCK", "SSH_CONNECTION", "GEMINI_API_KEY", "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "GNOME_KEYRING_CONTROL",
            "KWALLET_TOKEN", "LD_PRELOAD", "PYTHONPATH", "BASH_ENV", "PROMPT_COMMAND",
            "QT_QPA_PLATFORM", "QT_QPA_PLATFORM_PLUGIN_PATH", "LC_API_KEY",
            "MY_CUSTOM_TOKEN", "CUSTOM_PASSWORD", "KONSOLE_DBUS_SESSION",
        )
        for fk in forbidden:
            self.assertNotIn(fk, t_data["env"], f"Leaked into terminal_env: {fk}")
            self.assertNotIn(fk, c_data["env"], f"Leaked into child_cli_env: {fk}")

        # Production v5 & v4 bridges still strip all GUI vars (production inference env NOT relaxed!)
        import ankare_antigravity_mcp_bridge_v4 as v4_mod
        import ankare_antigravity_mcp_bridge_v5 as v5_mod
        for mod in (v4_mod, v5_mod):
            prod_env, _ = mod.sanitized_cli_env(env)
            for gk in ("WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE"):
                self.assertNotIn(gk, prod_env)
        self.assertEqual(bridge_digest(V4_BRIDGE), V4_BRIDGE_SHA256)
        self.assertEqual(bridge_digest(V5_BRIDGE), V5_BRIDGE_SHA256)

    def test_11_x11_local_session_validation_and_headless_or_invalid_env_fail_closed(self):
        term_obs = self.root / "x11_term_obs.json"
        cli_obs = self.root / "x11_cli_obs.json"
        fake_agy = self._make_fake_agy(obs_file=cli_obs, sleep_s=5.0)
        self._make_fake_konsole(term_obs_file=term_obs, mode="require_display_and_exec")

        # Valid local X11 session with 0600 XAUTHORITY
        self._make_unix_socket(self.x11_dir / "X99")
        xauth = self.root / "xauth_valid"
        xauth.write_bytes(b"fake-cookie-bytes-never-logged")
        xauth.chmod(0o600)
        x11_env = {
            "HOME": str(self.root),
            "PATH": f"{self.bin_dir}:/usr/bin:/bin",
            "DISPLAY": ":99",
            "XAUTHORITY": str(xauth),
            "XDG_SESSION_TYPE": "x11",
            "T3_SECRET": "no",
        }
        res_x11 = launch_official_cli_login(
            fake_agy, environ=x11_env, sandbox_dir=self.sandbox,
            startup_probe_seconds=0.2, workdir_base=self.workdir_base,
            _x11_socket_dir=self.x11_dir,
        )
        if res_x11.get("pid"):
            self._pids_to_kill.append(res_x11["pid"])
        self.assertTrue(res_x11["launched"])
        self.assertEqual(res_x11["launch_state"], "launched_unverified")
        self.assertFalse(res_x11["window_verified"])
        self.assertEqual(res_x11["env_isolation"]["terminal_gui_vars_preserved"], ["DISPLAY", "XAUTHORITY", "XDG_SESSION_TYPE"])
        # XAUTHORITY path/contents must NOT leak into returned metadata
        self.assertNotIn(str(xauth), json.dumps(res_x11))
        deadline = time.monotonic() + 3.0
        while not cli_obs.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        c_data = json.loads(cli_obs.read_text(encoding="utf-8"))
        t_data = json.loads(term_obs.read_text(encoding="utf-8"))
        self.assertEqual(t_data["env"].get("DISPLAY"), ":99")
        self.assertEqual(t_data["env"].get("XAUTHORITY"), str(xauth))
        self.assertNotIn("DISPLAY", c_data["env"])
        self.assertNotIn("XAUTHORITY", c_data["env"])
        # Release the active X11 login session before testing subsequent fail-closed & dual-env cases.
        from rea_antigravity_accounts import terminate_login_session
        self.assertTrue(terminate_login_session(res_x11.get("lease_id"), timeout=3.0))

        # Headless (no display vars) -> fail-closed
        res_headless = launch_official_cli_login(
            fake_agy, environ={"HOME": str(self.root), "PATH": f"{self.bin_dir}:/usr/bin:/bin"},
            sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_headless["launched"])
        self.assertEqual(res_headless["launch_state"], "headless_or_missing_display")
        self.assertFalse(res_headless["verified"])
        self.assertTrue(res_headless["requires_reprobe"])

        # WAYLAND_DISPLAY without XDG_RUNTIME_DIR -> fail-closed
        res_no_xrt = launch_official_cli_login(
            fake_agy,
            environ={"HOME": str(self.root), "PATH": f"{self.bin_dir}:/usr/bin:/bin", "WAYLAND_DISPLAY": "wayland-0"},
            sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_no_xrt["launched"])
        self.assertEqual(res_no_xrt["launch_state"], "headless_or_missing_display")

        # Remote TCP / SSH X11 forwarding DISPLAY -> rejected fail-closed
        for bad_disp in ("192.168.1.50:0", "localhost:10.0", ":0;id", ":0\nEVIL=1"):
            res_bad_d = launch_official_cli_login(
                fake_agy,
                environ={"HOME": str(self.root), "PATH": f"{self.bin_dir}:/usr/bin:/bin", "DISPLAY": bad_disp},
                sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
            )
            self.assertFalse(res_bad_d["launched"], f"Expected reject for DISPLAY={bad_disp!r}")
            self.assertEqual(res_bad_d["launch_state"], "headless_or_missing_display")

        # World-readable XAUTHORITY (0644) or symlink XAUTHORITY -> rejected fail-closed
        xauth_bad = self.root / "xauth_world"
        xauth_bad.write_bytes(b"cookie")
        xauth_bad.chmod(0o644)
        res_bad_xa = launch_official_cli_login(
            fake_agy,
            environ={"HOME": str(self.root), "PATH": f"{self.bin_dir}:/usr/bin:/bin", "DISPLAY": ":99", "XAUTHORITY": str(xauth_bad)},
            sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_bad_xa["launched"])
        self.assertEqual(res_bad_xa["launch_state"], "headless_or_missing_display")

        xauth_sym = self.root / "xauth_sym"
        xauth_sym.symlink_to(xauth)
        res_sym_xa = launch_official_cli_login(
            fake_agy,
            environ={"HOME": str(self.root), "PATH": f"{self.bin_dir}:/usr/bin:/bin", "DISPLAY": ":99", "XAUTHORITY": str(xauth_sym)},
            sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_sym_xa["launched"])
        self.assertEqual(res_sym_xa["launch_state"], "headless_or_missing_display")

        # Dual Wayland + X11 with invalid XAUTHORITY -> DISPLAY dropped, Wayland preserved!
        self._make_unix_socket(self.runtime_dir / "wayland-1")
        res_dual_bad_xa = launch_official_cli_login(
            fake_agy,
            environ={
                "HOME": str(self.root), "PATH": f"{self.bin_dir}:/usr/bin:/bin",
                "XDG_RUNTIME_DIR": str(self.runtime_dir), "WAYLAND_DISPLAY": "wayland-1",
                "XDG_SESSION_TYPE": "wayland", "DISPLAY": ":99", "XAUTHORITY": str(xauth_bad),
            },
            sandbox_dir=self.sandbox, startup_probe_seconds=0.15,
            workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        if res_dual_bad_xa.get("pid"):
            self._pids_to_kill.append(res_dual_bad_xa["pid"])
        self.assertTrue(res_dual_bad_xa["launched"])
        self.assertEqual(res_dual_bad_xa["env_isolation"]["terminal_gui_vars_preserved"], ["WAYLAND_DISPLAY", "XDG_SESSION_TYPE"])
        self.assertFalse(res_dual_bad_xa["env_isolation"]["x11_ready"])
        self.assertTrue(terminate_login_session(res_dual_bad_xa.get("lease_id"), timeout=3.0))

        # WAYLAND_DISPLAY injection / traversal -> rejected fail-closed
        for bad_wd in ("../wayland-0", "wayland-0;touch /tmp/pwn", "wayland-0$(id)"):
            res_bad_w = launch_official_cli_login(
                fake_agy,
                environ={
                    "HOME": str(self.root), "PATH": f"{self.bin_dir}:/usr/bin:/bin",
                    "XDG_RUNTIME_DIR": str(self.runtime_dir), "WAYLAND_DISPLAY": bad_wd,
                },
                sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
            )
            self.assertFalse(res_bad_w["launched"])
            self.assertEqual(res_bad_w["launch_state"], "headless_or_missing_display")

    def test_12_terminal_missing_exec_fail_early_exit_redaction_and_path_injection(self):
        cli_obs = self.root / "c.json"
        term_obs = self.root / "t.json"
        fake_agy = self._make_fake_agy(obs_file=cli_obs, sleep_s=1.0)
        base_env = self._contaminated_wayland_env()

        # 1. Terminal not found (empty trusted dir in PATH)
        empty_bin = self.root / "empty_bin"
        empty_bin.mkdir(mode=0o700)
        res_noterm = launch_official_cli_login(
            fake_agy,
            environ={**base_env, "PATH": str(empty_bin)},
            sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_noterm["launched"])
        self.assertEqual(res_noterm["launch_state"], "terminal_not_found")
        self.assertEqual(list(self.workdir_base.iterdir()), [])  # Temp workdir cleaned up!

        # 2. Exec failure (invalid binary / ENOEXEC)
        bad_term = self.bin_dir / "konsole"
        bad_term.write_bytes(b"\x00\x01\x02not-an-executable-format")
        bad_term.chmod(0o755)
        res_exec = launch_official_cli_login(
            fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            startup_probe_seconds=0.2, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_exec["launched"])
        self.assertEqual(res_exec["launch_state"], "exec_failed")
        self.assertEqual(list(self.workdir_base.iterdir()), [])

        # 3. Early non-zero exit with PII/secret in stderr -> detected AND redacted!
        self._make_fake_konsole(
            term_obs_file=term_obs,
            mode="early_exit",
            exit_code=1,
            stderr_msg=f"display error for {NORMAL_EMAIL} token=sk-SuperSecretToken99999",
        )
        res_early1 = launch_official_cli_login(
            fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            startup_probe_seconds=0.4, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_early1["launched"])
        self.assertEqual(res_early1["launch_state"], "early_exit_failed")
        self.assertEqual(res_early1["exit_code"], 1)
        self.assertFalse(res_early1["window_verified"])
        self.assertNotIn(NORMAL_EMAIL, json.dumps(res_early1))
        self.assertNotIn("sk-SuperSecretToken99999", json.dumps(res_early1))
        self.assertIn("[redacted-email]", res_early1["diagnostic_stderr"])
        self.assertIn("[redacted-secret]", res_early1["diagnostic_stderr"])
        self.assertEqual(list(self.workdir_base.iterdir()), [])

        # 4. Early zero exit -> NEVER falsely claims window opened!
        self._make_fake_konsole(term_obs_file=term_obs, mode="early_exit", exit_code=0)
        res_early0 = launch_official_cli_login(
            fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            startup_probe_seconds=0.4, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_early0["launched"])
        self.assertEqual(res_early0["launch_state"], "early_exit_zero_unverified")
        self.assertEqual(res_early0["exit_code"], 0)
        self.assertFalse(res_early0["window_verified"])
        self.assertEqual(list(self.workdir_base.iterdir()), [])

        # 5. Path / argv injection & world-writable binary rejected fail-closed!
        eq_agy = self.bin_dir / "agy=evil"
        eq_agy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        eq_agy.chmod(0o755)
        res_eq = launch_official_cli_login(
            eq_agy, environ=base_env, sandbox_dir=self.sandbox, workdir_base=self.workdir_base,
        )
        self.assertFalse(res_eq["launched"])
        self.assertEqual(res_eq["launch_state"], "cli_missing_or_invalid")

        ww_dir = self.root / "world_writable"
        ww_dir.mkdir()
        os.chmod(ww_dir, 0o777)
        ww_term = ww_dir / "konsole"
        ww_term.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
        ww_term.chmod(0o755)
        res_ww = launch_official_cli_login(
            fake_agy,
            environ={**base_env, "PATH": str(ww_dir)},
            sandbox_dir=self.sandbox, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res_ww["launched"])
        self.assertEqual(res_ww["launch_state"], "terminal_not_found")

    def test_13_concurrent_lock_lease_active_job_and_qt_async_dialog_honesty(self):
        from PyQt5.QtCore import QTimer
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication, QDialog, QPushButton
        from rea_antigravity_adapter import _acquire_cli_session_lease
        from rehkc_role_panel import RolePanel

        cli_obs = self.root / "lock_cli.json"
        term_obs = self.root / "lock_term.json"
        fake_agy = self._make_fake_agy(obs_file=cli_obs, sleep_s=5.0)
        self._make_fake_konsole(term_obs_file=term_obs, mode="stay_alive", sleep_s=5.0)
        base_env = self._contaminated_wayland_env()

        # 1. active_job=True -> blocked fail-closed
        res_job = launch_official_cli_login(
            fake_agy, environ=base_env, active_job=True, sandbox_dir=self.sandbox,
        )
        self.assertFalse(res_job["launched"])
        self.assertEqual(res_job["launch_state"], "blocked_active_job")
        self.assertFalse(term_obs.exists())

        # 2. In-process session lease active -> blocked fail-closed
        with _acquire_cli_session_lease(account_sha256(NORMAL_EMAIL)):
            res_lease = launch_official_cli_login(
                fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            )
        self.assertFalse(res_lease["launched"])
        self.assertEqual(res_lease["launch_state"], "blocked_active_session_lease")
        self.assertFalse(term_obs.exists())

        # 3. Cross-process cli_session.lock held -> blocked fail-closed
        lock_file = self.sandbox / "cli_session.lock"
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            res_flock = launch_official_cli_login(
                fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            )
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assertFalse(res_flock["launched"])
        self.assertEqual(res_flock["launch_state"], "blocked_session_lock_busy")
        self.assertFalse(term_obs.exists())

        # 4. Symlink cli_session.lock -> blocked fail-closed
        lock_file.unlink()
        target_f = self.root / "sym_tgt"
        target_f.write_text("x", encoding="utf-8")
        lock_file.symlink_to(target_f)
        res_sym = launch_official_cli_login(
            fake_agy, environ=base_env, sandbox_dir=self.sandbox,
        )
        lock_file.unlink()
        self.assertFalse(res_sym["launched"])
        self.assertEqual(res_sym["launch_state"], "blocked_unsafe_lock")

        # 5. Qt offscreen async launch dialog: non-blocking UI, timeout, early exit, success unverified, locked block
        qt_app = QApplication.instance() or QApplication([])
        acct_store = AntigravityAccountStore(self.root / "qt_acct")
        e_norm = acct_store.add_account("Normal", NORMAL_EMAIL, kind="normal", select=True)
        panel = RolePanel(
            lambda: ("lmstudio", "http://127.0.0.1:1234", "local-stub"),
            antigravity_account_store=acct_store,
        )
        self.addCleanup(panel.close)

        # Locked panel refuses dialog open
        panel.set_locked(True)
        self.assertIsNone(panel.open_antigravity_official_login_dialog())
        panel.set_locked(False)

        # Pre-seed verified state to prove launch immediately invalidates it to reprobe_required
        panel._antigravity_state = dict(
            status="ready", account_status="verified", account_verified=True,
            account_sha256=e_norm["account_sha256"], account_masked=e_norm["masked_email"],
            account_match=True,
        )

        # 5a. Timeout case (slow launcher exceeds watchdog; GUI stays responsive and fails closed!)
        unblock_slow = threading.Event()
        def _slow_launcher(cmd, env):
            unblock_slow.wait(timeout=2.0)
            return {"launched": True}

        panel._antigravity_login_launcher = _slow_launcher
        panel._antigravity_login_timeout_ms = 180
        ticks = [0]
        def _drive_timeout_dialog():
            dlg = next((w for w in qt_app.topLevelWidgets() if isinstance(w, QDialog) and w.isVisible()), None)
            if dlg is None:
                QTimer.singleShot(20, _drive_timeout_dialog)
                return
            btn = next(b for b in dlg.findChildren(QPushButton) if "terminalini aç" in b.text())
            close_b = next(b for b in dlg.findChildren(QPushButton) if b.text() == "Kapat")
            btn.click()
            # Verify UI event loop ticks while worker runs (not frozen!)
            def _tick_and_close():
                ticks[0] += 1
                if panel.antigravity_state().get("launch_state") == "launch_timeout":
                    close_b.click()
                elif ticks[0] < 40:
                    QTimer.singleShot(25, _tick_and_close)
                else:
                    close_b.click()
            QTimer.singleShot(25, _tick_and_close)

        QTimer.singleShot(30, _drive_timeout_dialog)
        out_to = panel.open_antigravity_official_login_dialog()
        unblock_slow.set()
        if panel._antigravity_login_worker is not None:
            panel._antigravity_login_worker.wait(3000)

        self.assertGreaterEqual(ticks[0], 2)  # Event loop stayed responsive!
        self.assertFalse(out_to.get("launched"))
        self.assertEqual(out_to.get("launch_state"), "launch_timeout")
        self.assertFalse(out_to.get("window_verified"))
        self.assertEqual(panel.antigravity_state()["status"], "reprobe_required")
        self.assertFalse(panel.antigravity_state()["account_verified"])
        h_to = panel.provider_health_snapshot()["providers"]["antigravity"]
        self.assertFalse(h_to["available"])
        self.assertEqual(h_to["state"], "unverified_cli_probe_required")

        # 5b. Real subprocess async launch inside Qt dialog -> launched_unverified + reprobe_required
        panel._antigravity_login_launcher = None
        panel._antigravity_login_timeout_ms = 5000
        panel._antigravity_login_probe_seconds = 0.2
        panel._antigravity_login_kwargs = {
            "agy_path": fake_agy,
            "environ": base_env,
            "sandbox_dir": self.sandbox,
            "workdir_base": self.workdir_base,
            "_x11_socket_dir": self.x11_dir,
        }
        def _drive_real_dialog():
            dlg = next((w for w in qt_app.topLevelWidgets() if isinstance(w, QDialog) and w.isVisible()), None)
            if dlg is None:
                QTimer.singleShot(20, _drive_real_dialog)
                return
            btn = next(b for b in dlg.findChildren(QPushButton) if "terminalini aç" in b.text())
            close_b = next(b for b in dlg.findChildren(QPushButton) if b.text() == "Kapat")
            btn.click()
            def _wait_done(tries=0):
                if panel.antigravity_state().get("launch_state") == "launched_unverified" or tries > 60:
                    close_b.click()
                else:
                    QTimer.singleShot(30, lambda: _wait_done(tries + 1))
            QTimer.singleShot(30, _wait_done)

        QTimer.singleShot(30, _drive_real_dialog)
        out_real = panel.open_antigravity_official_login_dialog()
        if panel._antigravity_login_worker is not None:
            panel._antigravity_login_worker.wait(3000)
        if out_real.get("pid"):
            self._pids_to_kill.append(out_real["pid"])

        self.assertTrue(out_real.get("launched"))
        self.assertEqual(out_real.get("launch_state"), "launched_unverified")
        self.assertFalse(out_real.get("window_verified"))
        self.assertFalse(out_real.get("verified"))
        self.assertTrue(out_real.get("requires_reprobe"))
        self.assertIn("doğrulanmadı", panel.antigravity_session_label.text())
        self.assertEqual(panel.antigravity_state()["status"], "reprobe_required")
        h_real = panel.provider_health_snapshot()["providers"]["antigravity"]
        self.assertFalse(h_real["available"])
        self.assertEqual(h_real["state"], "unverified_cli_probe_required")

    def test_14_qt_dialog_early_exit_cancel_and_wrong_then_matching_reprobe(self):
        from PyQt5.QtCore import QTimer
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication, QDialog, QPushButton
        import rea_antigravity_adapter as ag_adapter
        from rehkc_role_panel import RolePanel

        qt_app = QApplication.instance() or QApplication([])
        acct_store = AntigravityAccountStore(self.root / "qt_acct_14")
        e_norm = acct_store.add_account("Normal", NORMAL_EMAIL, kind="normal", select=True)

        # Fake agy + v5 bridge wrapper for real reprobe (wrong -> matching)
        ctrl = self.root / "ctrl14.json"
        dlog = self.root / "dlog14.txt"
        fake_agy_dir = self.root / "fake_agy_probe_dir"
        fake_agy_dir.mkdir(mode=0o700)
        fake_agy_probe = _write_fake_agy(fake_agy_dir, ctrl, dlog)
        wrapper_v5 = _make_v5_bridge_runner(fake_agy_probe, self.sandbox)
        real_popen = subprocess.Popen
        v5_resolved = str(V5_BRIDGE.resolve())
        def _redir(cmd, *a, **kw):
            if isinstance(cmd, (list, tuple)) and len(cmd) >= 2:
                try:
                    if str(Path(cmd[1]).resolve()) == v5_resolved:
                        cmd = [cmd[0], str(wrapper_v5), *cmd[2:]]
                except OSError:
                    pass
            return real_popen(cmd, *a, **kw)

        # Fake konsole that fails immediately with rc=1 + email in stderr
        term_obs = self.root / "t14.json"
        self._make_fake_konsole(
            term_obs_file=term_obs,
            mode="early_exit",
            exit_code=1,
            stderr_msg=f"cannot open display for {GOG_EMAIL}",
        )
        base_env = self._contaminated_wayland_env()

        panel = RolePanel(
            lambda: ("lmstudio", "http://127.0.0.1:1234", "local-stub"),
            antigravity_account_store=acct_store,
        )
        self.addCleanup(panel.close)
        panel._antigravity_login_probe_seconds = 0.25
        panel._antigravity_login_kwargs = {
            "agy_path": fake_agy_probe,
            "environ": base_env,
            "sandbox_dir": self.sandbox,
            "workdir_base": self.workdir_base,
            "_x11_socket_dir": self.x11_dir,
        }

        # 1. Click launch -> early exit rc=1 -> fail-closed, redacted, reprobe_required
        def _drive_early_exit():
            dlg = next((w for w in qt_app.topLevelWidgets() if isinstance(w, QDialog) and w.isVisible()), None)
            if dlg is None:
                QTimer.singleShot(20, _drive_early_exit)
                return
            btn = next(b for b in dlg.findChildren(QPushButton) if "terminalini aç" in b.text())
            close_b = next(b for b in dlg.findChildren(QPushButton) if b.text() == "Kapat")
            btn.click()
            def _wait_fail(tries=0):
                st = panel.antigravity_state() or {}
                if st.get("launch_state") == "early_exit_failed" or tries > 60:
                    close_b.click()
                else:
                    QTimer.singleShot(30, lambda: _wait_fail(tries + 1))
            QTimer.singleShot(30, _wait_fail)

        QTimer.singleShot(30, _drive_early_exit)
        out_fail = panel.open_antigravity_official_login_dialog()
        if panel._antigravity_login_worker is not None:
            panel._antigravity_login_worker.wait(3000)

        self.assertFalse(out_fail.get("launched"))
        self.assertEqual(out_fail.get("launch_state"), "early_exit_failed")
        self.assertNotIn(GOG_EMAIL, json.dumps(out_fail))
        self.assertNotIn(GOG_EMAIL, panel.antigravity_session_label.text())
        self.assertEqual(panel.antigravity_state()["status"], "reprobe_required")
        self.assertFalse(panel.provider_health_snapshot()["providers"]["antigravity"]["available"])

        # 2. Reprobe with WRONG account (GOG active, Normal expected) -> UYUŞMAZLIK (ENGELLİ)
        ctrl.write_text(json.dumps({"auth_mode": "verified", "email": GOG_EMAIL}), encoding="utf-8")
        with patch.object(ag_adapter.subprocess, "Popen", side_effect=_redir):
            panel.verify_antigravity_session()
            panel._antigravity_health_worker.wait(5000)
            deadline = time.monotonic() + 5.0
            while panel.antigravity_state().get("status") != "account_mismatch":
                if time.monotonic() > deadline:
                    self.fail(f"Expected account_mismatch, got {panel.antigravity_state()}")
                QTest.qWait(20)
        self.assertIn("UYUŞMAZLIK", panel.antigravity_session_label.text())
        self.assertFalse(panel.provider_health_snapshot()["providers"]["antigravity"]["available"])

        # 3. Reprobe after real switch to matching Normal account -> EŞLEŞTİ!
        ctrl.write_text(json.dumps({"auth_mode": "verified", "email": NORMAL_EMAIL}), encoding="utf-8")
        with patch.object(ag_adapter.subprocess, "Popen", side_effect=_redir):
            panel.verify_antigravity_session()
            panel._antigravity_health_worker.wait(5000)
            deadline = time.monotonic() + 5.0
            while panel.antigravity_state().get("status") != "ready":
                if time.monotonic() > deadline:
                    self.fail(f"Expected ready, got {panel.antigravity_state()}")
                QTest.qWait(20)
        self.assertIn("EŞLEŞTİ", panel.antigravity_session_label.text())
        self.assertEqual(panel.antigravity_state()["account_sha256"], e_norm["account_sha256"])
        self.assertTrue(panel.provider_health_snapshot()["providers"]["antigravity"]["available"])

    def test_15_aud01_full_lifetime_lock_lease_daemonize_parent_crash_and_inference_race(self):
        from PyQt5.QtWidgets import QApplication
        import rea_antigravity_adapter as ag_adapter
        from rea_antigravity_accounts import (
            _find_terminal_command,
            terminate_login_session,
            wait_for_login_session_cleanup,
        )
        from rea_cloud_adapter import CloudConsent
        from rea_inference import ProviderRejected
        from rehkc_role_panel import RolePanel

        term_obs = self.root / "t15.json"
        cli_obs = self.root / "c15.json"
        fake_agy = self._make_fake_agy(obs_file=cli_obs, sleep_s=5.0)
        self._make_fake_konsole(term_obs_file=term_obs, mode="require_display_and_exec")
        base_env = self._contaminated_wayland_env()

        # 1) Launch login terminal -> lock file created (0600), flock HELD, in-process login lease HELD
        r1 = launch_official_cli_login(
            fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            startup_probe_seconds=0.25, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertTrue(r1["launched"])
        self.assertTrue(r1["session_lock_held"])
        self.assertTrue(r1["lock_transferred_to_child"])
        self.assertTrue(ag_adapter.is_cli_session_lease_active())
        self.assertTrue(ag_adapter.is_login_terminal_session_active())
        lock_file = self.sandbox / "cli_session.lock"
        self.assertTrue(lock_file.exists())
        self.assertEqual(stat.S_IMODE(lock_file.stat().st_mode), 0o600)

        # Cross-process flock check MUST fail with BlockingIOError while login terminal is open!
        fd = os.open(str(lock_file), os.O_RDWR)
        try:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)

        # Second concurrent login terminal MUST fail closed!
        r2 = launch_official_cli_login(
            fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            startup_probe_seconds=0.15, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(r2["launched"])
        self.assertEqual(r2["launch_state"], "blocked_active_session_lease")

        # Concurrent v5 probe_health, list_models_detailed, prepare, and complete MUST fail closed (0 calls)!
        with self.assertRaises(ProviderRejected) as ctx_h:
            ag_adapter.probe_health(V5_BRIDGE, expected_account=NORMAL_EMAIL)
        self.assertEqual(ctx_h.exception.provenance.get("error_code"), "cli_session_busy")
        self.assertTrue(ctx_h.exception.provenance.get("pre_dispatch_blocked"))

        with self.assertRaises(ProviderRejected) as ctx_m:
            ag_adapter.list_models_detailed(V5_BRIDGE)
        self.assertEqual(ctx_m.exception.provenance.get("error_code"), "cli_session_busy")

        adapter = ag_adapter.AntigravityMcpAdapter(
            MODEL,
            CloudConsent(TARGET, allow_goal=True, allow_task_scope=True, allow_excerpts=False),
            bridge_path=str(V5_BRIDGE),
            expected_digest=V5_BRIDGE_SHA256,
            expected_account=expected_account_binding(NORMAL_EMAIL),
        )
        with self.assertRaises(ProviderRejected) as ctx_p:
            adapter.prepare()
        self.assertEqual(ctx_p.exception.provenance.get("error_code"), "cli_session_busy")
        self.assertEqual(adapter.calls, 0)
        with self.assertRaises(ProviderRejected) as ctx_c:
            adapter.complete(_envelope("planner", TARGET), SCHEMA_ONE, timeout=10)
        self.assertEqual(ctx_c.exception.provenance.get("error_code"), "cli_session_busy")
        self.assertEqual(adapter.calls, 0)

        # Concurrent GUI verify/refresh/bind/document MUST fail closed while login terminal is open!
        qt_app = QApplication.instance() or QApplication([])
        acct_store = AntigravityAccountStore(self.root / "qt_15")
        acct_store.add_account("Normal", NORMAL_EMAIL, kind="normal", select=True)
        panel = RolePanel(lambda: ("lmstudio", "http://127.0.0.1:1234", "local-stub"), antigravity_account_store=acct_store)
        self.addCleanup(panel.close)
        self.assertFalse(panel.verify_antigravity_session())
        with self.assertRaises(ValueError):
            panel.bind_antigravity_profile({"provider": "antigravity", "model": MODEL})

        # Clean termination releases BOTH flock and in-process lease!
        self.assertTrue(terminate_login_session(r1["lease_id"], timeout=3.0))
        self.assertFalse(ag_adapter.is_cli_session_lease_active())
        fd2 = os.open(str(lock_file), os.O_RDWR)
        try:
            fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd2, fcntl.LOCK_UN)
        finally:
            os.close(fd2)

        # 2) Forking / daemonizing terminal: parent exits rc=0 immediately while detached login child stays alive!
        daemon_konsole = self.bin_dir / "konsole"
        daemon_konsole.write_text(
            "#!/usr/bin/env python3\n"
            "import os, subprocess, sys\n"
            "idx = sys.argv.index('-e') + 1\n"
            "subprocess.Popen(sys.argv[idx:], start_new_session=True)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        daemon_konsole.chmod(0o755)
        r_dae = launch_official_cli_login(
            fake_agy, environ=base_env, sandbox_dir=self.sandbox,
            startup_probe_seconds=0.35, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertTrue(r_dae["launched"])
        self.assertTrue(r_dae["terminal_detached_parent"])
        self.assertTrue(r_dae["lock_transferred_to_child"])
        self.assertTrue(ag_adapter.is_login_terminal_session_active())
        # Lock MUST STILL BE HELD even though daemonizing terminal parent exited 0!
        fd3 = os.open(str(lock_file), os.O_RDWR)
        try:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(fd3, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd3)
        # Stopping via lease_id sends STOP over authenticated ctl.sock (zero PID reuse / wrong PGID kill)!
        self.assertTrue(terminate_login_session(r_dae["lease_id"], timeout=3.0))
        self.assertFalse(ag_adapter.is_login_terminal_session_active())
        fd4 = os.open(str(lock_file), os.O_RDWR)
        try:
            fcntl.flock(fd4, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd4, fcntl.LOCK_UN)
        finally:
            os.close(fd4)

        # 3) Parent AnkaRe hard crash (SIGKILL) while login child survives -> transferred lock stays HELD
        #    until the surviving child exits, then kernel releases lock automatically (zero deadlock)!
        child_pid_file = self.root / "surviving_cli_pid.txt"
        surviving_cli = self.bin_dir / "agy_survive"
        surviving_cli.write_text(
            "#!/usr/bin/env python3\n"
            "import os, time\n"
            f"open({str(child_pid_file)!r}, 'w').write(str(os.getpid()))\n"
            "time.sleep(0.9)\n",
            encoding="utf-8",
        )
        surviving_cli.chmod(0o755)
        self._make_fake_konsole(term_obs_file=term_obs, mode="require_display_and_exec")
        parent_ready = self.root / "parent_ready.json"
        parent_script = self.root / "parent_crash_driver.py"
        parent_script.write_text(
            "import json, sys, time\n"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / 'app')!r})\n"
            "from rea_antigravity_accounts import launch_official_cli_login\n"
            f"res = launch_official_cli_login({str(surviving_cli)!r}, environ={base_env!r}, sandbox_dir={str(self.sandbox)!r}, startup_probe_seconds=0.3, workdir_base={str(self.workdir_base)!r}, _x11_socket_dir={str(self.x11_dir)!r})\n"
            f"open({str(parent_ready)!r}, 'w').write(json.dumps({{'launched': res.get('launched'), 'lock_transferred': res.get('lock_transferred_to_child')}}))\n"
            "time.sleep(10.0)\n",
            encoding="utf-8",
        )
        p_parent = subprocess.Popen([sys.executable, str(parent_script)], start_new_session=True)
        try:
            dl = time.monotonic() + 5.0
            while (not parent_ready.exists() or not child_pid_file.exists()) and time.monotonic() < dl:
                time.sleep(0.03)
            self.assertTrue(parent_ready.exists())
            pdata = json.loads(parent_ready.read_text(encoding="utf-8"))
            self.assertTrue(pdata["launched"])
            self.assertTrue(pdata["lock_transferred"])
            # SIGKILL parent AnkaRe (NOT the login child's session!)
            os.kill(p_parent.pid, signal.SIGKILL)
            p_parent.wait(timeout=3.0)
            # Surviving login child MUST STILL HOLD cli_session.lock!
            fd5 = os.open(str(lock_file), os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd5, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd5)
            # Wait for surviving login child to finish (~0.9s) -> kernel auto-releases cli_session.lock!
            released = False
            dl2 = time.monotonic() + 4.0
            while time.monotonic() < dl2:
                fd6 = os.open(str(lock_file), os.O_RDWR)
                try:
                    fcntl.flock(fd6, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fd6, fcntl.LOCK_UN)
                    released = True
                    break
                except BlockingIOError:
                    time.sleep(0.05)
                finally:
                    os.close(fd6)
            self.assertTrue(released, "cli_session.lock was not released after surviving login child exited")
        finally:
            if p_parent.poll() is None:
                p_parent.kill()
                p_parent.wait(timeout=2.0)

    def test_16_aud02_qt_panel_monotonic_generation_stale_workers_close_reopen_and_timeout_cleanup(self):
        from PyQt5.QtCore import QTimer
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication, QDialog, QPushButton
        import rea_antigravity_adapter as ag_adapter
        from rehkc_role_panel import RolePanel

        qt_app = QApplication.instance() or QApplication([])
        acct_store = AntigravityAccountStore(self.root / "qt_16")
        e_norm = acct_store.add_account("Normal", NORMAL_EMAIL, kind="normal", select=True)
        e_gog = acct_store.add_account("GOG", GOG_EMAIL, kind="gog", select=False)
        panel = RolePanel(lambda: ("lmstudio", "http://127.0.0.1:1234", "local-stub"), antigravity_account_store=acct_store)
        self.addCleanup(panel.close)

        # 4A: Pre-launch in-flight health worker finishes AFTER login launch -> MUST NOT overwrite reprobe_required!
        health_gate = threading.Event()
        def _gated_probe(*a, **kw):
            health_gate.wait(timeout=3.0)
            return {
                "status": "ready", "authenticated": True, "cli_version": "1.5.16", "models_count": 27,
                "account_status": "verified", "account_verified": True,
                "account_sha256": e_norm["account_sha256"], "account_masked": e_norm["masked_email"],
                "account_identity_attestation": "cli_invocation_log_observed",
                "account_cryptographically_attested": False, "account_match": True,
            }

        panel._antigravity_login_launcher = lambda cmd, c_env: {"launched": True, "launch_state": "launched_unverified"}
        with patch.object(ag_adapter, "probe_health", side_effect=_gated_probe):
            self.assertTrue(panel.verify_antigravity_session())
            QTest.qWait(30)
            def _drv_4a():
                dlg = next((w for w in qt_app.topLevelWidgets() if isinstance(w, QDialog) and w.isVisible()), None)
                if dlg is None:
                    QTimer.singleShot(10, _drv_4a)
                    return
                btn = next(b for b in dlg.findChildren(QPushButton) if "terminalini aç" in b.text())
                cls = next(b for b in dlg.findChildren(QPushButton) if b.text() == "Kapat")
                btn.click()
                def _w():
                    if (panel.antigravity_state() or {}).get("launch_state") == "launched_unverified":
                        cls.click()
                    else:
                        QTimer.singleShot(15, _w)
                QTimer.singleShot(15, _w)
            QTimer.singleShot(15, _drv_4a)
            panel.open_antigravity_official_login_dialog()
            panel._antigravity_login_worker.wait(2000)
            self.assertEqual(panel.antigravity_state()["status"], "reprobe_required")
            health_gate.set()
            panel._antigravity_health_worker.wait(2000)
            QTest.qWait(40)
            self.assertEqual(panel.antigravity_state()["status"], "reprobe_required")
            self.assertFalse(panel.provider_health_snapshot()["providers"]["antigravity"]["available"])

        # 4A-bis: New account selection invalidates in-flight health worker!
        health_gate2 = threading.Event()
        def _gated_probe2(*a, **kw):
            health_gate2.wait(timeout=3.0)
            return {
                "status": "ready", "authenticated": True, "account_status": "verified",
                "account_verified": True, "account_sha256": e_norm["account_sha256"],
                "account_masked": e_norm["masked_email"], "account_match": True,
            }
        with patch.object(ag_adapter, "probe_health", side_effect=_gated_probe2):
            panel.verify_antigravity_session()
            QTest.qWait(25)
            panel.select_antigravity_account(e_gog["id"])
            health_gate2.set()
            panel._antigravity_health_worker.wait(2000)
            QTest.qWait(40)
            self.assertEqual(panel.antigravity_state()["status"], "reprobe_required")
        panel.select_antigravity_account(e_norm["id"])

        # 4B: Dialog closed via "Kapat" while login worker is in-flight -> late worker MUST NOT clobber later ready!
        launch_gate = threading.Event()
        panel._antigravity_login_launcher = lambda cmd, c_env: (launch_gate.wait(timeout=3.0), {"launched": True})[1]
        panel._antigravity_login_timeout_ms = 5000
        def _drv_4b():
            dlg = next((w for w in qt_app.topLevelWidgets() if isinstance(w, QDialog) and w.isVisible()), None)
            if dlg is None:
                QTimer.singleShot(15, _drv_4b)
                return
            btn = next(b for b in dlg.findChildren(QPushButton) if "terminalini aç" in b.text())
            cls = next(b for b in dlg.findChildren(QPushButton) if b.text() == "Kapat")
            btn.click()
            QTimer.singleShot(35, cls.click)
        QTimer.singleShot(15, _drv_4b)
        panel.open_antigravity_official_login_dialog()
        panel._antigravity_state = dict(
            status="ready", account_status="verified", account_verified=True,
            account_sha256=e_norm["account_sha256"], account_masked=e_norm["masked_email"], account_match=True,
        )
        launch_gate.set()
        panel._antigravity_login_worker.wait(2000)
        QTest.qWait(40)
        self.assertEqual(panel.antigravity_state()["status"], "ready")

        # 4C: Watchdog timeout deterministically terminates/reaps terminal (ZERO orphan!) & releases lock/lease!
        cli_obs = self.root / "c16.json"
        term_obs = self.root / "t16.json"
        fake_agy = self._make_fake_agy(obs_file=cli_obs, sleep_s=5.0)
        self._make_fake_konsole(term_obs_file=term_obs, mode="require_display_and_exec")
        base_env = self._contaminated_wayland_env()
        panel._antigravity_login_launcher = None
        panel._antigravity_login_timeout_ms = 120
        panel._antigravity_login_probe_seconds = 0.45
        panel._antigravity_login_kwargs = {
            "agy_path": fake_agy, "environ": base_env, "sandbox_dir": self.sandbox,
            "workdir_base": self.workdir_base, "_x11_socket_dir": self.x11_dir,
        }
        late_results = []
        def _drv_4c():
            dlg = next((w for w in qt_app.topLevelWidgets() if isinstance(w, QDialog) and w.isVisible()), None)
            if dlg is None:
                QTimer.singleShot(10, _drv_4c)
                return
            btn = next(b for b in dlg.findChildren(QPushButton) if "terminalini aç" in b.text())
            cls = next(b for b in dlg.findChildren(QPushButton) if b.text() == "Kapat")
            btn.click()
            # Double-click while running must be ignored!
            btn.click()
            def _w():
                if (panel.antigravity_state() or {}).get("launch_state") == "launch_timeout":
                    panel._antigravity_login_worker.result.connect(lambda r: late_results.append(r))
                    cls.click()
                else:
                    QTimer.singleShot(15, _w)
            QTimer.singleShot(15, _w)
        QTimer.singleShot(15, _drv_4c)
        out_to = panel.open_antigravity_official_login_dialog()
        panel._antigravity_login_worker.wait(3000)
        QTest.qWait(40)
        self.assertFalse(out_to.get("launched"))
        self.assertEqual(out_to.get("launch_state"), "launch_timeout")
        self.assertEqual(panel.antigravity_state()["status"], "reprobe_required")
        self.assertFalse(ag_adapter.is_cli_session_lease_active())
        if late_results and late_results[0].get("pid"):
            with self.assertRaises(OSError):
                os.kill(late_results[0]["pid"], 0)

    def test_17_aud03_stderr_secret_redaction_all_variants_and_truncation(self):
        from rea_antigravity_accounts import _sanitize_diagnostic_text

        synthetic_secrets = (
            "eyJhbGciOiJSUzI1NiJ9.FakeJwtPayload12345.FakeSig67890",
            "1//0gFakeGoogleRefreshToken99999",
            "GOCSPX-FakeClientSecret12345",
            "ya29.a0FakeGoogleAccessToken99999",
            "AIzaSyFakeApiKey123456789012345",
            "sk-ant-FakeAnthropicSecret99999",
            "ghp_FakeGithubPersonalToken123456",
            "MyQuotedSecretValue98765",
            "MultilineSecretValue54321",
            "QueryAuthCode112233",
            NORMAL_EMAIL,
        )
        raw_blob = (
            "oauth failure:\n"
            f"access_token={synthetic_secrets[0]} refresh_token={synthetic_secrets[1]}\n"
            f"id_token={synthetic_secrets[0]} client_secret={synthetic_secrets[2]}\n"
            f'{{"access_token": "{synthetic_secrets[3]}", "x-api-key": "{synthetic_secrets[4]}", "api_key": "{synthetic_secrets[5]}"}}\n'
            f"'session_cookie' : '{synthetic_secrets[7]}' token={synthetic_secrets[6]}\n"
            '"oauth_secret":\n'
            f'  "{synthetic_secrets[8]}"\n'
            f"https://accounts.example.test/cb?code={synthetic_secrets[9]}&user={NORMAL_EMAIL}\n"
        )
        redacted = _sanitize_diagnostic_text(raw_blob, max_len=240)
        self.assertLessEqual(len(redacted), 240)
        for sec in synthetic_secrets:
            self.assertNotIn(sec, redacted, f"Synthetic secret leaked: {sec}")
        self.assertIn("[redacted-secret]", redacted)

        # Real early-exit subprocess stderr redaction end-to-end
        cli_obs = self.root / "c17.json"
        term_obs = self.root / "t17.json"
        fake_agy = self._make_fake_agy(obs_file=cli_obs, sleep_s=1.0)
        self._make_fake_konsole(
            term_obs_file=term_obs,
            mode="early_exit",
            exit_code=1,
            stderr_msg=(
                f"oauth err access_token={synthetic_secrets[0]} "
                f"refresh_token={synthetic_secrets[1]} client_secret={synthetic_secrets[2]} "
                f"user={NORMAL_EMAIL}"
            ),
        )
        res = launch_official_cli_login(
            fake_agy, environ=self._contaminated_wayland_env(), sandbox_dir=self.sandbox,
            startup_probe_seconds=0.35, workdir_base=self.workdir_base, _x11_socket_dir=self.x11_dir,
        )
        self.assertFalse(res["launched"])
        self.assertEqual(res["launch_state"], "early_exit_failed")
        dumped = json.dumps(res)
        for sec in (synthetic_secrets[0], synthetic_secrets[1], synthetic_secrets[2], NORMAL_EMAIL):
            self.assertNotIn(sec, dumped)

    def test_18_aud04_x11_socket_dir_validation_and_wrapper_terminal_flags(self):
        from rea_antigravity_accounts import _build_login_environments, _find_terminal_command

        # 1) Symlinked X11 socket dir -> rejected fail-closed!
        x11_real = self.root / "x11_real_18"
        x11_real.mkdir(mode=0o700)
        self._make_unix_socket(x11_real / "X77")
        x11_sym = self.root / "x11_sym_18"
        x11_sym.symlink_to(x11_real)
        _, _, meta_sym = _build_login_environments(
            {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "DISPLAY": ":77"},
            _x11_socket_dir=x11_sym,
        )
        self.assertFalse(meta_sym["x11_ready"])

        # 2) World-writable non-sticky X11 socket dir -> rejected fail-closed!
        x11_ww = self.root / "x11_ww_18"
        x11_ww.mkdir()
        os.chmod(x11_ww, 0o777)
        self._make_unix_socket(x11_ww / "X78")
        _, _, meta_ww = _build_login_environments(
            {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "DISPLAY": ":78"},
            _x11_socket_dir=x11_ww,
        )
        self.assertFalse(meta_ww["x11_ready"])

        # 3) Wrapper terminal basenames keep foreground/workdir flags; unknown terminal fails closed!
        wbin = self.root / "wbin_18"
        wbin.mkdir(mode=0o700)
        gt_w = wbin / "gnome-terminal.wrapper"
        gt_w.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        gt_w.chmod(0o755)
        (wbin / "gnome-terminal").symlink_to(gt_w)
        found_gt = _find_terminal_command(["/usr/bin/env", "-i", "--", "/bin/true"], workdir=self.root, environ={"PATH": str(wbin)})
        self.assertIsNotNone(found_gt)
        self.assertEqual(found_gt[0], "gnome-terminal")
        self.assertIn("--wait", found_gt[2])
        self.assertTrue(any(a.startswith("--working-directory=") for a in found_gt[2]))

        wbin2 = self.root / "wbin_18_xfce"
        wbin2.mkdir(mode=0o700)
        xf_w = wbin2 / "xfce4-terminal.wrapper"
        xf_w.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        xf_w.chmod(0o755)
        (wbin2 / "xfce4-terminal").symlink_to(xf_w)
        found_xf = _find_terminal_command(["/usr/bin/env", "-i", "--", "/bin/true"], workdir=self.root, environ={"PATH": str(wbin2)})
        self.assertIsNotNone(found_xf)
        self.assertEqual(found_xf[0], "xfce4-terminal")
        self.assertIn("--disable-server", found_xf[2])
        self.assertTrue(any(a.startswith("--working-directory=") for a in found_xf[2]))

        wbin3 = self.root / "wbin_18_unk"
        wbin3.mkdir(mode=0o700)
        unk = wbin3 / "mystery-daemon-term"
        unk.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        unk.chmod(0o755)
        (wbin3 / "x-terminal-emulator").symlink_to(unk)
        self.assertIsNone(_find_terminal_command(["/usr/bin/env", "-i", "--", "/bin/true"], workdir=self.root, environ={"PATH": str(wbin3)}))


if __name__ == "__main__":
    unittest.main()
