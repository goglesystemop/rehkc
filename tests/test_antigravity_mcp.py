"""AnkaRe official-CLI/MCP role transport: deterministic offline regression checks."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rea_antigravity_adapter import (
    AntigravityMcpAdapter, DEFAULT_BRIDGE, MCP_TRANSPORT, bridge_digest, list_models, mcp_call,
)
from rea_cloud_adapter import CloudConsent
from rea_inference import InferenceNotSent, InferenceUnresolved
from rea_model_adapter import ModelOutputError, object_schema
from rea_model_capabilities import LEGACY, enrich_profile
from rea_role_policy import SCHEMA, AUTHORITY, ROLES, validate_policy, make_roles
from rea_task_store import RecoveryRequired


TARGET = "a" * 64
MODEL = "claude-sonnet-5-5-medium"
SCHEMA_ONE = object_schema({"marker": {"type": "string", "enum": ["ANKARE_TEST_OK"]}})


def envelope():
    return [
        {"role": "system", "content": "Return exact structured decisions."},
        {"role": "user", "content": json.dumps({
            "target_sha256": TARGET, "goal": "Test transport", "role": "planner",
            "instruction": "Return marker ANKARE_TEST_OK", "evidence": []})}
    ]


def adapter():
    return AntigravityMcpAdapter(MODEL, CloudConsent(TARGET, True, False, True))


def scripted_result(**kw):
    result = {"requested_model": MODEL, "role": "planner",
              "structured_output": {"marker": "ANKARE_TEST_OK"},
              "usage": {"total_tokens": 24}}
    result.update(kw)
    return result


class AntigravityRoleTests(unittest.TestCase):
    def test_versioned_bridge_pins_and_legacy_profiles_coexist(self):
        from rea_antigravity_adapter import (
            LEGACY_BRIDGE, LEGACY_BRIDGE_SHA256, BRIDGE_SHA256, trusted_bridge,
        )
        self.assertEqual(bridge_digest(LEGACY_BRIDGE), LEGACY_BRIDGE_SHA256)
        self.assertEqual(bridge_digest(DEFAULT_BRIDGE), BRIDGE_SHA256)
        self.assertEqual(trusted_bridge(LEGACY_BRIDGE), LEGACY_BRIDGE.resolve())
        self.assertEqual(trusted_bridge(DEFAULT_BRIDGE), DEFAULT_BRIDGE.resolve())
        legacy=AntigravityMcpAdapter(MODEL, CloudConsent(TARGET,True,False,True),
                                     bridge_path=LEGACY_BRIDGE,
                                     expected_digest=LEGACY_BRIDGE_SHA256,context=16384)
        modern=AntigravityMcpAdapter(MODEL, CloudConsent(TARGET,True,False,True),
                                     bridge_path=DEFAULT_BRIDGE,
                                     expected_digest=BRIDGE_SHA256,context=32768)
        self.assertEqual(legacy.context,16384)
        self.assertEqual(modern.context,32768)
        self.assertNotEqual(legacy.identity['bridge_sha256'],modern.identity['bridge_sha256'])

    def test_catalog_requires_real_inventory(self):
        with patch("rea_antigravity_adapter.mcp_call", return_value={
                "models": {MODEL: "Claude Sonnet 5.5", "gemini-4-neon-medium": "Neon"}}):
            self.assertEqual(list_models()[MODEL], "Claude Sonnet 5.5")
        with patch("rea_antigravity_adapter.mcp_call", return_value={"models": {}}):
            with self.assertRaises(ValueError): list_models()
        with patch("rea_antigravity_adapter.mcp_call", return_value={"models": {"--bad": "unsafe"}}):
            with self.assertRaises(ValueError): list_models()

    def test_metadata_client_requires_one_bound_mcp_result(self):
        first=dict(jsonrpc="2.0",id=1,result=dict(protocolVersion="2025-06-18",
                                                  serverInfo=dict(name="ankare-antigravity-bridge")))
        second=dict(jsonrpc="2.0",id=2,result=dict(content=[
            dict(type="text",text=json.dumps({"models":{MODEL:"Sonnet"}}))],isError=False))
        for valid in (True,False):
            with patch("rea_antigravity_adapter.subprocess.Popen") as launch:
                process=launch.return_value;process.returncode=0
                second["id"]=2 if valid else 1
                process.communicate.return_value=(json.dumps(first)+"\n"+json.dumps(second),"")
                if valid:self.assertEqual(list_models(),{MODEL:"Sonnet"})
                else:
                    with self.assertRaises(InferenceUnresolved):list_models()
                sent=process.communicate.call_args.args[0].splitlines()
                self.assertEqual(json.loads(sent[-1])["params"]["name"],"antigravity_models")

    def test_bridge_timeout_cleans_owned_process_group_and_never_retries(self):
        with patch("rea_antigravity_adapter.subprocess.Popen") as launch, \
             patch("rea_antigravity_adapter.os.killpg") as kill:
            process=launch.return_value;process.pid=12345
            process.communicate.side_effect=[subprocess.TimeoutExpired("fixture-cli",1),("","")]
            with self.assertRaisesRegex(InferenceUnresolved,"timeout"):
                mcp_call(DEFAULT_BRIDGE,"antigravity_models",timeout=1)
            launch.assert_called_once()
            kill.assert_called_once()

    def test_validation_rejects_wrong_target_and_missing_consent(self):
        bad = adapter()
        with patch("rea_antigravity_adapter.list_models") as catalog:
            with self.assertRaises(ValueError):
                bad.complete([envelope()[0], {"role":"user","content":
                    json.dumps({"target_sha256":"b"*64,"goal":"x","role":"planner",
                                "instruction":"x","evidence":[]})}], SCHEMA_ONE)
            self.assertFalse(catalog.called)
        bad2=AntigravityMcpAdapter(MODEL,CloudConsent(TARGET,True,False,False))
        with self.assertRaises(ValueError):
            bad2.complete(envelope(), SCHEMA_ONE)

    def test_valid_response_and_requested_model_attribution(self):
        a=adapter()
        with patch("rea_antigravity_adapter.list_models", return_value={MODEL:"Sonnet"}), \
             patch("rea_antigravity_adapter.mcp_call", return_value=scripted_result()) as call:
            r=a.complete(envelope(),SCHEMA_ONE)
        self.assertEqual(r["value"], {"marker":"ANKARE_TEST_OK"})
        self.assertEqual(r["transport"]["transport"], MCP_TRANSPORT)
        self.assertIs(r["transport"]["actual_model_verified"], False)
        self.assertEqual(a.calls,1)
        self.assertEqual(call.call_count,1)
        args=call.call_args.args
        self.assertEqual(args[1],"antigravity_complete")
        self.assertEqual(args[2]["schema"],SCHEMA_ONE)

    def test_bad_schema_output_not_accepted(self):
        a=adapter()
        with patch("rea_antigravity_adapter.list_models",return_value={MODEL:"Sonnet"}), \
             patch("rea_antigravity_adapter.mcp_call",
                   return_value=scripted_result(structured_output={"marker":"WRONG"})):
            with self.assertRaises(ModelOutputError):a.complete(envelope(),SCHEMA_ONE)
        self.assertEqual(a.calls,1)

    def test_model_binding_mismatch_is_unknown_no_retry(self):
        a=adapter()
        with patch("rea_antigravity_adapter.list_models",return_value={MODEL:"Sonnet"}), \
             patch("rea_antigravity_adapter.mcp_call",
                   return_value=scripted_result(requested_model="some-other-model")) as call:
            with self.assertRaises(InferenceUnresolved):a.complete(envelope(),SCHEMA_ONE)
            with self.assertRaises(InferenceUnresolved):a.complete(envelope(),SCHEMA_ONE)
        self.assertEqual(call.call_count,1)
        self.assertEqual(a.calls,1)

    def test_remote_failure_is_unknown_no_fallback_retry(self):
        a=adapter()
        with patch("rea_antigravity_adapter.list_models",return_value={MODEL:"Sonnet"}), \
             patch("rea_antigravity_adapter.mcp_call",
                   side_effect=InferenceUnresolved("timeout",{"phase":"sent"})) as call:
            with self.assertRaises(InferenceUnresolved):a.complete(envelope(),SCHEMA_ONE)
            with self.assertRaises(InferenceUnresolved):a.complete(envelope(),SCHEMA_ONE)
        self.assertEqual(call.call_count,1)

    def test_unavailable_model_prevents_dispatch(self):
        a=adapter()
        with patch("rea_antigravity_adapter.list_models",return_value={"gemini-only":"X"}), \
             patch("rea_antigravity_adapter.mcp_call") as request:
            with self.assertRaises(InferenceNotSent):a.complete(envelope(),SCHEMA_ONE)
            self.assertFalse(request.called)
        self.assertEqual(a.calls,0)

    def test_bridge_mutation_prevents_dispatch(self):
        a=adapter()
        with patch("rea_antigravity_adapter.bridge_digest",return_value="0"*64), \
             patch("rea_antigravity_adapter.mcp_call") as request:
            with self.assertRaises(InferenceNotSent):a.prepare()
            request.assert_not_called()
        with tempfile.TemporaryDirectory() as root:
            file=Path(root)/"bridge.py"
            file.write_bytes(DEFAULT_BRIDGE.read_bytes())
            with self.assertRaisesRegex(RecoveryRequired,"Unreviewed"):
                AntigravityMcpAdapter(MODEL,CloudConsent(TARGET,True,False,True),
                                     bridge_path=file,expected_digest=bridge_digest(file))

    def test_tool_execution_not_exposed_by_adapter(self):
        with self.assertRaises(ValueError):
            adapter().complete(envelope(),SCHEMA_ONE,tools=[{"name":"shell"}])

    def test_policy_assigns_planner_analyst_critic_independently(self):
        models=["claude-opus-5-5-medium","claude-sonnet-5-5-medium","gemini-4-neon-medium"]
        entries={}
        for model in models:
            profile=enrich_profile(dict(provider="antigravity",base=None,model=model,
                                        context=16384,bridge_path=str(DEFAULT_BRIDGE.resolve()),
                                        bridge_sha256=bridge_digest(DEFAULT_BRIDGE)))
            from rea_operations import fingerprint
            entries[fingerprint(profile)]=profile
        keys=list(entries)
        roles={}
        for role in ROLES:
            ix=0 if role.startswith("critic") else 1 if role=="planner" else 2
            roles[role]={"profile":keys[ix],"mode":"manual","locked":True,
                         "reasoning":copy.deepcopy(LEGACY),"calls":2,
                         "full_intervention":False,"rule":"manual-pinned"}
        doc=dict(schema=SCHEMA,target_sha256=TARGET,roles=roles,profiles=entries,
                 authority=copy.deepcopy(AUTHORITY),
                 transfer=dict(allow_goal=True,allow_excerpts=False,allow_task_scope=True))
        self.assertEqual(validate_policy(doc),doc)
        # Role construction is local and must not launch a CLI subprocess.
        with patch("rea_antigravity_adapter.subprocess.Popen") as process:
            models_obj, _=make_roles(doc,TARGET)
            process.assert_not_called()
        self.assertEqual(models_obj.expected("planner").model,models[1])
        self.assertEqual(models_obj.expected("analyst").model,models[2])
        self.assertEqual(models_obj.expected("critic").model,models[0])
        doc["transfer"]["allow_task_scope"]=False
        with self.assertRaises(ValueError):validate_policy(doc)

    def test_operator_assigned_role_dispatches_without_exposing_direct_tool_calls(self):
        instance=adapter()
        with patch("rea_antigravity_adapter.list_models",return_value={MODEL:"Sonnet"}), \
             patch("rea_antigravity_adapter.mcp_call",return_value=scripted_result()) as request:
            self.assertEqual(instance.complete(envelope(),SCHEMA_ONE)["value"],{"marker":"ANKARE_TEST_OK"})
            request.assert_called_once()
        with self.assertRaises(ValueError):
            instance.complete(envelope(),SCHEMA_ONE,tools=[{"name":"shell"}])

    def test_scripted_completed_receipt_is_replayed_and_unknown_is_not_resent(self):
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import EvidenceStore
        from rea_quality_routing import MeteredAdapter, register_routing_operations
        from rea_run_coordinator import RunCoordinator

        for outcome in ("completed","unknown"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as temp:
                root=Path(temp);target=root/"benign";target.write_text("Harmless protocol fixture.")
                s=EvidenceStore(root/"state.sqlite")
                reg=OperationRegistry();register_routing_operations(reg)
                auth=Authority("fixture",{"local":{"operations":["routing.inference"],"privileges":["user"]}})
                config=dict(adapter=adapter().identity)
                args=(target,s,reg,auth)
                coord=RunCoordinator(*args,configuration=config,window_seconds=30,budgets={"model_calls":1,"tokens":33792})
                try:
                    pinned=coord.run_id
                    def meter(current):
                        return MeteredAdapter(adapter(),current,dict(id="planner",provider="antigravity",cost_per_call_micros=0),
                            pinned+"/planner",{},lambda *args:None)
                    with patch("rea_antigravity_adapter.list_models",return_value={MODEL:"Sonnet"}), \
                         patch("rea_antigravity_adapter.mcp_call",return_value=scripted_result(),
                               side_effect=InferenceUnresolved("Scripted lost response") if outcome=="unknown" else None) as cli:
                        if outcome=="completed":entry=meter(coord).complete(envelope(),SCHEMA_ONE)
                        else:
                            with self.assertRaises(InferenceUnresolved):meter(coord).complete(envelope(),SCHEMA_ONE)
                        coord.close(completed=outcome=="completed")
                        state=coord.journal.run(pinned)
                        before=s.read(pinned,state["target"])
                        coord=RunCoordinator(*args,configuration=config,window_seconds=30,run_id=pinned)
                        if outcome=="completed":
                            self.assertEqual(meter(coord).complete(envelope(),SCHEMA_ONE),entry)
                            self.assertEqual(s.read(pinned,state["target"]),before)
                        else:
                            with self.assertRaises(RecoveryRequired):meter(coord).complete(envelope(),SCHEMA_ONE)
                        self.assertEqual(cli.call_count,1)
                        self.assertEqual(coord.journal.run(pinned)["consumed"]["model_calls"],1)
                finally:
                    coord.close();s.close()

    def test_qt_catalogue_allows_explicit_role_assignment(self):
        import time
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication
        from rea_antigravity_accounts import AntigravityAccountStore
        from rehkc_role_panel import RolePanel
        self.qt_app=app=QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as acct_tmp:
            acct_store=AntigravityAccountStore(Path(acct_tmp))
            acct_store.add_account("Normal Test", "normal-test@example.test", kind="normal", select=True)
            panel=RolePanel(
                lambda:("lmstudio","http://127.0.0.1:1234","local-fixture"),
                antigravity_account_store=acct_store,
            )
            self.addCleanup(panel.close)
            panel.show();app.processEvents()
            local=enrich_profile(dict(provider="lmstudio",base="http://127.0.0.1:1234",model="local-fixture",
                context=16384,runtime=dict(id="local-fixture",config=dict(context_length=16384))))
            panel.set_catalog([dict(id="local",profile=local,label="fixture")])
            with patch("rea_antigravity_adapter.list_models",return_value={MODEL:"Sonnet"}) as catalog:
                panel.antigravity_button.click()
                deadline=time.monotonic()+3
                while "Antigravity MCP karar modeli seçilebilir" not in panel.notice.text():
                    if time.monotonic()>deadline:self.fail(panel.notice.text())
                    QTest.qWait(20)
                panel.worker.wait(1000)
                catalog.assert_called_once()
            self.assertIn("Antigravity MCP karar modeli seçilebilir",panel.notice.text())
            self.assertEqual(len(panel.catalog),2)
            row=panel.rows["planner"];row["mode"].setCurrentIndex(1)
            row["provider"].setCurrentIndex(row["provider"].findData("antigravity"))
            row["pin"].setChecked(True)
            self.assertEqual(row["model"].currentText(),MODEL)
            panel.goal_grant.setChecked(True)
            panel.scope_grant.setChecked(True)
            assigned=panel.document(TARGET)
            p_prof=assigned["profiles"][assigned["roles"]["planner"]["profile"]]
            self.assertEqual(p_prof["provider"],"antigravity")
            self.assertIn("expected_account",p_prof)
            before=copy.deepcopy(panel.catalog)
            panel.set_locked(True);panel._antigravity_result([],"late")
            self.assertEqual(panel.catalog,before)
            self.assertFalse(panel.antigravity_button.isEnabled())
            self.assertFalse(panel.antigravity_account_combo.isEnabled())
            self.assertIsNotNone(panel.windowHandle())
            print("QT_PLATFORM="+app.platformName(),flush=True)

    def test_inflight_cancellation_kills_process_group_and_marks_unresolved_without_retry(self):
        import signal
        import threading
        import time
        from rea_orchestrator import AnalysisStopped

        stop = threading.Event()
        killed = threading.Event()
        events = []
        a = adapter()

        def _check():
            if stop.is_set():
                raise AnalysisStopped("Analysis cancelled")

        def _blocking_communicate(data, timeout=None):
            killed.wait(timeout=min(timeout or 10.0, 5.0))
            return ("", "")

        def _on_killpg(pid, sig):
            self.assertEqual(pid, 43210)
            self.assertEqual(sig, signal.SIGKILL)
            killed.set()

        def _observe(ev):
            events.append(ev)
            if ev.get("phase") == "mcp_dispatch_started":
                threading.Timer(0.06, stop.set).start()

        with patch("rea_antigravity_adapter.list_models", return_value={MODEL: "Sonnet"}), \
             patch("rea_antigravity_adapter.subprocess.Popen") as launch, \
             patch("rea_antigravity_adapter.os.killpg", side_effect=_on_killpg) as kill:
            proc = launch.return_value
            proc.pid = 43210
            proc.returncode = -9
            proc.communicate.side_effect = _blocking_communicate
            t0 = time.monotonic()
            with a.observing(_observe):
                with self.assertRaises(InferenceUnresolved) as cm:
                    a.complete(envelope(), SCHEMA_ONE, check=_check, timeout=60)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.2)
            self.assertEqual(launch.call_count, 1)
            self.assertEqual(kill.call_count, 1)
            self.assertEqual(cm.exception.provenance.get("interrupted_by"), "AnalysisStopped")
            self.assertEqual(cm.exception.provenance.get("reason"), "Analysis cancelled")
            self.assertIsNotNone(a.unresolved)
            self.assertIn("mcp_dispatch_unresolved", [e.get("phase") for e in events])
            # Blind retry on the same adapter is refused without launching any new subprocess.
            stop.clear()
            with self.assertRaises(InferenceUnresolved):
                a.complete(envelope(), SCHEMA_ONE, check=_check, timeout=60)
            self.assertEqual(launch.call_count, 1)

    def test_readonly_catalog_cancellation_kills_process_group_without_false_unresolved(self):
        import threading
        import time
        from rea_orchestrator import AnalysisStopped

        stop = threading.Event()
        killed = threading.Event()
        a = adapter()

        def _check():
            if stop.is_set():
                raise AnalysisStopped("Analysis cancelled")

        def _blocking_communicate(data, timeout=None):
            threading.Timer(0.06, stop.set).start()
            killed.wait(timeout=min(timeout or 10.0, 5.0))
            return ("", "")

        with patch("rea_antigravity_adapter.subprocess.Popen") as launch, \
             patch("rea_antigravity_adapter.os.killpg", side_effect=lambda pid, sig: killed.set()) as kill:
            proc = launch.return_value
            proc.pid = 54321
            proc.returncode = -9
            proc.communicate.side_effect = _blocking_communicate
            t0 = time.monotonic()
            with self.assertRaisesRegex(AnalysisStopped, "Analysis cancelled"):
                a.complete(envelope(), SCHEMA_ONE, check=_check, timeout=60)
            self.assertLess(time.monotonic() - t0, 1.2)
            self.assertEqual(kill.call_count, 1)
            self.assertEqual(a.calls, 0)
            self.assertIsNone(a.unresolved)

    def test_deadline_expiry_preserves_unknown_durable_state_and_deadline_reason_across_resume(self):
        import threading
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import MeteredAdapter, register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "benign"
            target.write_text("Harmless deadline regression fixture.")
            store = EvidenceStore(root / "state.sqlite")
            reg = OperationRegistry()
            register_routing_operations(reg)
            auth = Authority("fixture", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            config = dict(adapter=adapter().identity)
            args = (target, store, reg, auth)
            killed = threading.Event()

            def _blocking_communicate(data, timeout=None):
                killed.wait(timeout=3.0)
                return ("", "")

            coord = RunCoordinator(
                *args, configuration=config, window_seconds=0.25,
                budgets={"model_calls": 1, "tokens": 33792},
            )
            try:
                pinned = coord.run_id

                def meter(current):
                    return MeteredAdapter(
                        adapter(), current,
                        dict(id="planner", provider="antigravity", cost_per_call_micros=0),
                        pinned + "/planner", {}, lambda *m_args: None,
                    )

                with patch("rea_antigravity_adapter.list_models", return_value={MODEL: "Sonnet"}), \
                     patch("rea_antigravity_adapter.subprocess.Popen") as launch, \
                     patch("rea_antigravity_adapter.os.killpg", side_effect=lambda pid, sig: killed.set()) as kill:
                    proc = launch.return_value
                    proc.pid = 65432
                    proc.returncode = -9
                    proc.communicate.side_effect = _blocking_communicate
                    with self.assertRaises(InferenceUnresolved) as cm:
                        meter(coord).complete(envelope(), SCHEMA_ONE)
                    self.assertEqual(launch.call_count, 1)
                    self.assertGreaterEqual(kill.call_count, 1)
                    self.assertEqual(cm.exception.provenance.get("reason"), "Orchestration deadline expired")
                    # Even after _heartbeat sets master.stop on deadline expiry, check() reports deadline expiry.
                    coord.master.stop.set()
                    with self.assertRaisesRegex(AnalysisStopped, "Orchestration deadline expired"):
                        coord.master.check()
                    tasks = coord.journal.tasks(pinned)
                    routing_keys = [k for k in tasks if k.startswith("routing-call/")]
                    self.assertEqual(len(routing_keys), 1)
                    self.assertEqual(tasks[routing_keys[0]]["state"], "unknown")
                    ev_rows = store.read(pinned, coord.master.digest)
                    phases = [
                        e["payload"].get("phase")
                        for e in ev_rows if e["kind"] == "model_provider_event"
                    ]
                    self.assertIn("mcp_dispatch_started", phases)
                    self.assertIn("mcp_dispatch_unresolved", phases)
                    stops = [e["payload"] for e in ev_rows if e["kind"] == "model_provider_stop"]
                    self.assertTrue(any(s.get("reason") == "InferenceUnresolved" for s in stops))
                    coord.close(completed=False, reason=str(cm.exception))
                    self.assertEqual(coord.journal.run(pinned)["state"], "approval_required")

                    # Resume must refuse blind redispatch and never launch a second CLI process.
                    coord = RunCoordinator(*args, configuration=config, window_seconds=30, run_id=pinned)
                    with self.assertRaises(RecoveryRequired):
                        meter(coord).complete(envelope(), SCHEMA_ONE)
                    self.assertEqual(launch.call_count, 1)
                    self.assertEqual(
                        coord.journal.tasks(pinned)[routing_keys[0]]["state"],
                        "approval_required",
                    )
            finally:
                coord.close()
                store.close()

    @staticmethod
    def _pid_alive_non_zombie(pid):
        import os
        if not pid or pid <= 1:
            return False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        stat_p = Path(f"/proc/{pid}/stat")
        if stat_p.exists():
            try:
                state = stat_p.read_text().rsplit(")", 1)[1].split()[0]
                if state == "Z":
                    return False
            except OSError:
                pass
        return True

    @staticmethod
    def _cleanup_owned_pids(pids):
        import os
        import signal
        me = os.getpid()
        for pid in pids:
            if isinstance(pid, int) and pid > 1 and pid != me:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

    @staticmethod
    def _write_bridge_script(root: Path, name: str, code: str) -> Path:
        p = root / name
        p.write_text("#!/usr/bin/env python3\n" + code)
        p.chmod(0o755)
        return p

    def test_real_make_roles_prepare_propagates_cancel_and_deadline_without_unknown_state(self):
        """AGCD-F01: Real make_roles.prepare() -> MeteredAdapter -> AntigravityMcpAdapter.prepare()."""
        import hashlib
        import threading
        import time
        import rea_antigravity_adapter as ag
        from rea_inference import ProviderRejected
        from rea_operations import Authority, OperationRegistry, fingerprint
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target_file = root / "benign_target.bin"
            target_file.write_bytes(b"benign-f01-fixture")
            target_sha = hashlib.sha256(target_file.read_bytes()).hexdigest()

            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=bridge_digest(DEFAULT_BRIDGE),
            ))
            pid_key = fingerprint(prof)
            pol_doc = validate_policy({
                "schema": SCHEMA,
                "target_sha256": target_sha,
                "roles": {
                    r: {"profile": pid_key, "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 2,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {pid_key: prof},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, target_sha)

            pid_file = root / "f01_pids.json"
            slow_catalog_bridge = self._write_bridge_script(root, "f01_slow_catalog.py", f"""
import json, os, subprocess, sys, time
from pathlib import Path
sub = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(4.0)"])
Path({str(pid_file)!r}).write_text(json.dumps({{"bridge": os.getpid(), "child": sub.pid}}))
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        time.sleep(3.0)
""")
            msg_env = [
                {"role": "system", "content": "Return structured decision."},
                {"role": "user", "content": json.dumps({
                    "target_sha256": target_sha, "goal": "F01 test", "role": "planner",
                    "instruction": "Return ANKARE_TEST_OK", "evidence": [],
                })},
            ]

            # 1) Deadline expiry during real make_roles.prepare() kills bridge+child quickly without unknown state
            store = EvidenceStore(root / "f01_deadline.sqlite")
            reg = OperationRegistry()
            register_routing_operations(reg)
            auth = Authority("f01", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            roles_obj, real_prepare = make_roles(pol_doc, target_sha)
            coord = RunCoordinator(
                target_file, store, reg, auth,
                configuration={"role_models": roles_obj.identity, "role_policy": pol_doc},
                window_seconds=0.22, budgets={"model_calls": 4, "tokens": 131072},
            )
            roles_obj.bind(coord, real_prepare)
            pids = {}
            try:
                t0 = time.monotonic()
                with patch.object(ag, "trusted_bridge", return_value=slow_catalog_bridge), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    with self.assertRaisesRegex(AnalysisStopped, "Orchestration deadline expired"):
                        roles_obj.complete(msg_env, SCHEMA_ONE)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0)
                if pid_file.exists():
                    pids = json.loads(pid_file.read_text())
                time.sleep(0.05)
                self.assertFalse(self._pid_alive_non_zombie(pids.get("bridge")))
                self.assertFalse(self._pid_alive_non_zombie(pids.get("child")))
                planner_ad = roles_obj.expected("planner")
                self.assertEqual(planner_ad.calls, 0)
                self.assertIsNone(planner_ad.unresolved)
                self.assertEqual(coord.journal.tasks(coord.run_id), {})
            finally:
                self._cleanup_owned_pids(pids.values())
                coord.close()
                store.close()

            # 2) Read-only catalog crash/exit-1 during prepare() raises InferenceNotSent (NEVER InferenceUnresolved)
            exit1_bridge = self._write_bridge_script(root, "f01_exit1.py", "import sys; sys.exit(1)\n")
            ad_fail = AntigravityMcpAdapter(MODEL, CloudConsent(target_sha, True, False, True))
            with patch.object(ag, "trusted_bridge", return_value=exit1_bridge), \
                 patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                with self.assertRaises(InferenceNotSent):
                    ad_fail.prepare()
            self.assertIsNone(ad_fail.unresolved)

            # 3) Typed 401 auth rejection during read-only catalog prepare() still raises ProviderRejected
            auth_err = json.dumps({
                "schema": "ankare.antigravity-terminal-error/1",
                "category": "provider_rejected",
                "http_status": 401,
                "error_code": "unauthorized",
                "terminal_event": "error",
                "source": "official_cli_terminal_exit",
                "requested_model": None,
            })
            auth_bridge = self._write_bridge_script(root, "f01_auth401.py", f"""
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":{auth_err!r}}}],"isError":True}}}}) + "\\n")
        sys.stdout.flush()
""")
            with patch.object(ag, "trusted_bridge", return_value=auth_bridge), \
                 patch.object(ag, "_is_typed_terminal_bridge", return_value=True), \
                 patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                with self.assertRaises(ProviderRejected) as rej_cm:
                    ad_fail.prepare()
            self.assertEqual(rej_cm.exception.provenance.get("http_status"), 401)
            self.assertIsNone(ad_fail.unresolved)

    def test_pre_dispatch_stop_never_spawns_subprocess_or_creates_unknown_journal_record(self):
        """AGCD-F03: Pre-cancelled calls never spawn a bridge process or poison durable_tasks."""
        import hashlib
        import threading
        import rea_antigravity_adapter as ag
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import MeteredAdapter, register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "spawned.marker"
            bridge = self._write_bridge_script(root, "f03_marker.py", f"""
from pathlib import Path
Path({str(marker)!r}).write_text("SPAWNED")
""")
            def pre_cancelled():
                raise AnalysisStopped("Analysis cancelled")

            # 1) Direct mcp_call('antigravity_complete') with pre-cancelled check
            with patch.object(ag, "trusted_bridge", return_value=bridge):
                with self.assertRaisesRegex(AnalysisStopped, "Analysis cancelled"):
                    mcp_call(bridge, "antigravity_complete", {"model": MODEL, "role": "planner", "input": "x"}, check=pre_cancelled)
            self.assertFalse(marker.exists())

            # 2) Cancel triggered inside observer on mcp_dispatch_started (simulating ctx.publish check failure)
            a_obs = adapter()
            def stop_on_started(ev):
                if ev.get("phase") == "mcp_dispatch_started":
                    raise AnalysisStopped("Cancelled at dispatch_started")
            with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}), \
                 patch.object(ag, "trusted_bridge", return_value=bridge), \
                 a_obs.observing(stop_on_started):
                with self.assertRaisesRegex(AnalysisStopped, "Cancelled at dispatch_started"):
                    a_obs.complete(envelope(), SCHEMA_ONE)
            self.assertFalse(marker.exists())
            self.assertEqual(a_obs.calls, 0)
            self.assertIsNone(a_obs.unresolved)

            # 3) MeteredAdapter with pre-cancelled check leaves zero durable_tasks rows and permits clean later run
            target_file = root / "target_f03.bin"
            target_file.write_bytes(b"benign-f03")
            target_sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            store = EvidenceStore(root / "f03.sqlite")
            reg = OperationRegistry()
            register_routing_operations(reg)
            auth = Authority("f03", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            a_m = AntigravityMcpAdapter(MODEL, CloudConsent(target_sha, True, False, True))
            coord = RunCoordinator(
                target_file, store, reg, auth,
                configuration={"adapter": a_m.identity},
                window_seconds=30, budgets={"model_calls": 2, "tokens": 65536},
            )
            try:
                meter = MeteredAdapter(
                    a_m, coord, dict(id="planner", provider="antigravity", cost_per_call_micros=0),
                    coord.run_id + "/planner", {}, lambda *_a: None,
                )
                env_m = [
                    {"role": "system", "content": "Return structured decision."},
                    {"role": "user", "content": json.dumps({
                        "target_sha256": target_sha, "goal": "F03", "role": "planner",
                        "instruction": "Return ANKARE_TEST_OK", "evidence": [],
                    })},
                ]
                stop_ev = threading.Event()
                stop_ev.set()
                def gate_check():
                    if stop_ev.is_set():
                        raise AnalysisStopped("Pre-cancelled before dispatch")
                with patch.object(ag, "trusted_bridge", return_value=bridge):
                    with self.assertRaisesRegex(AnalysisStopped, "Pre-cancelled before dispatch"):
                        meter.complete(env_m, SCHEMA_ONE, check=gate_check)
                self.assertFalse(marker.exists())
                self.assertEqual(a_m.calls, 0)
                self.assertIsNone(a_m.unresolved)
                self.assertEqual(coord.journal.tasks(coord.run_id), {})
            finally:
                coord.close()
                store.close()

    def test_detached_grandchild_pipe_holder_does_not_block_inflight_cancel_or_exit(self):
        """AGCD-F02: Detached setsid grandchild holding stdout/stderr open cannot hang mcp_call."""
        import threading
        import time
        import rea_antigravity_adapter as ag
        from rea_orchestrator import AnalysisStopped

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # Case A: Cancel at 0.15s while detached grandchild holds stdout/stderr for 3.5s
            pid_file_cancel = root / "f02_cancel_pids.json"
            bridge_cancel = self._write_bridge_script(root, "f02_cancel.py", f"""
import json, os, subprocess, sys, time
from pathlib import Path
gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3.5)"], start_new_session=True)
Path({str(pid_file_cancel)!r}).write_text(json.dumps({{"bridge": os.getpid(), "grandchild": gc.pid}}))
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        time.sleep(3.5)
""")
            stop = threading.Event()
            threading.Timer(0.15, stop.set).start()
            def check_cancel():
                if stop.is_set():
                    raise AnalysisStopped("Analysis cancelled")
            pids_c = {}
            try:
                t0 = time.monotonic()
                with patch.object(ag, "trusted_bridge", return_value=bridge_cancel):
                    with self.assertRaises(InferenceUnresolved) as cm:
                        mcp_call(bridge_cancel, "antigravity_complete",
                                 {"model": MODEL, "role": "planner", "input": "x"},
                                 timeout=15, check=check_cancel)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0)
                self.assertEqual(cm.exception.provenance.get("interrupted_by"), "AnalysisStopped")
                if pid_file_cancel.exists():
                    pids_c = json.loads(pid_file_cancel.read_text())
                self.assertFalse(self._pid_alive_non_zombie(pids_c.get("bridge")))
            finally:
                self._cleanup_owned_pids(pids_c.values())

            # Case B: Normal bridge exit with valid reply while detached grandchild holds stdout/stderr for 3.5s
            pid_file_exit = root / "f02_exit_pids.json"
            reply_payload = json.dumps({"models": {MODEL: "Sonnet"}})
            bridge_exit = self._write_bridge_script(root, "f02_exit.py", f"""
import json, os, subprocess, sys
from pathlib import Path
gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(3.5)"], start_new_session=True)
Path({str(pid_file_exit)!r}).write_text(json.dumps({{"bridge": os.getpid(), "grandchild": gc.pid}}))
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":{reply_payload!r}}}],"isError":False}}}}) + "\\n")
        sys.stdout.flush()
        sys.exit(0)
""")
            pids_e = {}
            try:
                t0 = time.monotonic()
                with patch.object(ag, "trusted_bridge", return_value=bridge_exit):
                    decoded = mcp_call(bridge_exit, "antigravity_models", timeout=10)
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertEqual(decoded["models"][MODEL], "Sonnet")
                if pid_file_exit.exists():
                    pids_e = json.loads(pid_file_exit.read_text())
                self.assertFalse(self._pid_alive_non_zombie(pids_e.get("bridge")))
            finally:
                self._cleanup_owned_pids(pids_e.values())

    def test_stdout_and_stderr_backpressure_drained_bounded_without_deadlock(self):
        """AGCD-F02: Heavy stderr/stdout output (> OS pipe buffer) never deadlocks mcp_call."""
        import time
        import rea_antigravity_adapter as ag

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # 1) 256 KiB of stderr written BEFORE reading stdin -> must drain and succeed cleanly
            ok_payload = json.dumps({"models": {MODEL: "Sonnet"}})
            stderr_bridge = self._write_bridge_script(root, "f02_stderr_flood.py", f"""
import json, sys
sys.stderr.write("E" * (256 * 1024) + "\\n")
sys.stderr.flush()
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        sys.stderr.write("F" * (128 * 1024) + "\\n")
        sys.stderr.flush()
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":{ok_payload!r}}}],"isError":False}}}}) + "\\n")
        sys.stdout.flush()
        sys.exit(0)
""")
            t0 = time.monotonic()
            with patch.object(ag, "trusted_bridge", return_value=stderr_bridge):
                res = mcp_call(stderr_bridge, "antigravity_models", timeout=10)
            self.assertLess(time.monotonic() - t0, 3.0)
            self.assertEqual(res["models"][MODEL], "Sonnet")

            # 2) Oversized stdout (> 256 KiB) + stderr flood -> drained without deadlock and rejected
            oversized_bridge = self._write_bridge_script(root, "f02_stdout_flood.py", """
import sys
sys.stderr.write("S" * (128 * 1024))
sys.stderr.flush()
sys.stdout.write("O" * (512 * 1024) + "\\n")
sys.stdout.flush()
""")
            t0 = time.monotonic()
            with patch.object(ag, "trusted_bridge", return_value=oversized_bridge):
                with self.assertRaisesRegex(InferenceUnresolved, "Malformed Antigravity MCP reply"):
                    mcp_call(oversized_bridge, "antigravity_complete",
                             {"model": MODEL, "role": "planner", "input": "x"}, timeout=10)
            self.assertLess(time.monotonic() - t0, 3.0)

    def test_wall_deadline_budget_exhausted_preserves_stop_evidence_and_blocks_duplicate_resume(self):
        """AGCD-F05: BudgetExhausted (wall_deadline) records stop evidence in MeteredAdapter & LlmAnalysis."""
        import hashlib
        import sys
        import time
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_llm_orchestration import LlmAnalysis
        from rea_orchestrator import EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target_file = root / "target_f05.bin"
            target_file.write_bytes(b"benign-f05-target")
            target_sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            pid_file = root / "f05_pid.json"
            hang_bridge = self._write_bridge_script(root, "f05_hang.py", f"""
import json, os, sys, time
from pathlib import Path
Path({str(pid_file)!r}).write_text(json.dumps({{"bridge": os.getpid()}}))
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        time.sleep(3.5)
""")
            store = EvidenceStore(root / "f05.sqlite")
            a_f05 = AntigravityMcpAdapter(MODEL, CloudConsent(target_sha, True, False, True))
            reg = registry_for(model=a_f05)
            register_routing_operations(reg)
            cfg = configuration_for(model=a_f05, goal="F05 wall deadline")
            coord = RunCoordinator(
                target_file, store, reg, local_authority(reg),
                configuration=cfg, window_seconds=30, wall_seconds=2,
                budgets={"model_calls": 4, "tokens": 131072},
            )
            pinned_run = coord.run_id
            ev_seed = coord.once("seed", lambda: coord.master.record("operator", "header_observation", {"ok": True}))
            # Expire wall_deadline in 0.20s while window_seconds (30s) remains open -> raises BudgetExhausted
            coord.wall_deadline = time.time() + 0.20
            pids = {}
            try:
                t0 = time.monotonic()
                with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}), \
                     patch.object(ag, "trusted_bridge", return_value=hang_bridge):
                    loop = LlmAnalysis(coord.master, a_f05, None, "F05 wall deadline")
                    with self.assertRaises(InferenceUnresolved) as cm:
                        loop.decide("planner", "Return no actions", allowed_actions=[], required_refs=(ev_seed,))
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertEqual(cm.exception.provenance.get("interrupted_by"), "BudgetExhausted")
                if pid_file.exists():
                    pids = json.loads(pid_file.read_text())
                self.assertFalse(self._pid_alive_non_zombie(pids.get("bridge")))

                rows = store.read(pinned_run, coord.master.digest)
                phases = [r["payload"].get("phase") for r in rows if r["kind"] == "model_provider_event"]
                self.assertIn("mcp_dispatch_started", phases)
                self.assertIn("mcp_dispatch_unresolved", phases)
                stops = [r["payload"] for r in rows if r["kind"] == "model_provider_stop"]
                self.assertEqual(len(stops), 1)
                self.assertEqual(stops[0]["reason"], "InferenceUnresolved")
                self.assertEqual(stops[0]["provenance"].get("interrupted_by"), "BudgetExhausted")
            finally:
                self._cleanup_owned_pids(pids.values())
                coord.close()
                store.close()

            # Direct pre-dispatch BudgetExhausted in LlmAnalysis.decide also records model_provider_stop
            store2 = EvidenceStore(root / "f05_direct.sqlite")
            a2 = AntigravityMcpAdapter(MODEL, CloudConsent(target_sha, True, False, True))
            reg2 = registry_for(model=a2)
            cfg2 = configuration_for(model=a2, goal="F05 direct budget")
            coord2 = RunCoordinator(
                target_file, store2, reg2, local_authority(reg2),
                configuration=cfg2, window_seconds=30, wall_seconds=30,
                budgets={"model_calls": 4, "tokens": 131072},
            )
            try:
                def raise_budget(*_a, **_kw):
                    raise BudgetExhausted("Synthetic wall/call budget exhausted")
                loop2 = LlmAnalysis(coord2.master, a2, None, "F05 direct budget")
                with patch.object(a2, "complete", side_effect=raise_budget):
                    with self.assertRaises(BudgetExhausted):
                        loop2.decide("planner", "Return no actions", allowed_actions=[])
                stops2 = [r["payload"] for r in store2.read(coord2.run_id, coord2.master.digest, "model_provider_stop")]
                self.assertEqual(len(stops2), 1)
                self.assertEqual(stops2[0]["reason"], "BudgetExhausted")
                self.assertIn("Synthetic wall/call budget exhausted", stops2[0].get("detail", ""))
            finally:
                coord2.close()
                store2.close()

    def test_provider_rejection_vs_inference_unknown_and_windows_tree_kill_unit_contract(self):
        """AGCD-F04 & rejection vs unknown: real subprocess 429/401 vs crash, plus mocked Windows unit check (not live Windows)."""
        import subprocess as sp_mod
        import rea_antigravity_adapter as ag
        from rea_inference import ProviderRejected
        from rea_role_models import classify_fallback_eligibility

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # 1) Real subprocess returning typed 429 vs generic crash -> ProviderRejected vs InferenceUnresolved
            quota_env = json.dumps({
                "schema": "ankare.antigravity-terminal-error/1",
                "category": "provider_rejected",
                "http_status": 429,
                "error_code": "resource_exhausted",
                "terminal_event": "error",
                "source": "official_cli_terminal_exit",
                "requested_model": MODEL,
            })
            quota_bridge = self._write_bridge_script(root, "f04_quota.py", f"""
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":{quota_env!r}}}],"isError":True}}}}) + "\\n")
        sys.stdout.flush()
""")
            crash_bridge = self._write_bridge_script(root, "f04_crash.py", "import sys; sys.exit(2)\n")

            a_rej = adapter()
            with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}), \
                 patch.object(ag, "trusted_bridge", return_value=quota_bridge), \
                 patch.object(ag, "_is_typed_terminal_bridge", return_value=True):
                with self.assertRaises(ProviderRejected) as rej_cm:
                    a_rej.complete(envelope(), SCHEMA_ONE)
            self.assertIsNone(a_rej.unresolved)
            self.assertEqual(classify_fallback_eligibility(rej_cm.exception), (True, "quota_exhausted"))

            a_unk = adapter()
            with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}), \
                 patch.object(ag, "trusted_bridge", return_value=crash_bridge):
                with self.assertRaises(InferenceUnresolved) as unk_cm:
                    a_unk.complete(envelope(), SCHEMA_ONE)
            self.assertIsNotNone(a_unk.unresolved)
            self.assertEqual(classify_fallback_eligibility(unk_cm.exception), (False, "ambiguous_unresolved"))

            # 2) Mocked Windows unit contract ONLY (live Windows verification remains separate/BLOCKED on Linux host)
            class _FakeWinProc:
                pid = 98765
                def __init__(self):
                    self.killed = False
                def poll(self):
                    return None if not self.killed else 1
                def kill(self):
                    self.killed = True

            fake_win = _FakeWinProc()
            with patch.object(ag.os, "name", "nt"), \
                 patch.object(ag.subprocess, "run") as win_run:
                ag._kill_process_group(fake_win)
            win_run.assert_called_once()
            self.assertEqual(win_run.call_args.args[0], ["taskkill.exe", "/PID", "98765", "/T", "/F"])
            self.assertTrue(fake_win.killed)

            with patch.object(ag.os, "name", "nt"), \
                 patch.object(ag, "trusted_bridge", return_value=DEFAULT_BRIDGE), \
                 patch.object(ag, "_is_typed_terminal_bridge", return_value=True), \
                 patch.object(ag.subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200, create=True), \
                 patch.object(ag.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                 patch.object(ag.subprocess, "Popen") as win_popen:
                mock_p = win_popen.return_value
                mock_p.returncode = 0
                init_msg = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
                    "protocolVersion": "2025-06-18", "serverInfo": {"name": "ankare-antigravity-bridge"},
                }})
                ans_msg = json.dumps({"jsonrpc": "2.0", "id": 2, "result": {
                    "content": [{"type": "text", "text": json.dumps({"models": {MODEL: "Sonnet"}})}],
                    "isError": False,
                }})
                mock_p.communicate.return_value = (init_msg + "\n" + ans_msg + "\n", "")
                out_models = mcp_call(DEFAULT_BRIDGE, "antigravity_models")
                self.assertEqual(out_models["models"][MODEL], "Sonnet")
                self.assertEqual(win_popen.call_args.kwargs.get("creationflags"), 0x00000200 | 0x08000000)
                self.assertFalse(win_popen.call_args.kwargs.get("start_new_session"))

    def test_r3_single_prepare_on_success_and_catalog_failure_with_make_roles(self):
        """AGCD-F01 R3 (Attack-1 & Attack-3): production make_roles + MeteredAdapter spawns antigravity_models ONCE."""
        import hashlib
        import rea_antigravity_adapter as ag
        from rea_operations import Authority, OperationRegistry, fingerprint
        from rea_orchestrator import EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory(prefix="agcd-r3-t1-") as temp:
            root = Path(temp)
            target_file = root / "t1.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r3-t1\0")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            pid_key = fingerprint(prof)
            pol = validate_policy({
                "schema": SCHEMA, "target_sha256": sha,
                "roles": {
                    r: {"profile": pid_key, "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 2,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {pid_key: prof},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)
            env = [
                {"role": "system", "content": "Return structured decision."},
                {"role": "user", "content": json.dumps({
                    "target_sha256": sha, "goal": "R3 single prepare", "role": "planner",
                    "instruction": "Return marker", "evidence": [],
                })},
            ]

            # 1) Success path: exactly 1 antigravity_models + 1 antigravity_complete
            log_ok = root / "ok.log"
            br_ok = self._write_bridge_script(root, "br_ok.py", f"""
import json, sys
from pathlib import Path
log = Path({str(log_ok)!r})
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        name = req["params"]["name"]
        with log.open("a") as f: f.write(name + "\\n")
        if name == "antigravity_models":
            sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":json.dumps({{"models":{{{MODEL!r}:"Sonnet"}}}})}}],"isError":False}}}}) + "\\n")
        else:
            sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":json.dumps({{"requested_model":{MODEL!r},"role":"planner","structured_output":{{"marker":"ANKARE_TEST_OK"}},"usage":{{"total_tokens":12}}}})}}],"isError":False}}}}) + "\\n")
        sys.stdout.flush()
""")
            s1 = EvidenceStore(root / "ok.sqlite")
            reg1 = OperationRegistry()
            register_routing_operations(reg1)
            auth1 = Authority("r3", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            roles1, prep1 = make_roles(pol, sha)
            c1 = RunCoordinator(target_file, s1, reg1, auth1,
                                configuration={"role_models": roles1.identity, "role_policy": pol},
                                window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
            try:
                roles1.bind(c1, prep1)
                with patch.object(ag, "trusted_bridge", return_value=br_ok), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    res = roles1.complete(env, SCHEMA_ONE)
                self.assertEqual(res["value"], {"marker": "ANKARE_TEST_OK"})
                lines_ok = log_ok.read_text().splitlines()
                self.assertEqual(lines_ok, ["antigravity_models", "antigravity_complete"])
                ev_phases = [e["payload"].get("phase") for e in s1.read(c1.run_id, c1.master.digest, "model_provider_event")]
                self.assertIn("prepare_catalog_confirmed", ev_phases)
                self.assertIn("mcp_dispatch_started", ev_phases)
                self.assertIn("mcp_dispatch_completed", ev_phases)
                c1.close(completed=True)
                self.assertEqual(c1.journal.run(c1.run_id)["state"], "completed")
            finally:
                c1.close()
                s1.close()

            # 2) Catalog failure (exit 1): InferenceNotSent with exactly 1 antigravity_models spawn (not 2!)
            log_fail = root / "fail.log"
            br_fail = self._write_bridge_script(root, "br_fail.py", f"""
import sys
from pathlib import Path
with Path({str(log_fail)!r}).open("a") as f: f.write("spawn\\n")
sys.exit(1)
""")
            s2 = EvidenceStore(root / "fail.sqlite")
            roles2, prep2 = make_roles(pol, sha)
            c2 = RunCoordinator(target_file, s2, reg1, auth1,
                                configuration={"role_models": roles2.identity, "role_policy": pol},
                                window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
            try:
                roles2.bind(c2, prep2)
                with patch.object(ag, "trusted_bridge", return_value=br_fail), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    with self.assertRaises(InferenceNotSent):
                        roles2.complete(env, SCHEMA_ONE)
                self.assertEqual(len(log_fail.read_text().splitlines()), 1)
                self.assertIsNone(roles2.expected("planner").unresolved)
            finally:
                c2.close()
                s2.close()

    def test_r3_pre_dispatch_cancel_and_wall_deadline_revert_routing_v1_and_allow_clean_resume(self):
        """AGCD-F01/F03 R3 (Attack-2 & Attack-5): post-claim/pre-Popen cancel or wall_deadline reverts task & refunds budget."""
        import hashlib
        import sys
        import time
        import rea_antigravity_adapter as ag
        from rea_operations import Authority, OperationRegistry, fingerprint
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted

        with tempfile.TemporaryDirectory(prefix="agcd-r3-t2-") as temp:
            root = Path(temp)
            target_file = root / "t2.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r3-t2\0")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            pid_key = fingerprint(prof)
            pol = validate_policy({
                "schema": SCHEMA, "target_sha256": sha,
                "roles": {
                    r: {"profile": pid_key, "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 2,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {pid_key: prof},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)
            env = [
                {"role": "system", "content": "Return structured decision."},
                {"role": "user", "content": json.dumps({
                    "target_sha256": sha, "goal": "R3 pre-dispatch", "role": "planner",
                    "instruction": "Return marker", "evidence": [],
                })},
            ]
            reg = OperationRegistry()
            register_routing_operations(reg)
            auth = Authority("r3", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})

            for case_name in ("wall_deadline_post_claim", "cancel_on_prepare_event", "cancel_on_dispatch_started_event"):
                with self.subTest(case=case_name):
                    sub = root / case_name
                    sub.mkdir()
                    log_p = sub / "calls.log"
                    br = self._write_bridge_script(sub, "br.py", f"""
import json, sys
from pathlib import Path
log = Path({str(log_p)!r})
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        name = req["params"]["name"]
        with log.open("a") as f: f.write(name + "\\n")
        if name == "antigravity_models":
            sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":json.dumps({{"models":{{{MODEL!r}:"Sonnet"}}}})}}],"isError":False}}}}) + "\\n")
        else:
            sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":json.dumps({{"requested_model":{MODEL!r},"role":"planner","structured_output":{{"marker":"ANKARE_TEST_OK"}},"usage":{{"total_tokens":12}}}})}}],"isError":False}}}}) + "\\n")
        sys.stdout.flush()
""")
                    st = EvidenceStore(sub / "state.sqlite")
                    roles, prep = make_roles(pol, sha)
                    coord = RunCoordinator(target_file, st, reg, auth,
                                           configuration={"role_models": roles.identity, "role_policy": pol},
                                           window_seconds=15, wall_seconds=60,
                                           budgets={"model_calls": 4, "tokens": 131072})
                    pinned = coord.run_id
                    roles.bind(coord, prep)
                    planner = roles.expected("planner")
                    if case_name == "wall_deadline_post_claim":
                        orig_claim = coord.journal.claim
                        def _claim_expire(*a, **kw):
                            ok = orig_claim(*a, **kw)
                            coord.wall_deadline = time.time() - 1.0
                            return ok
                        coord.journal.claim = _claim_expire
                        patch_cm = patch.object(planner, "_emit_event", planner._emit_event)
                        expected_exc = BudgetExhausted
                    else:
                        target_phase = "prepare_catalog_confirmed" if case_name == "cancel_on_prepare_event" else "mcp_dispatch_started"
                        orig_emit = planner._emit_event
                        def _cancel_emit(payload, tp=target_phase, oe=orig_emit):
                            if isinstance(payload, dict) and payload.get("phase") == tp and planner._observer is not None:
                                coord.master.stop.set()
                            return oe(payload)
                        patch_cm = patch.object(planner, "_emit_event", side_effect=_cancel_emit)
                        expected_exc = AnalysisStopped

                    try:
                        with patch_cm, \
                             patch.object(ag, "trusted_bridge", return_value=br), \
                             patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                            with self.assertRaises(expected_exc):
                                roles.complete(env, SCHEMA_ONE)
                        self.assertEqual(planner.calls, 0)
                        self.assertIsNone(planner.unresolved)
                        calls_before = log_p.read_text().splitlines()
                        self.assertEqual(calls_before, ["antigravity_models"])
                        tasks_before = coord.journal.tasks(pinned)
                        self.assertEqual(len(tasks_before), 1)
                        row_before = next(iter(tasks_before.values()))
                        self.assertEqual((row_before["state"], row_before["attempts"]), ("waiting", 0))
                        consumed_before = coord.journal.run(pinned)["consumed"]
                        self.assertEqual(consumed_before["attempts"], 0)
                        self.assertEqual(consumed_before["model_calls"], 0)
                        self.assertEqual(st.read(pinned, coord.master.digest, "model_provider_stop"), [])
                        coord.close(completed=False)
                        self.assertEqual(coord.journal.run(pinned)["state"], "paused")

                        # Resume cleanly when wall_deadline is still valid (skip wall_deadline case where persistent wall expired)
                        if case_name != "wall_deadline_post_claim":
                            roles_b, prep_b = make_roles(pol, sha)
                            coord_b = RunCoordinator(target_file, st, reg, auth, run_id=pinned,
                                                     configuration={"role_models": roles_b.identity, "role_policy": pol},
                                                     window_seconds=15, wall_seconds=60,
                                                     budgets={"model_calls": 4, "tokens": 131072})
                            try:
                                roles_b.bind(coord_b, prep_b)
                                with patch.object(ag, "trusted_bridge", return_value=br), \
                                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                                    res = roles_b.complete(env, SCHEMA_ONE)
                                self.assertEqual(res["value"], {"marker": "ANKARE_TEST_OK"})
                                row_after = next(iter(coord_b.journal.tasks(pinned).values()))
                                self.assertEqual((row_after["state"], row_after["attempts"]), ("completed", 1))
                                coord_b.close(completed=True)
                                self.assertEqual(coord_b.journal.run(pinned)["state"], "completed")
                            finally:
                                coord_b.close()
                    finally:
                        coord.close()
                        st.close()

    def test_r3_routing_v2_pre_claim_and_post_claim_pre_dispatch_cancel_allow_clean_resume(self):
        """AGCD-F01/F03 R3 (Attack-6): routing.inference.v2 pre-claim & post-claim pre-dispatch cancel + single prepare on error."""
        from contextlib import contextmanager
        import hashlib
        from rea_inference_receipts import NegativeInference, OP as V2_OP, SCHEMA as V2_SCHEMA
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import MeteredAdapter, register_routing_operations
        from rea_run_coordinator import RunCoordinator

        class _V2FixtureAdapter:
            model = "fixture-v2"
            context = 8192
            output_tokens = 512
            max_calls = 4
            request_timeout = 30
            calls = 0
            unresolved = None
            _dispatch_seq = 0

            def __init__(self, fail_pre_dispatch=False):
                self._obs = None
                self._fail_pre = fail_pre_dispatch

            @property
            def identity(self):
                return {"provider": "lmstudio", "model": self.model, "receipt_schema": V2_SCHEMA}

            @contextmanager
            def observing(self, cb):
                prev = self._obs
                self._obs = cb
                try:
                    yield
                finally:
                    self._obs = prev

            def complete(self, messages, schema=None, *, tools=None, check=lambda: None, timeout=None):
                check()
                if self._fail_pre:
                    raise AnalysisStopped("Analysis cancelled")
                self._dispatch_seq += 1
                self.calls += 1
                term = {
                    "schema": V2_SCHEMA, "model": self.model,
                    "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15, "reasoning_tokens": 0},
                }
                if self._obs:
                    self._obs({"phase": "terminal_verified", "terminal_receipt": term})
                return {
                    "value": {"marker": "ANKARE_TEST_OK"}, "model": self.model,
                    "transport": self.identity, "provenance": {"terminal_receipt": term},
                    "usage": term["usage"],
                }

        with tempfile.TemporaryDirectory(prefix="agcd-r3-v2-") as temp:
            root = Path(temp)
            target_file = root / "v2.bin"
            target_file.write_bytes(b"r3-v2-fixture")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            env = [
                {"role": "system", "content": "Return structured decision."},
                {"role": "user", "content": json.dumps({
                    "target_sha256": sha, "goal": "R3 v2", "role": "planner",
                    "instruction": "Return OK", "evidence": [],
                })},
            ]
            reg = OperationRegistry()
            register_routing_operations(reg, receipt_version=2)
            auth = Authority("r3", {"local": {"operations": [V2_OP], "privileges": ["user"]}})

            for mode in ("pre_claim_prepare_cancel", "post_claim_pre_dispatch_cancel"):
                with self.subTest(mode=mode):
                    sub = root / mode
                    sub.mkdir()
                    st = EvidenceStore(sub / "v2.sqlite")
                    ad = _V2FixtureAdapter(fail_pre_dispatch=(mode == "post_claim_pre_dispatch_cancel"))
                    cfg = {"adapter": ad.identity}
                    c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 1, "tokens": 16384})
                    pinned = c1.run_id
                    def _prep(a, p, chk):
                        if mode == "pre_claim_prepare_cancel":
                            c1.master.stop.set()
                        chk()
                    m1 = MeteredAdapter(ad, c1, {"id": "planner", "provider": "lmstudio", "cost_per_call_micros": 0},
                                        pinned + "/v2", {}, _prep)
                    try:
                        with self.assertRaises(AnalysisStopped):
                            m1.complete(env, SCHEMA_ONE)
                        self.assertEqual(ad.calls, 0)
                        self.assertEqual(c1.journal.run(pinned)["consumed"]["model_calls"], 0)
                        self.assertTrue(all(v["state"] == "waiting" and v["attempts"] == 0 for v in c1.journal.tasks(pinned).values()))
                        c1.close(completed=False)
                        self.assertEqual(c1.journal.run(pinned)["state"], "paused")

                        ad2 = _V2FixtureAdapter(fail_pre_dispatch=False)
                        c2 = RunCoordinator(target_file, st, reg, auth, run_id=pinned, configuration=cfg,
                                            window_seconds=15, budgets={"model_calls": 1, "tokens": 16384})
                        try:
                            m2 = MeteredAdapter(ad2, c2, {"id": "planner", "provider": "lmstudio", "cost_per_call_micros": 0},
                                                pinned + "/v2", {}, lambda a, p, chk: chk())
                            res = m2.complete(env, SCHEMA_ONE)
                            self.assertEqual(res["value"], {"marker": "ANKARE_TEST_OK"})
                            self.assertEqual(c2.journal.run(pinned)["consumed"]["model_calls"], 1)
                            c2.close(completed=True)
                            self.assertEqual(c2.journal.run(pinned)["state"], "completed")
                        finally:
                            c2.close()
                    finally:
                        c1.close()
                        st.close()

            # Prepare raising InferenceNotSent must invoke prepare exactly ONCE and store not_sent v2 receipt
            sub3 = root / "v2_prep_not_sent"
            sub3.mkdir()
            st3 = EvidenceStore(sub3 / "v2.sqlite")
            ad3 = _V2FixtureAdapter()
            c3 = RunCoordinator(target_file, st3, reg, auth, configuration={"adapter": ad3.identity},
                                window_seconds=15, budgets={"model_calls": 1, "tokens": 16384})
            prep_calls = []
            def _fail_prep(a, p, chk):
                prep_calls.append(1)
                raise InferenceNotSent("catalog unreachable")
            m3 = MeteredAdapter(ad3, c3, {"id": "planner", "provider": "lmstudio", "cost_per_call_micros": 0},
                                c3.run_id + "/v2", {}, _fail_prep)
            try:
                with self.assertRaises(NegativeInference) as cm:
                    m3.complete(env, SCHEMA_ONE)
                self.assertEqual(len(prep_calls), 1)
                self.assertEqual(cm.exception.response["outcome"]["status"], "not_sent")
            finally:
                c3.close()
                st3.close()

    def test_r3_engineer_gateway_single_prepare_pre_dispatch_cancel_and_idempotent_resume(self):
        """AGCD-F01/F03 R3 (Attack-7): Yardimci Muhendis Antigravity path spawns prepare once, reverts pre-Popen cancel, resumes cleanly."""
        import hashlib
        import rea_antigravity_adapter as ag
        from rea_engineer_gateway import MODE_REVIEW_ONLY, default_engineer_policy, invoke_engineer
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory(prefix="agcd-r3-eng-") as temp:
            root = Path(temp)
            target_file = root / "eng.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r3-eng\0")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            log_p = root / "eng.log"
            eng_json = json.dumps({
                "diagnosis": "Verified ELF header.",
                "critique": "No contradictions.",
                "evidence_refs": [1],
                "proposed_actions": [],
                "recommended_next_steps": ["Inspect strings"],
                "limitations": ["Static fixture only"],
            })
            br = self._write_bridge_script(root, "br_eng.py", f"""
import json, sys
from pathlib import Path
log = Path({str(log_p)!r})
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2025-06-18","serverInfo":{{"name":"ankare-antigravity-bridge"}}}}}}) + "\\n")
        sys.stdout.flush()
    elif req.get("method") == "tools/call":
        name = req["params"]["name"]
        with log.open("a") as f: f.write(name + "\\n")
        if name == "antigravity_models":
            sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":json.dumps({{"models":{{{MODEL!r}:"Sonnet"}}}})}}],"isError":False}}}}) + "\\n")
        else:
            sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":json.dumps({{"requested_model":{MODEL!r},"role":"assistant-engineer","structured_output":{eng_json},"usage":{{"total_tokens":30}}}})}}],"isError":False}}}}) + "\\n")
        sys.stdout.flush()
""")
            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            eng_pol = default_engineer_policy(
                sha, mode=MODE_REVIEW_ONLY, profile=prof,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            eng_pol["max_invocations"] = 1
            st = EvidenceStore(root / "eng.sqlite")
            reg = OperationRegistry()
            register_routing_operations(reg)
            auth = Authority("r3", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            cfg = {"goal": "Engineer R3", "engineer_policy": eng_pol}
            real_popen = subprocess.Popen

            def _redir_popen(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith("ankare_antigravity_mcp_bridge_v4.py"):
                    cmd = [cmd[0], str(br), *cmd[2:]]
                return real_popen(cmd, *a, **kw)

            c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg,
                                window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
            pinned = c1.run_id
            ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
            orig_emit = ag.AntigravityMcpAdapter._emit_event
            def _cancel_eng(self_ad, payload):
                if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                    c1.master.stop.set()
                return orig_emit(self_ad, payload)
            try:
                with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _cancel_eng), \
                     patch.object(ag.subprocess, "Popen", side_effect=_redir_popen):
                    with self.assertRaises(AnalysisStopped):
                        invoke_engineer(c1, "Check headers", focus_refs=[ev1], request_nonce="eng-n1")
                self.assertEqual(log_p.read_text().splitlines(), ["antigravity_models"])
                self.assertEqual(st.read(pinned, c1.master.digest, "engineer_invocation_failed"), [])
                row1 = next(iter(c1.journal.tasks(pinned).values()))
                self.assertEqual((row1["state"], row1["attempts"]), ("waiting", 0))
                c1.close(completed=False)
                self.assertEqual(c1.journal.run(pinned)["state"], "paused")

                c2 = RunCoordinator(target_file, st, reg, auth, run_id=pinned, configuration=cfg,
                                    window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                try:
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir_popen):
                        res = invoke_engineer(c2, "Check headers", focus_refs=[ev1], request_nonce="eng-n1")
                        # Replay same logical nonce must return cached proposal with 0 extra subprocesses!
                        res2 = invoke_engineer(c2, "Check headers", focus_refs=[ev1], request_nonce="eng-n1")
                    self.assertEqual(res["proposal"]["diagnosis"], "Verified ELF header.")
                    self.assertEqual(res2, res)
                    self.assertEqual(
                        log_p.read_text().splitlines(),
                        ["antigravity_models", "antigravity_models", "antigravity_complete"],
                    )
                    c2.close(completed=True)
                    self.assertEqual(c2.journal.run(pinned)["state"], "completed")
                finally:
                    c2.close()
            finally:
                c1.close()
                st.close()

    def test_r3_prepared_proof_security_pins_and_stale_fence_crash_fail_closed(self):
        """AGCD R3 (Attack-8 & Attack-9): prepared-proof pins, stale fence refusal, non-inference refusal, and crash fail-closed."""
        import hashlib
        import rea_antigravity_adapter as ag
        from rea_inference import PreDispatchAborted
        from rea_operations import Authority, Invocation, Operation, OperationRegistry
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import MeteredAdapter, register_routing_operations
        from rea_run_coordinator import RunCoordinator, local_discovery
        from rea_task_store import OwnershipLost

        # 1) Bridge mutation between prepare() and complete() -> InferenceNotSent, 0 mcp_call
        a = adapter()
        with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}):
            a.prepare()
        with patch.object(ag, "bridge_digest", return_value="0" * 64), \
             patch.object(ag, "mcp_call") as mc:
            with self.assertRaises(InferenceNotSent):
                a.complete(envelope(), SCHEMA_ONE)
            mc.assert_not_called()

        # 2) Single-use proof + TTL expiry + failed prepare clears stale proof
        lm_calls = []
        a2 = adapter()
        with patch.object(ag, "list_models", side_effect=lambda *x, **kw: (lm_calls.append(1), {MODEL: "Sonnet"})[1]), \
             patch.object(ag, "mcp_call", return_value=scripted_result()):
            a2.prepare()
            a2.complete(envelope(), SCHEMA_ONE)
            self.assertEqual(len(lm_calls), 1)
            a2.complete(envelope(), SCHEMA_ONE)
            self.assertEqual(len(lm_calls), 2)
            # Expired TTL forces fresh prepare
            a2.prepare()
            a2._prepared_proof["verified_at"] -= (ag.PREPARED_PROOF_TTL_SECONDS + 5.0)
            a2.complete(envelope(), SCHEMA_ONE)
            self.assertEqual(len(lm_calls), 4)
        # Failed prepare must clear any existing proof
        with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}):
            a2.prepare()
        self.assertIsNotNone(a2._prepared_proof)
        with patch.object(ag, "list_models", return_value={"other-model": "X"}):
            with self.assertRaises(InferenceNotSent):
                a2.prepare()
        self.assertIsNone(a2._prepared_proof)

        # 3) TaskStore.abort_pre_dispatch refuses non-inference ops & stale fences, and crash fails closed!
        with tempfile.TemporaryDirectory(prefix="agcd-r3-sec-") as temp:
            root = Path(temp)
            target_file = root / "sec.bin"
            target_file.write_bytes(b"sec-fixture")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            st = EvidenceStore(root / "sec.sqlite")
            reg = OperationRegistry()
            register_routing_operations(reg)
            reg.register(Operation("test.side_effect", "1", object_schema({}), lambda c, p: None,
                                   effect="persistent", discover=local_discovery))
            auth = Authority("r3", {"local": {"operations": ["routing.inference", "test.side_effect"], "privileges": ["user"]}})
            c = RunCoordinator(target_file, st, reg, auth, configuration={"sec": 1},
                               window_seconds=15, budgets={"model_calls": 2, "tokens": 65536})
            pinned = c.run_id
            try:
                # Non-inference operation refused
                c.journal.add(pinned, "se/1", c.specification(Invocation("test.side_effect")))
                self.assertTrue(c.journal.claim(pinned, "se/1", c.owner, c.fence))
                with self.assertRaises(RecoveryRequired):
                    c.journal.abort_pre_dispatch(pinned, "se/1", c.owner, c.fence, {}, PreDispatchAborted(AnalysisStopped("stop")))
                # Stale fence refused on inference operation
                inv_inf = Invocation("routing.inference", {"request": "a" * 64, "profile": "planner"})
                c.journal.add(pinned, "routing-call/" + "a" * 64, c.specification(inv_inf))
                self.assertTrue(c.journal.claim(pinned, "routing-call/" + "a" * 64, c.owner, c.fence))
                with self.assertRaises(OwnershipLost):
                    c.journal.abort_pre_dispatch(pinned, "routing-call/" + "a" * 64, c.owner, c.fence + 99, {}, PreDispatchAborted(AnalysisStopped("stop")))
                # Simulated crash (task left in running state, coordinator closes/releases without abort_pre_dispatch)
                c.close(completed=False)
                self.assertEqual(c.journal.tasks(pinned)["routing-call/" + "a" * 64]["state"], "unknown")
                self.assertEqual(c.journal.run(pinned)["state"], "approval_required")
                # Reopen MUST fail closed (refuse blind redispatch!)
                c2 = RunCoordinator(target_file, st, reg, auth, run_id=pinned, configuration={"sec": 1},
                                    window_seconds=15, budgets={"model_calls": 2, "tokens": 65536})
                try:
                    with self.assertRaises(RecoveryRequired):
                        c2.execute("routing-call/" + "a" * 64, inv_inf, handler=lambda ctx, p: {"ok": True})
                    self.assertEqual(c2.journal.tasks(pinned)["routing-call/" + "a" * 64]["state"], "approval_required")
                finally:
                    c2.close()
            finally:
                c.close()
                st.close()

    def test_r4_llm_analysis_decide_pre_dispatch_cancel_multi_role_repair_closing_and_tight_budget(self):
        """AGCD R4 (R3-F01): Production LlmAnalysis.decide with make_roles across Planner/Analyst/Critic,
        closing review, repair, tight single-call budget, multi-abort (cancel/deadline/wall_deadline/SafePauseReached),
        and clean resume with 0 false model_response_unknown."""
        import hashlib
        import sys
        import time
        import rea_antigravity_adapter as ag
        from rea_critic_closure import CLOSING_REVIEW
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_llm_orchestration import LlmAnalysis
        from rea_operations import fingerprint
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted, SafePauseReached, request_safe_pause, request_safe_pause

        with tempfile.TemporaryDirectory(prefix="agcd-r4-decide-") as temp:
            root = Path(temp)
            target_file = root / "r4.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r4-decide\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            log_p = root / "bridge.log"
            state_p = root / "bridge_mode.json"
            valid_dec = {
                "assessment": "insufficient",
                "rationale": "Observed ELF header #1; need further static evidence.",
                "hypotheses": ["Benign ELF fixture"],
                "evidence_refs": [1],
                "actions": [],
                "claims": [],
                "missing_requirements": ["Function disassembly"],
            }
            # Repairable bad decision: valid schema with actions=[], but missing required citation ev2_b (#2)!
            bad_repairable = {
                "assessment": "insufficient",
                "rationale": "Initial draft missing required ref #2.",
                "hypotheses": [],
                "evidence_refs": [1],
                "actions": [],
                "claims": [],
                "missing_requirements": ["Need disassembly"],
            }
            valid_dec_2refs = dict(valid_dec, evidence_refs=[1, 2])
            state_p.write_text(json.dumps({"sleep_models_first": True, "repair_reject_first": False}), encoding="utf-8")
            br = root / "r4_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys, time\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                f"st = Path({str(state_p)!r})\n"
                f"valid_out = {json.dumps(valid_dec)!r}\n"
                f"valid_2_out = {json.dumps(valid_dec_2refs)!r}\n"
                f"bad_out = {json.dumps(bad_repairable)!r}\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        role = req['params'].get('arguments', {}).get('role', 'planner')\n"
                "        with log.open('a') as f: f.write(f'{name}:{role}\\n')\n"
                "        cfg = json.loads(st.read_text())\n"
                "        if name == 'antigravity_models':\n"
                "            if cfg.get('sleep_models_first'):\n"
                "                cfg['sleep_models_first'] = False\n"
                "                st.write_text(json.dumps(cfg))\n"
                "                time.sleep(1.5)\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                "            chosen = valid_2_out if cfg.get('use_2refs') else valid_out\n"
                "            if cfg.get('repair_reject_first'):\n"
                "                cfg['repair_reject_first'] = False\n"
                "                st.write_text(json.dumps(cfg))\n"
                "                chosen = bad_out\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':{MODEL!r},'role':role,'structured_output':json.loads(chosen),'usage':{{'total_tokens':20}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)

            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            pid_key = fingerprint(prof)
            pol = validate_policy({
                "schema": SCHEMA,
                "target_sha256": sha,
                "roles": {
                    r: {"profile": pid_key, "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 1 if r == "planner" else 3,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {pid_key: prof},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)

            st = EvidenceStore(root / "state.sqlite")
            roles0, prep0 = make_roles(pol, sha)
            reg = registry_for(model=roles0)
            register_routing_operations(reg)
            cfg = configuration_for(model=roles0, goal="AGCD R4 decide test")
            cfg["role_models"] = roles0.identity
            cfg["role_policy"] = pol
            auth = local_authority(reg)
            try:
                # 1a) Pre-claim deadline expiry during antigravity_models (Adv-R3-10 exact path)
                c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg,
                                    window_seconds=0.22, budgets={"model_calls": 1, "tokens": 262144})
                run_id = c1.run_id
                roles0.bind(c1, prep0)
                ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                loop1 = LlmAnalysis(c1.master, roles0, None, "AGCD R4 decide test")
                with patch.object(ag, "trusted_bridge", return_value=br), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    with self.assertRaises(AnalysisStopped):
                        loop1.decide("planner", "Plan next step", allowed_actions=[], required_refs=(ev1,))
                c1.close(completed=False)
                self.assertEqual(c1.journal.run(run_id)["state"], "paused")
                self.assertEqual(c1.journal.tasks(run_id)["decision/planner/0"]["state"], "waiting")
                self.assertEqual(c1.journal.tasks(run_id)["decision/planner/0"]["attempts"], 0)

                # 1b) Post-claim pre-Popen cancel during mcp_dispatch_started
                roles2, prep2 = make_roles(pol, sha)
                c2 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                    window_seconds=15, budgets={"model_calls": 1, "tokens": 262144})
                roles2.bind(c2, prep2)
                pl2 = roles2.expected("planner")
                orig_emit2 = pl2._emit_event
                def _cancel_dispatch2(payload):
                    if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                        c2.master.stop.set()
                    return orig_emit2(payload)
                loop2 = LlmAnalysis(c2.master, roles2, None, "AGCD R4 decide test")
                with patch.object(pl2, "_emit_event", side_effect=_cancel_dispatch2), \
                     patch.object(ag, "trusted_bridge", return_value=br), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    with self.assertRaises(AnalysisStopped):
                        loop2.decide("planner", "Plan next step", allowed_actions=[], required_refs=(ev1,))
                c2.close(completed=False)
                self.assertEqual(c2.journal.run(run_id)["state"], "paused")

                # 1c) Pre-dispatch wall_deadline (BudgetExhausted) before Popen
                roles3, prep3 = make_roles(pol, sha)
                c3 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                    window_seconds=15, budgets={"model_calls": 1, "tokens": 262144})
                roles3.bind(c3, prep3)
                pl3 = roles3.expected("planner")
                orig_emit3 = pl3._emit_event
                def _expire_wall3(payload):
                    if isinstance(payload, dict) and payload.get("phase") == "prepare_catalog_confirmed" and pl3._observer is not None:
                        c3.wall_deadline = time.time() - 1.0
                    return orig_emit3(payload)
                loop3 = LlmAnalysis(c3.master, roles3, None, "AGCD R4 decide test")
                with patch.object(pl3, "_emit_event", side_effect=_expire_wall3), \
                     patch.object(ag, "trusted_bridge", return_value=br), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    with self.assertRaises(BudgetExhausted):
                        loop3.decide("planner", "Plan next step", allowed_actions=[], required_refs=(ev1,))
                c3.close(completed=False)
                self.assertEqual(c3.journal.run(run_id)["state"], "paused")
                self.assertEqual(st.read(run_id, c3.master.digest, "model_provider_stop"), [])

                # 1d) Pre-dispatch SafePauseReached before routing-call claim
                roles4, prep4 = make_roles(pol, sha)
                c4 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                    window_seconds=15, budgets={"model_calls": 1, "tokens": 262144})
                roles4.bind(c4, prep4)
                orig_prep4 = prep4
                def _trigger_safe_pause4(ad, pr, chk):
                    res = orig_prep4(ad, pr, chk)
                    request_safe_pause(root / "state.sqlite", run_id, reason="r4_safe_pause")
                    return res
                roles4.prepare = _trigger_safe_pause4
                loop4 = LlmAnalysis(c4.master, roles4, None, "AGCD R4 decide test")
                with patch.object(ag, "trusted_bridge", return_value=br), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    with self.assertRaises(SafePauseReached):
                        loop4.decide("planner", "Plan next step", allowed_actions=[], required_refs=(ev1,))
                c4.close(completed=False)
                self.assertEqual(c4.journal.run(run_id)["state"], "paused")

                # 1e) 5th attempt resumes cleanly under model_calls=1, calls=1 -> 1 antigravity_complete!
                roles5, prep5 = make_roles(pol, sha)
                c5 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                    window_seconds=15, budgets={"model_calls": 1, "tokens": 262144})
                roles5.bind(c5, prep5)
                loop5 = LlmAnalysis(c5.master, roles5, None, "AGCD R4 decide test")
                with patch.object(ag, "trusted_bridge", return_value=br), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    val, dec_id = loop5.decide("planner", "Plan next step", allowed_actions=[], required_refs=(ev1,))
                self.assertEqual(val, valid_dec)
                self.assertIsInstance(dec_id, int)
                self.assertEqual(st.read(run_id, c5.master.digest, "model_failure"), [])
                self.assertEqual(c5.journal.run(run_id)["consumed"]["model_calls"], 1)
                self.assertEqual(roles5.remaining_calls("planner"), 0)
                spawns = log_p.read_text().splitlines()
                self.assertEqual([s for s in spawns if s.startswith("antigravity_complete:")], ["antigravity_complete:planner"])
                c5.close(completed=True)
                self.assertEqual(c5.journal.run(run_id)["state"], "completed")

                # 2) Repair (attempt=1) and Closing review (CLOSING_REVIEW) pre-dispatch cancel -> clean resume!
                st2 = EvidenceStore(root / "state2.sqlite")
                try:
                    roles_r1, prep_r1 = make_roles(pol, sha)
                    cr1 = RunCoordinator(target_file, st2, reg, auth, configuration=cfg,
                                         window_seconds=15, budgets={"model_calls": 6, "tokens": 524288})
                    run2 = cr1.run_id
                    roles_r1.bind(cr1, prep_r1)
                    ev2 = cr1.once("seed", lambda: cr1.master.record("operator", "header_observation", {"ok": True}))
                    ev2_b = cr1.once("seed2", lambda: cr1.master.record("operator", "header_observation", {"extra": 2}))
                    # First call returns repairable bad_repairable (missing required citation ev2_b);
                    # then repair attempt=1 gets cancelled pre-dispatch on mcp_dispatch_started!
                    state_p.write_text(json.dumps({"sleep_models_first": False, "repair_reject_first": True, "use_2refs": True}), encoding="utf-8")
                    an1 = roles_r1.expected("analyst")
                    orig_an_emit = an1._emit_event
                    dispatch_seen = [0]
                    def _cancel_on_repair_dispatch(payload):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            dispatch_seen[0] += 1
                            if dispatch_seen[0] == 2:
                                cr1.master.stop.set()
                        return orig_an_emit(payload)
                    loop_r1 = LlmAnalysis(cr1.master, roles_r1, None, "AGCD R4 decide test")
                    with patch.object(an1, "_emit_event", side_effect=_cancel_on_repair_dispatch), \
                         patch.object(ag, "trusted_bridge", return_value=br), \
                         patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                        with self.assertRaises(AnalysisStopped):
                            loop_r1.decide("analyst", "Analyze header", allowed_actions=[], required_refs=(ev2, ev2_b))
                    cr1.close(completed=False)
                    self.assertEqual(cr1.journal.run(run2)["state"], "paused")

                    # Resume analyst repair cleanly (no repair_response_unknown!)
                    roles_r2, prep_r2 = make_roles(pol, sha)
                    cr2 = RunCoordinator(target_file, st2, reg, auth, run_id=run2, configuration=cfg,
                                         window_seconds=15, budgets={"model_calls": 6, "tokens": 524288})
                    roles_r2.bind(cr2, prep_r2)
                    loop_r2 = LlmAnalysis(cr2.master, roles_r2, None, "AGCD R4 decide test")
                    with patch.object(ag, "trusted_bridge", return_value=br), \
                         patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                        an_val, _ = loop_r2.decide("analyst", "Analyze header", allowed_actions=[], required_refs=(ev2, ev2_b))
                    self.assertEqual(an_val, valid_dec_2refs)
                    rep_outcomes = [e["payload"] for e in st2.read(run2, cr2.master.digest, "model_repair_outcome")]
                    self.assertTrue(any(o.get("state") == "accepted" for o in rep_outcomes))
                    self.assertFalse(any(o.get("state") == "unknown" for o in rep_outcomes))

                    # Closing review pre-dispatch cancel -> clean resume (no closing_response_unknown!)
                    state_p.write_text(json.dumps({"sleep_models_first": False, "repair_reject_first": False, "use_2refs": False}), encoding="utf-8")
                    cr_ad = roles_r2.expected("critic")
                    orig_cr_emit = cr_ad._emit_event
                    def _cancel_closing(payload):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            cr2.master.stop.set()
                        return orig_cr_emit(payload)
                    with patch.object(cr_ad, "_emit_event", side_effect=_cancel_closing), \
                         patch.object(ag, "trusted_bridge", return_value=br), \
                         patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                        with self.assertRaises(AnalysisStopped):
                            loop_r2.decide("critic", CLOSING_REVIEW + "Close review", allowed_actions=[], required_refs=(ev2,))
                    cr2.close(completed=False)
                    self.assertEqual(cr2.journal.run(run2)["state"], "paused")

                    roles_r3, prep_r3 = make_roles(pol, sha)
                    cr3 = RunCoordinator(target_file, st2, reg, auth, run_id=run2, configuration=cfg,
                                         window_seconds=15, budgets={"model_calls": 6, "tokens": 524288})
                    roles_r3.bind(cr3, prep_r3)
                    loop_r3 = LlmAnalysis(cr3.master, roles_r3, None, "AGCD R4 decide test")
                    with patch.object(ag, "trusted_bridge", return_value=br), \
                         patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                        cr_val, _ = loop_r3.decide("critic", CLOSING_REVIEW + "Close review", allowed_actions=[], required_refs=(ev2,))
                    self.assertEqual(cr_val, valid_dec)
                    self.assertFalse(any(
                        f["payload"].get("reason") == "closing_response_unknown"
                        for f in st2.read(run2, cr3.master.digest, "model_failure")
                    ))
                    cr3.close(completed=True)
                    self.assertEqual(cr3.journal.run(run2)["state"], "completed")
                finally:
                    st2.close()
            finally:
                st.close()

    def test_r4_llm_analysis_decide_direct_metered_v1_and_v2_pre_dispatch_and_fail_closed(self):
        """AGCD R4: Direct MeteredAdapter (v1 & v2 receipts) through LlmAnalysis.decide:
        proven pre-dispatch cancel resumes cleanly; post-dispatch cancel fails closed with 0 resends."""
        from contextlib import contextmanager
        import hashlib
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_inference import InferenceUnresolved
        from rea_inference_receipts import SCHEMA as V2_SCHEMA
        from rea_llm_orchestration import LlmAnalysis
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import MeteredAdapter, register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory(prefix="agcd-r4-v1v2-") as temp:
            root = Path(temp)
            target_file = root / "v1v2.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"v1v2\x00")
            valid_dec = {
                "assessment": "insufficient",
                "rationale": "Observed fixture #1.",
                "hypotheses": [],
                "evidence_refs": [1],
                "actions": [],
                "claims": [],
            }

            class _DirectAdapter:
                def __init__(self, v2=False):
                    self.v2 = v2
                    self.model = "direct-v2" if v2 else "direct-v1"
                    self.context = 8192
                    self.output_tokens = 512
                    self.max_calls = 4
                    self.request_timeout = 30
                    self.calls = 0
                    self.unresolved = None
                    self._dispatch_seq = 0
                    self._obs = None
                    self.mode = "ok"

                @property
                def identity(self):
                    base = {"provider": "lmstudio", "model": self.model}
                    if self.v2:
                        base["receipt_schema"] = V2_SCHEMA
                        base["definite_provider_rejection_receipt"] = True
                    return base

                @contextmanager
                def observing(self, cb):
                    prev = self._obs
                    self._obs = cb
                    try:
                        yield
                    finally:
                        self._obs = prev

                def complete(self, messages, schema=None, *, tools=None, check=lambda: None, timeout=None):
                    check()
                    if self.mode == "pre_dispatch_cancel":
                        raise AnalysisStopped("cancelled before dispatch_seq")
                    self._dispatch_seq += 1
                    self.calls += 1
                    if self.mode == "post_dispatch_cancel":
                        self.unresolved = {"reason": "post_dispatch_cancel"}
                        raise InferenceUnresolved("cancelled after dispatch_seq", self.unresolved)
                    term = {"schema": V2_SCHEMA, "model": self.model, "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}}
                    if self.v2 and self._obs is not None:
                        self._obs({"phase": "terminal_verified", "terminal_receipt": term})
                    return {
                        "value": copy.deepcopy(valid_dec),
                        "model": self.model,
                        "transport": self.identity,
                        "usage": {"total_tokens": 15},
                        "provenance": {"terminal_receipt": term} if self.v2 else {},
                    }

            for receipt_ver in (1, 2):
                st = EvidenceStore(root / f"v{receipt_ver}.sqlite")
                ad = _DirectAdapter(v2=(receipt_ver == 2))
                reg = registry_for(model=ad)
                register_routing_operations(reg, receipt_version=receipt_ver)
                auth = local_authority(reg)
                cfg = configuration_for(model=ad, goal=f"R4 direct v{receipt_ver}")
                try:
                    # A) Pre-dispatch cancel -> clean resume
                    c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                    run_id = c1.run_id
                    ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                    m1 = MeteredAdapter(ad, c1, {"id": "planner", "provider": "lmstudio", "cost_per_call_micros": 0},
                                        run_id + "/direct", {}, lambda a, p, chk: chk(), reserved=True)
                    ad.mode = "pre_dispatch_cancel"
                    with self.assertRaises(AnalysisStopped):
                        LlmAnalysis(c1.master, m1, None, cfg["goal"]).decide("planner", "Plan", allowed_actions=[], required_refs=(ev1,))
                    c1.close(completed=False)
                    self.assertEqual(ad.calls, 0)
                    self.assertEqual(c1.journal.run(run_id)["state"], "paused")

                    c2 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                    m2 = MeteredAdapter(ad, c2, {"id": "planner", "provider": "lmstudio", "cost_per_call_micros": 0},
                                        run_id + "/direct", {}, lambda a, p, chk: chk(), reserved=True)
                    ad.mode = "ok"
                    val, _ = LlmAnalysis(c2.master, m2, None, cfg["goal"]).decide("planner", "Plan", allowed_actions=[], required_refs=(ev1,))
                    self.assertEqual(val, valid_dec)
                    self.assertEqual(ad.calls, 1)
                    c2.close(completed=True)
                    self.assertEqual(c2.journal.run(run_id)["state"], "completed")

                    # B) Post-dispatch cancel -> fail closed (RecoveryRequired on resume, 0 resend)
                    ad_post = _DirectAdapter(v2=(receipt_ver == 2))
                    c3 = RunCoordinator(target_file, st, reg, auth, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                    run_post = c3.run_id
                    ev3 = c3.once("seed", lambda: c3.master.record("operator", "header_observation", {"ok": True}))
                    m3 = MeteredAdapter(ad_post, c3, {"id": "planner", "provider": "lmstudio", "cost_per_call_micros": 0},
                                        run_post + "/direct", {}, lambda a, p, chk: chk(), reserved=True)
                    ad_post.mode = "post_dispatch_cancel"
                    with self.assertRaises(InferenceUnresolved):
                        LlmAnalysis(c3.master, m3, None, cfg["goal"]).decide("planner", "Plan", allowed_actions=[], required_refs=(ev3,))
                    c3.close(completed=False)
                    self.assertEqual(c3.journal.run(run_post)["state"], "approval_required")

                    ad_post2 = _DirectAdapter(v2=(receipt_ver == 2))
                    c4 = RunCoordinator(target_file, st, reg, auth, run_id=run_post, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                    m4 = MeteredAdapter(ad_post2, c4, {"id": "planner", "provider": "lmstudio", "cost_per_call_micros": 0},
                                        run_post + "/direct", {}, lambda a, p, chk: chk(), reserved=True)
                    with self.assertRaises(RecoveryRequired):
                        LlmAnalysis(c4.master, m4, None, cfg["goal"]).decide("planner", "Plan", allowed_actions=[], required_refs=(ev3,))
                    self.assertEqual(ad_post2.calls, 0)
                    c4.close(completed=False)
                finally:
                    st.close()

    def test_r4_llm_analysis_fail_closed_on_crash_legacy_unmetered_and_forged_decision_abort(self):
        """AGCD R4: Never treat missing/waiting task alone as universal not-sent proof!
        Unmetered crash, legacy pre-R4 checkpoint, hard crash after issued, resume-then-crash
        replay, and forged agent.decision abort_pre_dispatch MUST all fail closed."""
        import hashlib
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_inference import PreDispatchAborted
        from rea_llm_orchestration import LlmAnalysis
        from rea_model_adapter import LocalModelAdapter
        from rea_operations import Invocation, fingerprint
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import OwnershipLost

        with tempfile.TemporaryDirectory(prefix="agcd-r4-failclosed-") as temp:
            root = Path(temp)
            target_file = root / "fc.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"fc\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()

            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            pid_key = fingerprint(prof)
            pol = validate_policy({
                "schema": SCHEMA,
                "target_sha256": sha,
                "roles": {
                    r: {"profile": pid_key, "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 2,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {pid_key: prof},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)

            # 1) Legacy pre-R4 issued-initial-1 (missing metered_task_key & no fenced abort event) -> fail-closed!
            st1 = EvidenceStore(root / "legacy.sqlite")
            roles1, prep1 = make_roles(pol, sha)
            reg1 = registry_for(model=roles1)
            register_routing_operations(reg1)
            auth1 = local_authority(reg1)
            cfg1 = configuration_for(model=roles1, goal="Legacy journal")
            cfg1["role_models"] = roles1.identity
            cfg1["role_policy"] = pol
            try:
                c1 = RunCoordinator(target_file, st1, reg1, auth1, configuration=cfg1, window_seconds=15)
                run1 = c1.run_id
                roles1.bind(c1, prep1)
                ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                req1 = c1.master.record("planner", "model_request", {"role": "planner"})
                # Legacy checkpoint format: only request_id, NO metered_task_key and NO pre_dispatch_aborted event!
                c1.once("decision-response/decision/planner/0/issued-initial-1", lambda: {"request_id": req1})
                loop1 = LlmAnalysis(c1.master, roles1, None, "Legacy journal")
                with patch.object(ag, "mcp_call", side_effect=AssertionError("Must never dispatch on legacy unknown")):
                    val1, _ = loop1.decide("planner", "Plan", allowed_actions=[], required_refs=(ev1,))
                self.assertIsNone(val1)
                self.assertTrue(any(
                    f["payload"].get("reason") == "model_response_unknown"
                    for f in st1.read(run1, c1.master.digest, "model_failure")
                ))
                c1.close()
            finally:
                st1.close()

            # 2) Unmetered model with issued-initial-1 -> fail-closed (no resend)!
            st2 = EvidenceStore(root / "unmetered.sqlite")
            local_m = LocalModelAdapter("lmstudio", "http://127.0.0.1:1234", "scripted")
            reg2 = registry_for(model=local_m)
            auth2 = local_authority(reg2)
            cfg2 = configuration_for(model=local_m, goal="Unmetered crash")
            try:
                c2 = RunCoordinator(target_file, st2, reg2, auth2, configuration=cfg2, window_seconds=15)
                run2 = c2.run_id
                ev2 = c2.once("seed", lambda: c2.master.record("operator", "header_observation", {"ok": True}))
                req2 = c2.master.record("planner", "model_request", {"role": "planner"})
                c2.once("decision-response/decision/planner/0/issued-initial-1", lambda: {"request_id": req2})
                loop2 = LlmAnalysis(c2.master, local_m, None, "Unmetered crash")
                with patch.object(local_m, "complete", side_effect=AssertionError("Must never resend unmetered")):
                    val2, _ = loop2.decide("planner", "Plan", allowed_actions=[], required_refs=(ev2,))
                self.assertIsNone(val2)
                self.assertTrue(any(
                    f["payload"].get("reason") == "model_response_unknown"
                    for f in st2.read(run2, c2.master.digest, "model_failure")
                ))
                c2.close()
            finally:
                st2.close()

            # 3) Resume-then-crash replay attack (fence 1 aborts pre-dispatch, fence 2 crashes after claim
            #    WITHOUT abort_pre_dispatch, fence 3 MUST fail closed as model_response_unknown!)
            st3 = EvidenceStore(root / "replay_crash.sqlite")
            roles3, prep3 = make_roles(pol, sha)
            try:
                c3a = RunCoordinator(target_file, st3, reg1, auth1, configuration=cfg1, window_seconds=15)
                run3 = c3a.run_id
                roles3.bind(c3a, prep3)
                ev3 = c3a.once("seed", lambda: c3a.master.record("operator", "header_observation", {"ok": True}))
                def _cancel_prep3(ad, pr, chk):
                    c3a.master.stop.set()
                    chk()
                roles3.prepare = _cancel_prep3
                with self.assertRaises(AnalysisStopped):
                    LlmAnalysis(c3a.master, roles3, None, "Legacy journal").decide("planner", "Plan", allowed_actions=[], required_refs=(ev3,))
                c3a.close(completed=False)

                # Simulate crash on fence 2: claim decision/planner/0 then close without abort_pre_dispatch!
                c3b = RunCoordinator(target_file, st3, reg1, auth1, run_id=run3, configuration=cfg1, window_seconds=15)
                self.assertTrue(c3b.journal.claim(run3, "decision/planner/0", c3b.owner, c3b.fence))
                c3b.close(completed=False)  # Marks decision/planner/0 unknown!

                # Fence 3 resumes: decision/planner/0 recovers via local_read_recovery, but lifecycle[-1] is NOT
                # decision_pre_dispatch_aborted (fence 2 crashed!) -> MUST fail closed as model_response_unknown!
                roles3c, prep3c = make_roles(pol, sha)
                c3c = RunCoordinator(target_file, st3, reg1, auth1, run_id=run3, configuration=cfg1, window_seconds=15)
                roles3c.bind(c3c, prep3c)
                with patch.object(ag, "mcp_call", side_effect=AssertionError("Must never resend after fence-2 crash")):
                    val3, _ = LlmAnalysis(c3c.master, roles3c, None, "Legacy journal").decide("planner", "Plan", allowed_actions=[], required_refs=(ev3,))
                self.assertIsNone(val3)
                self.assertTrue(any(
                    f["payload"].get("reason") == "model_response_unknown"
                    for f in st3.read(run3, c3c.master.digest, "model_failure")
                ))

                # 4) Forged abort_pre_dispatch on agent.decision without fenced metered proof -> RecoveryRequired!
                inv_dec = Invocation("agent.decision", {"role": "analyst", "instruction": "X", "required_refs": [], "constraints": "[]"})
                c3c.journal.add(run3, "decision/analyst/0", c3c.specification(inv_dec))
                self.assertTrue(c3c.journal.claim(run3, "decision/analyst/0", c3c.owner, c3c.fence))
                with self.assertRaises(RecoveryRequired):
                    c3c.journal.abort_pre_dispatch(
                        run3, "decision/analyst/0", c3c.owner, c3c.fence, {},
                        PreDispatchAborted(
                            AnalysisStopped("forged"),
                            stage="decision_pre_dispatch",
                            metadata={"issued_key": "issued-initial-1", "request_id": 1, "metered_task_key": "routing-call/" + "c" * 64, "attempt": 0},
                        ),
                    )
                with self.assertRaises(OwnershipLost):
                    c3c.journal.abort_pre_dispatch(
                        run3, "decision/analyst/0", c3c.owner, c3c.fence + 5, {},
                        PreDispatchAborted(AnalysisStopped("stale"), stage="decision_pre_dispatch"),
                    )
                c3c.close(completed=False)
            finally:
                st3.close()

    def test_r4_engineer_default_auto_nonce_pre_dispatch_cancel_budget_and_distinct_new_calls(self):
        """AGCD R4 (R3-F02): invoke_engineer with production default request_nonce=None survives
        pre-dispatch cancel/deadline/SafePauseReached without nonce drift, fake BudgetExhausted,
        or orphan waiting tasks; distinct new calls & new analytical evidence are NOT falsely deduped."""
        import hashlib
        import sys
        import time
        import rea_antigravity_adapter as ag
        from rea_engineer_gateway import MODE_REVIEW_ONLY, default_engineer_policy, invoke_engineer
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted, SafePauseReached, request_safe_pause, request_safe_pause

        with tempfile.TemporaryDirectory(prefix="agcd-r4-eng-") as temp:
            root = Path(temp)
            target_file = root / "eng_r4.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"eng-r4\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            log_p = root / "eng_r4.log"
            eng_out = {
                "diagnosis": "Default nonce verified.",
                "critique": "Clean.",
                "evidence_refs": [1],
                "proposed_actions": [],
                "recommended_next_steps": ["Done"],
                "limitations": ["Fixture"],
            }
            br = root / "eng_r4_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        with log.open('a') as f: f.write(name + '\\n')\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':{MODEL!r},'role':'assistant-engineer','structured_output':{json.dumps(eng_out)},'usage':{{'total_tokens':15}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)

            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            real_popen = subprocess.Popen
            def _redir(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith("ankare_antigravity_mcp_bridge_v4.py"):
                    cmd = [cmd[0], str(br), *cmd[2:]]
                return real_popen(cmd, *a, **kw)

            for max_inv in (1, 2):
                log_p.write_text("", encoding="utf-8")
                eng_pol = default_engineer_policy(
                    sha, mode=MODE_REVIEW_ONLY, profile=prof,
                    transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                )
                eng_pol["max_invocations"] = max_inv
                st = EvidenceStore(root / f"eng_{max_inv}.sqlite")
                reg = OperationRegistry()
                register_routing_operations(reg)
                auth = Authority("r4", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
                cfg = {"goal": "R4 default nonce", "engineer_policy": eng_pol}
                try:
                    # 1) Pre-dispatch cancel on mcp_dispatch_started (appends model_provider_event telemetry!)
                    c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    run_id = c1.run_id
                    ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                    orig_emit = ag.AntigravityMcpAdapter._emit_event
                    def _cancel_eng(self_ad, payload):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            c1.master.stop.set()
                        return orig_emit(self_ad, payload)
                    with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _cancel_eng), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(AnalysisStopped):
                            invoke_engineer(c1, "Auto nonce check", focus_refs=[ev1])
                    self.assertEqual(st.read(run_id, c1.master.digest, "engineer_invocation_failed"), [])
                    self.assertTrue(st.read(run_id, c1.master.digest, "model_provider_event"))
                    c1.close(completed=False)
                    self.assertEqual(c1.journal.run(run_id)["state"], "paused")

                    # 2) Pre-dispatch wall_deadline (BudgetExhausted) & SafePauseReached also keep logical key stable!
                    c2 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    def _wall_eng(self_ad, payload):
                        if isinstance(payload, dict) and payload.get("phase") == "prepare_catalog_confirmed" and self_ad._observer is not None:
                            c2.wall_deadline = time.time() - 1.0
                        return orig_emit(self_ad, payload)
                    with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _wall_eng), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(BudgetExhausted):
                            invoke_engineer(c2, "Auto nonce check", focus_refs=[ev1])
                    self.assertEqual(st.read(run_id, c2.master.digest, "engineer_invocation_failed"), [])
                    c2.close(completed=False)
                    self.assertEqual(c2.journal.run(run_id)["state"], "paused")

                    # 2b) Pre-dispatch SafePauseReached (real request_safe_pause -> appends operator_pause_requested
                    #     and operator_safe_pause_reached to evidence!) must ALSO keep auto-nonce stable!
                    c2b = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                         window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    def _safe_pause_eng(self_ad, payload):
                        if isinstance(payload, dict) and payload.get("phase") == "prepare_catalog_confirmed":
                            request_safe_pause(root / f"eng_{max_inv}.sqlite", run_id, reason="r4_eng_safe_pause")
                        return orig_emit(self_ad, payload)
                    with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _safe_pause_eng), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(SafePauseReached):
                            invoke_engineer(c2b, "Auto nonce check", focus_refs=[ev1])
                    self.assertEqual(st.read(run_id, c2b.master.digest, "engineer_invocation_failed"), [])
                    self.assertTrue(st.read(run_id, c2b.master.digest, "operator_safe_pause_reached"))
                    c2b.close(completed=False)
                    self.assertEqual(c2b.journal.run(run_id)["state"], "paused")

                    # 3) Resume with request_nonce=None -> reuses exact admission & routing-call task, 0 orphans!
                    c3 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                        window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        res1 = invoke_engineer(c3, "Auto nonce check", focus_refs=[ev1])
                    self.assertEqual(res1["proposal"]["diagnosis"], "Default nonce verified.")
                    tasks_after = c3.journal.tasks(run_id)
                    self.assertEqual(len(tasks_after), 1)
                    self.assertEqual(next(iter(tasks_after.values()))["state"], "completed")
                    self.assertEqual(log_p.read_text().splitlines().count("antigravity_complete"), 1)

                    if max_inv == 2:
                        # 4) After Call 1 succeeded (engineer_proposal written), a 2nd user call with
                        #    request_nonce=None MUST NOT be falsely deduped!
                        with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                            res2 = invoke_engineer(c3, "Auto nonce check", focus_refs=[ev1])
                        self.assertNotEqual(res2["proposal_ref"], res1["proposal_ref"])
                        self.assertEqual(res2["invocation_ordinal"], 2)
                        self.assertEqual(log_p.read_text().splitlines().count("antigravity_complete"), 2)
                    c3.close(completed=True)
                    self.assertEqual(c3.journal.run(run_id)["state"], "completed")
                finally:
                    st.close()

            # 5) Explicit fixed request_nonce stays strictly idempotent even after new analytical evidence!
            eng_pol3 = default_engineer_policy(
                sha, mode=MODE_REVIEW_ONLY, profile=prof,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            eng_pol3["max_invocations"] = 3
            st3 = EvidenceStore(root / "eng_idem.sqlite")
            reg3 = OperationRegistry()
            register_routing_operations(reg3)
            auth3 = Authority("r4", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            cfg3 = {"goal": "R4 idempotence vs new evidence", "engineer_policy": eng_pol3}
            log_p.write_text("", encoding="utf-8")
            try:
                ci = RunCoordinator(target_file, st3, reg3, auth3, configuration=cfg3,
                                    window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                ev_a = ci.once("seed", lambda: ci.master.record("operator", "header_observation", {"ok": True}))
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    r_fixed1 = invoke_engineer(ci, "Fixed nonce", focus_refs=[ev_a], request_nonce="explicit-n1")
                    # Add new real analytical evidence
                    ci.master.record("analyst", "tool_result", {"action": {"operation": "strings"}, "result": {"ok": True}})
                    r_fixed2 = invoke_engineer(ci, "Fixed nonce", focus_refs=[ev_a], request_nonce="explicit-n1")
                    # Distinct default-nonce call after new analytical evidence runs as a new call!
                    r_auto_new = invoke_engineer(ci, "Fixed nonce", focus_refs=[ev_a], request_nonce=None)
                self.assertEqual(r_fixed1, r_fixed2)
                self.assertNotEqual(r_auto_new["proposal_ref"], r_fixed1["proposal_ref"])
                self.assertEqual(log_p.read_text().splitlines().count("antigravity_complete"), 2)
                ci.close(completed=True)
            finally:
                st3.close()

    def test_r4_engineer_post_dispatch_fail_closed_and_concurrent_resume(self):
        """AGCD R4: Post-Popen cancel on invoke_engineer (both request_nonce=None and fixed nonce)
        MUST fail closed on resume even though model_provider_stop was appended; concurrent resume
        never double-dispatches."""
        import hashlib
        import threading
        import time
        import rea_antigravity_adapter as ag
        from rea_engineer_gateway import MODE_REVIEW_ONLY, default_engineer_policy, invoke_engineer
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory(prefix="agcd-r4-eng-fc-") as temp:
            root = Path(temp)
            target_file = root / "eng_fc.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"eng-fc\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            log_p = root / "eng_fc.log"
            mode_p = root / "eng_fc_mode.txt"
            mode_p.write_text("hang", encoding="utf-8")
            eng_out = {
                "diagnosis": "Concurrent verified.",
                "critique": "Clean.",
                "evidence_refs": [1],
                "proposed_actions": [],
                "recommended_next_steps": ["Done"],
                "limitations": ["Fixture"],
            }
            br = root / "eng_fc_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys, time\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                f"mode = Path({str(mode_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        with log.open('a') as f: f.write(name + '\\n')\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                "            m = mode.read_text().strip()\n"
                "            if m == 'hang':\n"
                "                time.sleep(2.0)\n"
                "            elif m == 'slow_ok':\n"
                "                time.sleep(0.25)\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':{MODEL!r},'role':'assistant-engineer','structured_output':{json.dumps(eng_out)},'usage':{{'total_tokens':15}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)

            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            real_popen = subprocess.Popen
            def _redir(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith("ankare_antigravity_mcp_bridge_v4.py"):
                    cmd = [cmd[0], str(br), *cmd[2:]]
                return real_popen(cmd, *a, **kw)

            for nonce_val in (None, "fixed-post-1"):
                log_p.write_text("", encoding="utf-8")
                mode_p.write_text("hang", encoding="utf-8")
                eng_pol = default_engineer_policy(
                    sha, mode=MODE_REVIEW_ONLY, profile=prof,
                    transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                )
                eng_pol["max_invocations"] = 2
                st = EvidenceStore(root / f"post_{nonce_val}.sqlite")
                reg = OperationRegistry()
                register_routing_operations(reg)
                auth = Authority("r4", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
                cfg = {"goal": "Post-Popen fail-closed", "engineer_policy": eng_pol}
                try:
                    c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg,
                                        window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 131072})
                    run_id = c1.run_id
                    ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                    c1.wall_deadline = time.time() + 0.25
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(InferenceUnresolved):
                            invoke_engineer(c1, "Post-Popen check", focus_refs=[ev1], request_nonce=nonce_val)
                    c1.close(completed=False)
                    self.assertEqual(c1.journal.run(run_id)["state"], "approval_required")
                    self.assertEqual(log_p.read_text().splitlines().count("antigravity_complete"), 1)

                    # Resume MUST refuse resend even though model_provider_stop & engineer_invocation_failed were written!
                    mode_p.write_text("ok", encoding="utf-8")
                    c2 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg,
                                        window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 131072})
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(RecoveryRequired):
                            invoke_engineer(c2, "Post-Popen check", focus_refs=[ev1], request_nonce=nonce_val)
                    self.assertEqual(log_p.read_text().splitlines().count("antigravity_complete"), 1)
                    c2.close(completed=False)
                finally:
                    st.close()

            # Concurrent two-thread resume on same invoke_engineer(request_nonce=None) -> at most 1 complete spawn!
            log_p.write_text("", encoding="utf-8")
            mode_p.write_text("slow_ok", encoding="utf-8")
            eng_pol_c = default_engineer_policy(
                sha, mode=MODE_REVIEW_ONLY, profile=prof,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            eng_pol_c["max_invocations"] = 2
            stc = EvidenceStore(root / "eng_conc.sqlite")
            regc = OperationRegistry()
            register_routing_operations(regc)
            authc = Authority("r4", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            cfgc = {"goal": "Concurrent resume", "engineer_policy": eng_pol_c}
            try:
                cc = RunCoordinator(target_file, stc, regc, authc, configuration=cfgc,
                                    window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                evc = cc.once("seed", lambda: cc.master.record("operator", "header_observation", {"ok": True}))
                barrier = threading.Barrier(2)
                outcomes = []
                def _worker():
                    try:
                        barrier.wait(timeout=5)
                        r = invoke_engineer(cc, "Concurrent call", focus_refs=[evc])
                        outcomes.append(("ok", r["proposal_ref"]))
                    except BaseException as exc:
                        outcomes.append(("err", type(exc).__name__))
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    t1 = threading.Thread(target=_worker)
                    t2 = threading.Thread(target=_worker)
                    t1.start(); t2.start()
                    t1.join(timeout=15); t2.join(timeout=15)
                self.assertEqual(len(outcomes), 2)
                self.assertEqual(log_p.read_text().splitlines().count("antigravity_complete"), 1)
                self.assertTrue(any(k == "ok" for k, _ in outcomes))
                cc.close(completed=True)
            finally:
                stc.close()

    def test_r4_prepared_proof_cleanup_on_all_exit_paths_and_observer_cancel(self):
        """AGCD R4 (R3-F03): Direct adapter.complete() internal prepare() and direct adapter.prepare()
        observer cancellation / error clean _prepared_proof on ALL exit paths."""
        import rea_antigravity_adapter as ag
        from rea_inference import ProviderRejected
        from rea_orchestrator import AnalysisStopped

        # 1) Direct complete() internal prepare observer cancel (Adv-R3-9 exact path)
        a = adapter()
        def _stop_on_confirm(ev):
            if ev.get("phase") == "prepare_catalog_confirmed":
                raise AnalysisStopped("Stopped on confirm")
        with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}), \
             patch.object(ag, "mcp_call") as mc:
            with a.observing(_stop_on_confirm):
                with self.assertRaises(AnalysisStopped):
                    a.complete(envelope(), SCHEMA_ONE)
            mc.assert_not_called()
            self.assertIsNone(a._prepared_proof)
            phases = []
            with patch.object(ag, "mcp_call", return_value=scripted_result()), \
                 a.observing(lambda ev: phases.append(ev.get("phase"))):
                a.complete(envelope(), SCHEMA_ONE)
            self.assertEqual(phases, ["prepare_catalog_confirmed", "mcp_dispatch_started", "mcp_dispatch_completed"])
            self.assertIsNone(a._prepared_proof)

        # 2) Direct prepare() observer cancel leaves _prepared_proof=None
        a2 = adapter()
        with patch.object(ag, "list_models", return_value={MODEL: "Sonnet"}):
            with a2.observing(_stop_on_confirm):
                with self.assertRaises(AnalysisStopped):
                    a2.prepare()
        self.assertIsNone(a2._prepared_proof)

        # 3) All failure exit paths from internal prepare() clear _prepared_proof
        for exc_obj in (
            AnalysisStopped("stopped"),
            InferenceNotSent("not sent"),
            ProviderRejected("rejected"),
            RuntimeError("unexpected"),
        ):
            a3 = adapter()
            with patch.object(ag, "list_models", side_effect=exc_obj):
                with self.assertRaises(type(exc_obj)):
                    a3.complete(envelope(), SCHEMA_ONE)
            self.assertIsNone(a3._prepared_proof)

    def test_r4_real_cli_engineer_default_nonce_and_critic_followup_replan_resume(self):
        """AGCD R4: Real rea_engineer_cli.main(['invoke', ...]) with default --nonce=None AND
        real LlmAnalysis.complete_critic_followup() replanning survive pre-dispatch cancel & resume."""
        import hashlib
        import io
        from contextlib import redirect_stdout, redirect_stderr
        import rea_antigravity_adapter as ag
        import rea_engineer_cli as eng_cli
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_engineer_gateway import MODE_REVIEW_ONLY, default_engineer_policy
        from rea_llm_orchestration import LlmAnalysis
        from rea_operations import fingerprint
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator

        with tempfile.TemporaryDirectory(prefix="agcd-r4-cli-replan-") as temp:
            root = Path(temp)
            target_file = root / "cli_replan.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"cli-replan\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            eng_log = root / "cli_eng.log"
            eng_out = {
                "diagnosis": "CLI default nonce verified.",
                "critique": "Clean.",
                "evidence_refs": [1],
                "proposed_actions": [],
                "recommended_next_steps": ["Done"],
                "limitations": ["Fixture"],
            }
            from rea_antigravity_accounts import expected_account_binding
            exp_cli = expected_account_binding("cli.r4@example.invalid", label="R4 CLI", kind="normal")
            exp_cli_sha = exp_cli["account_sha256"]
            exp_cli_masked = exp_cli["masked_email"]
            br_eng = root / "br_cli_eng.py"
            br_eng.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"log = Path({str(eng_log)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        with log.open('a') as f: f.write(name + '\\n')\n"
                "        if name == 'antigravity_health':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'schema':'ankare.antigravity-health/2','status':'ready','authenticated':True,'account_status':'verified','account_verified':True,'account_sha256':{exp_cli_sha!r},'account_masked':{exp_cli_masked!r},'account_match':True,'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        elif name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':{MODEL!r},'role':'assistant-engineer','expected_account_sha256':{exp_cli_sha!r},'observed_account_sha256':{exp_cli_sha!r},'observed_account_masked':{exp_cli_masked!r},'account_verified':True,'structured_output':{json.dumps(eng_out)},'usage':{{'total_tokens':14}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br_eng.chmod(0o755)

            prof = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL, context=16384,
                bridge_path=str(ag.V5_BRIDGE.resolve()), bridge_sha256=ag.V5_BRIDGE_SHA256,
                expected_account=exp_cli,
            ))
            pid_key = fingerprint(prof)
            pol = validate_policy({
                "schema": SCHEMA,
                "target_sha256": sha,
                "roles": {
                    r: {"profile": pid_key, "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 3,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {pid_key: prof},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)
            eng_pol = default_engineer_policy(
                sha, mode=MODE_REVIEW_ONLY, profile=prof,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            eng_pol["max_invocations"] = 1

            # 1) Real rea_engineer_cli.main(['invoke', '--job-dir', ..., '--purpose', ...]) (default --nonce=None)
            job_dir = root / "job"
            job_dir.mkdir(mode=0o700)
            fake_engine = root / "fake_engine"
            fake_engine.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_engine.chmod(0o755)
            state_path = job_dir / "state.sqlite"
            from rea_agent_tools import AgentTools
            from rea_role_policy import NATIVE_DISPATCH_LIMIT
            roles_cli, _ = make_roles(pol, sha)
            tools_cli = AgentTools(fake_engine)
            reg_cli = registry_for(tools_cli, roles_cli)
            register_routing_operations(reg_cli)
            cfg_cli = configuration_for(tools_cli, roles_cli, "CLI default nonce R4", rounds=2)
            cfg_cli.update(
                role_policy=pol,
                role_models=roles_cli.identity,
                review_order="analysis_before_critic",
                native_dispatch_limit=NATIVE_DISPATCH_LIMIT,
                engineer_policy=eng_pol,
                workflow="rea.goal-static/1",
            )
            st_cli = EvidenceStore(state_path)
            c_cli = RunCoordinator(target_file, st_cli, reg_cli, local_authority(reg_cli),
                                   configuration=cfg_cli, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
            run_cli = c_cli.run_id
            ev_cli = c_cli.once("seed", lambda: c_cli.master.record("operator", "header_observation", {"ok": True}))
            c_cli.close(completed=False)
            tools_cli.close()
            st_cli.close()

            (job_dir / "role-policy.json").write_text(json.dumps(pol), encoding="utf-8")
            (job_dir / "role-policy.json").chmod(0o600)
            (job_dir / "engineer-policy.json").write_text(json.dumps(eng_pol), encoding="utf-8")
            (job_dir / "engineer-policy.json").chmod(0o600)
            run_json = {
                "run_id": run_cli,
                "target": str(target_file),
                "engine": str(fake_engine),
                "goal": "CLI default nonce R4",
                "provider": "lmstudio",
                "base": "http://127.0.0.1:1234",
                "model": "fixture-local",
                "role_policy": pol,
                "role_policy_sha256": fingerprint(pol),
                "engineer_policy": eng_pol,
                "engineer_policy_sha256": fingerprint(eng_pol),
                "native_dispatch_limit": NATIVE_DISPATCH_LIMIT,
            }
            (job_dir / "run.json").write_text(json.dumps(run_json), encoding="utf-8")
            (job_dir / "run.json").chmod(0o600)

            real_popen = subprocess.Popen
            def _redir_eng(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith(("ankare_antigravity_mcp_bridge_v4.py", "ankare_antigravity_mcp_bridge_v5.py")):
                    cmd = [cmd[0], str(br_eng), *cmd[2:]]
                return real_popen(cmd, *a, **kw)

            # Attempt 1 via real CLI with --nonce omitted (default None): pre-dispatch cancel on mcp_dispatch_started
            orig_emit = ag.AntigravityMcpAdapter._emit_event
            def _cancel_cli_once(self_ad, payload):
                if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                    raise AnalysisStopped("CLI pre-dispatch cancel")
                return orig_emit(self_ad, payload)
            out1, err1 = io.StringIO(), io.StringIO()
            with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _cancel_cli_once), \
                 patch.object(ag.subprocess, "Popen", side_effect=_redir_eng), \
                 redirect_stdout(out1), redirect_stderr(err1):
                with self.assertRaises(SystemExit) as sx:
                    eng_cli.main(["invoke", "--job-dir", str(job_dir), "--purpose", "CLI check", "--focus-refs", str(ev_cli)])
            self.assertEqual(sx.exception.code, 1)
            self.assertIn("AnalysisStopped", err1.getvalue())
            self.assertEqual(eng_log.read_text().splitlines(), ["antigravity_health"])

            # Attempt 2 via real CLI with --nonce omitted (default None): resumes cleanly under max_invocations=1!
            out2, err2 = io.StringIO(), io.StringIO()
            with patch.object(ag.subprocess, "Popen", side_effect=_redir_eng), \
                 redirect_stdout(out2), redirect_stderr(err2):
                eng_cli.main(["invoke", "--job-dir", str(job_dir), "--purpose", "CLI check", "--focus-refs", str(ev_cli)])
            cli_res = json.loads(out2.getvalue())
            self.assertEqual(cli_res["proposal"]["diagnosis"], "CLI default nonce verified.")
            self.assertEqual(eng_log.read_text().splitlines().count("antigravity_complete"), 1)
            st_chk = EvidenceStore(state_path)
            try:
                from rea_task_store import TaskStore
                ts_chk = TaskStore(st_chk)
                tasks_cli = ts_chk.tasks(run_cli)
                self.assertEqual(len(tasks_cli), 1)
                self.assertEqual(next(iter(tasks_cli.values()))["state"], "completed")
            finally:
                st_chk.close()

            # 2) Real LlmAnalysis.complete_critic_followup() replanning pre-dispatch cancel -> clean resume!
            replan_log = root / "replan.log"
            replan_dec = {
                "assessment": "insufficient",
                "rationale": "Decline further actions after inspecting critic #2.",
                "hypotheses": [],
                "evidence_refs": [1, 2],
                "actions": [],
                "claims": [],
                "missing_requirements": ["Done"],
            }
            br_rep = root / "br_replan.py"
            br_rep.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"log = Path({str(replan_log)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        with log.open('a') as f: f.write(name + '\\n')\n"
                "        if name == 'antigravity_health':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'schema':'ankare.antigravity-health/2','status':'ready','authenticated':True,'account_status':'verified','account_verified':True,'account_sha256':{exp_cli_sha!r},'account_masked':{exp_cli_masked!r},'account_match':True,'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        elif name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':{MODEL!r},'role':'planner','expected_account_sha256':{exp_cli_sha!r},'observed_account_sha256':{exp_cli_sha!r},'observed_account_masked':{exp_cli_masked!r},'account_verified':True,'structured_output':{json.dumps(replan_dec)},'usage':{{'total_tokens':16}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br_rep.chmod(0o755)
            st_rep = EvidenceStore(root / "replan.sqlite")
            roles_rp1, prep_rp1 = make_roles(pol, sha)
            reg_rp = registry_for(model=roles_rp1)
            register_routing_operations(reg_rp)
            cfg_rp = configuration_for(model=roles_rp1, goal="Replan R4")
            cfg_rp["role_models"] = roles_rp1.identity
            cfg_rp["role_policy"] = pol
            try:
                crp1 = RunCoordinator(target_file, st_rep, reg_rp, local_authority(reg_rp),
                                      configuration=cfg_rp, window_seconds=15, budgets={"model_calls": 6, "tokens": 524288})
                run_rp = crp1.run_id
                roles_rp1.bind(crp1, prep_rp1)
                tr_id = crp1.once("tr", lambda: crp1.master.record("analyst", "tool_result", {
                    "action": {"operation": "headers", "procedure": ""}, "result": {"engine": "readelf"},
                    "status": "observed", "limitations": [],
                }))
                critique = {
                    "assessment": "insufficient",
                    "rationale": "Observed headers #1; suggest functions.",
                    "hypotheses": [],
                    "evidence_refs": [tr_id],
                    "actions": [{"operation": "functions", "procedure": ""}],
                    "claims": [],
                }
                cr_id = crp1.once("cr", lambda: crp1.master.record("critic", "agent_decision", {
                    "role": "critic", "decision": critique, "model": MODEL, "transport": {}, "usage": {},
                }, [tr_id]))
                loop_rp1 = LlmAnalysis(crp1.master, roles_rp1, None, "Replan R4")
                pl_rp = roles_rp1.expected("planner")
                orig_rp_emit = pl_rp._emit_event
                def _cancel_replan(payload):
                    if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                        crp1.master.stop.set()
                    return orig_rp_emit(payload)
                def _redir_rep(cmd, *a, **kw):
                    if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith(("ankare_antigravity_mcp_bridge_v4.py", "ankare_antigravity_mcp_bridge_v5.py")):
                        cmd = [cmd[0], str(br_rep), *cmd[2:]]
                    return real_popen(cmd, *a, **kw)
                with patch.object(pl_rp, "_emit_event", side_effect=_cancel_replan), \
                     patch.object(ag.subprocess, "Popen", side_effect=_redir_rep):
                    with self.assertRaises(AnalysisStopped):
                        loop_rp1.complete_critic_followup(critique, cr_id)
                crp1.close(completed=False)
                self.assertEqual(crp1.journal.run(run_rp)["state"], "paused")

                roles_rp2, prep_rp2 = make_roles(pol, sha)
                crp2 = RunCoordinator(target_file, st_rep, reg_rp, local_authority(reg_rp), run_id=run_rp,
                                      configuration=cfg_rp, window_seconds=15, budgets={"model_calls": 6, "tokens": 524288})
                roles_rp2.bind(crp2, prep_rp2)
                loop_rp2 = LlmAnalysis(crp2.master, roles_rp2, None, "Replan R4")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir_rep):
                    loop_rp2.complete_critic_followup(critique, cr_id)
                self.assertEqual(loop_rp2.followup_state, "planner_declined_or_failed")
                self.assertEqual(st_rep.read(run_rp, crp2.master.digest, "model_failure"), [])
                self.assertEqual(replan_log.read_text().splitlines().count("antigravity_complete"), 1)
                crp2.close(completed=True)
                self.assertEqual(crp2.journal.run(run_rp)["state"], "completed")
            finally:
                st_rep.close()

    def test_r5_role_reassignment_chains_a_b_c_a_and_tight_budgets(self):
        """AGCD R5 (AGCD-R4-F01): Pre-dispatch abort + manual reassign_role_model across A->B->C->A
        at limit=1 (with budgets model_calls=1) and limit=2 cleanly supersedes prior proven-unstarted
        tasks without fake success, uses monotonic issued revision keys, and completes the run."""
        import hashlib
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_llm_orchestration import LlmAnalysis
        from rea_model_capabilities import LEGACY, enrich_profile
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_role_policy import AUTHORITY, ROLES, SCHEMA, make_roles, reassign_role_model, validate_policy
        from rea_run_coordinator import RunCoordinator

        MODEL_A = "claude-sonnet-4-6"
        MODEL_B = "gemini-4-neon-high"
        MODEL_C = "gemini-4-carbon-low"

        with tempfile.TemporaryDirectory(prefix="agcd-r5-role-chain-") as temp:
            root = Path(temp)
            target_file = root / "chain.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r5-role-chain\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            log_p = root / "chain_bridge.log"
            decision_obj = {
                "assessment": "insufficient",
                "rationale": "Checked header evidence #1.",
                "hypotheses": [],
                "evidence_refs": [1],
                "actions": [],
                "claims": [],
                "missing_requirements": ["Done"],
            }
            br = root / "chain_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        args = req['params'].get('arguments') or {}\n"
                "        with log.open('a') as f: f.write(f\"{name}:{args.get('model','')}\\n\")\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL_A!r}:'A',{MODEL_B!r}:'B',{MODEL_C!r}:'C'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            m = args.get('model') or {MODEL_A!r}\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':m,'role':'planner','structured_output':{json.dumps(decision_obj)},'usage':{{'total_tokens':20}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)

            def _prof(m):
                return enrich_profile(dict(
                    provider="antigravity", base=None, model=m, context=16384,
                    bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
                ))
            real_popen_ch = subprocess.Popen
            def _redir_ch(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith("ankare_antigravity_mcp_bridge_v4.py"):
                    cmd = [cmd[0], str(br), *cmd[2:]]
                return real_popen_ch(cmd, *a, **kw)

            for planner_limit in (1, 2):
                log_p.write_text("", encoding="utf-8")
                db_path = root / f"chain_lim{planner_limit}.sqlite"
                p_a, p_b, p_c = _prof(MODEL_A), _prof(MODEL_B), _prof(MODEL_C)
                pol = validate_policy(dict(
                    schema=SCHEMA, target_sha256=sha,
                    transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
                    profiles={"a": p_a},
                    roles={
                        r: dict(profile="a", mode="manual", locked=True,
                                reasoning=copy.deepcopy(LEGACY),
                                calls=planner_limit if r == "planner" else 1,
                                full_intervention=False, rule="manual-pinned")
                        for r in ROLES
                    },
                    authority=copy.deepcopy(AUTHORITY),
                ), sha)
                st = EvidenceStore(db_path)
                try:
                    roles0, prep0 = make_roles(pol, sha)
                    reg = registry_for(model=roles0)
                    register_routing_operations(reg)
                    cfg = configuration_for(model=roles0, goal="R5 role chain")
                    cfg["role_models"] = roles0.identity
                    cfg["role_policy"] = pol
                    # Tight model_calls=1 budget when planner_limit==1 to prove unused pre-dispatch reservation carries over!
                    budgets = {"model_calls": planner_limit, "tokens": 131072}

                    # Step 1: Model A pre-dispatch cancel
                    c1 = RunCoordinator(target_file, st, reg, local_authority(reg), configuration=cfg, window_seconds=15, budgets=budgets)
                    run_id = c1.run_id
                    roles0.bind(c1, prep0)
                    ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                    loop1 = LlmAnalysis(c1.master, roles0, None, "R5 role chain")
                    orig_emit = roles0.expected("planner")._emit_event
                    def _cancel_at_start(payload, stop=c1.master.stop, orig=orig_emit):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            stop.set()
                        return orig(payload)
                    with patch.object(roles0.expected("planner"), "_emit_event", side_effect=_cancel_at_start), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir_ch):
                        with self.assertRaises(AnalysisStopped):
                            loop1.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev1])
                    c1.close(completed=False)
                    self.assertEqual(c1.journal.run(run_id)["state"], "paused")

                    # Step 2: Reassign A -> B, pre-dispatch cancel on B
                    re_b = reassign_role_model(db_path, run_id, "planner", p_b, reason="r5_a_to_b")
                    roles_b, prep_b = make_roles(pol, sha)
                    c2 = RunCoordinator(target_file, st, reg, local_authority(reg), run_id=run_id, configuration=cfg, window_seconds=15, budgets=budgets)
                    roles_b.bind(c2, prep_b)
                    self.assertEqual(roles_b.remaining_calls("planner"), planner_limit)
                    loop2 = LlmAnalysis(c2.master, roles_b, None, "R5 role chain")
                    orig_b = roles_b.expected("planner")._emit_event
                    def _cancel_b(payload, stop=c2.master.stop, orig=orig_b):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            stop.set()
                        return orig(payload)
                    with patch.object(roles_b.expected("planner"), "_emit_event", side_effect=_cancel_b), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir_ch):
                        with self.assertRaises(AnalysisStopped):
                            loop2.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev1])
                    c2.close(completed=False)
                    self.assertEqual(c2.journal.run(run_id)["state"], "paused")
                    self.assertEqual(c2.journal.tasks(run_id)["decision/planner/0"]["state"], "waiting")
                    self.assertEqual(c2.journal.tasks(run_id)["decision/planner/0"]["attempts"], 0)

                    # Step 3: Reassign B -> C, pre-dispatch cancel on C
                    re_c = reassign_role_model(db_path, run_id, "planner", p_c, reason="r5_b_to_c")
                    roles_c, prep_c = make_roles(pol, sha)
                    c3 = RunCoordinator(target_file, st, reg, local_authority(reg), run_id=run_id, configuration=cfg, window_seconds=15, budgets=budgets)
                    roles_c.bind(c3, prep_c)
                    self.assertEqual(roles_c.remaining_calls("planner"), planner_limit)
                    loop3 = LlmAnalysis(c3.master, roles_c, None, "R5 role chain")
                    orig_c = roles_c.expected("planner")._emit_event
                    def _cancel_c(payload, stop=c3.master.stop, orig=orig_c):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            stop.set()
                        return orig(payload)
                    with patch.object(roles_c.expected("planner"), "_emit_event", side_effect=_cancel_c), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir_ch):
                        with self.assertRaises(AnalysisStopped):
                            loop3.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev1])
                    c3.close(completed=False)
                    self.assertEqual(c3.journal.run(run_id)["state"], "paused")

                    # Step 4: Reassign C -> A (back to original Model A!), resume and succeed!
                    re_a2 = reassign_role_model(db_path, run_id, "planner", p_a, reason="r5_c_back_to_a")
                    roles_a2, prep_a2 = make_roles(pol, sha)
                    c4 = RunCoordinator(target_file, st, reg, local_authority(reg), run_id=run_id, configuration=cfg, window_seconds=15, budgets=budgets)
                    roles_a2.bind(c4, prep_a2)
                    self.assertEqual(roles_a2.remaining_calls("planner"), planner_limit)
                    loop4 = LlmAnalysis(c4.master, roles_a2, None, "R5 role chain")
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir_ch):
                        val, dec_id = loop4.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev1])
                    self.assertIsInstance(val, dict)
                    self.assertIsInstance(dec_id, int)
                    self.assertEqual(c4.journal.run(run_id)["consumed"]["model_calls"], 1)
                    # Exactly 1 actual antigravity_complete spawn (on final Model A)!
                    spawns = [ln for ln in log_p.read_text().splitlines() if ln.startswith("antigravity_complete:")]
                    self.assertEqual(spawns, [f"antigravity_complete:{MODEL_A}"])
                    # Verify all 3 superseded tasks have audit-preserving ok=False, request_not_sent=True receipts (0 fake successes)
                    tasks = c4.journal.tasks(run_id)
                    routing_tasks = [(k, t) for k, t in tasks.items() if k.startswith("routing-call/")]
                    self.assertEqual(len(routing_tasks), 4)
                    sup_count = 0
                    ok_count = 0
                    for rk, rt in routing_tasks:
                        self.assertEqual(rt["state"], "completed")
                        rcpt = c4.journal.receipt(run_id, rk)
                        if rcpt.get("ok") is True:
                            ok_count += 1
                            self.assertEqual(rt["attempts"], 1)
                        else:
                            sup_count += 1
                            self.assertEqual(rt["attempts"], 0)
                            self.assertTrue(rcpt.get("request_not_sent"))
                            self.assertTrue(rcpt.get("superseded_pre_dispatch"))
                    self.assertEqual((sup_count, ok_count), (3, 1))
                    # Verify monotonic issued checkpoints
                    cp_keys = [
                        r[0] for r in c4.journal.db.execute(
                            "SELECT key FROM durable_checkpoints WHERE run=? AND key LIKE 'decision-response/decision/planner/0/issued-initial-%'",
                            (run_id,),
                        ).fetchall()
                    ]
                    self.assertIn("decision-response/decision/planner/0/issued-initial-1", cp_keys)
                    self.assertIn(f"decision-response/decision/planner/0/issued-initial-1-r{re_b['evidence_ref']}", cp_keys)
                    self.assertIn(f"decision-response/decision/planner/0/issued-initial-1-r{re_c['evidence_ref']}", cp_keys)
                    self.assertIn(f"decision-response/decision/planner/0/issued-initial-1-r{re_a2['evidence_ref']}", cp_keys)
                    c4.close(completed=True)
                    self.assertEqual(c4.journal.run(run_id)["state"], "completed")
                finally:
                    st.close()

    def test_r5_role_reassignment_v2_repair_closing_and_cross_provider(self):
        """AGCD R5: Verify v2 receipts (routing-v2 + negative_tasks/usage_summary), repair & closing
        pre-dispatch abort + manual reassignment, cross-provider offline reassignment (antigravity->lmstudio),
        and post-dispatch closing ambiguity staying fail-closed even after reassignment."""
        import hashlib
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_inference_receipts import SCHEMA as V2_SCHEMA, negative_tasks, usage_summary
        from rea_llm_orchestration import CLOSING_REVIEW, LlmAnalysis
        from rea_model_capabilities import LEGACY, enrich_profile, local_snapshot
        from rea_operations import fingerprint
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_role_policy import AUTHORITY, ROLES, SCHEMA, make_roles, reassign_role_model, validate_policy
        from rea_run_coordinator import RunCoordinator

        MODEL_A = "claude-sonnet-4-6"
        MODEL_B = "gemini-4-neon-high"

        with tempfile.TemporaryDirectory(prefix="agcd-r5-v2-rc-") as temp:
            root = Path(temp)
            target_file = root / "v2rc.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r5-v2rc\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            mode_p = root / "v2rc_mode.txt"
            mode_p.write_text("bad_then_ok", encoding="utf-8")
            good_dec = {
                "assessment": "insufficient",
                "rationale": "Verified evidence #1.",
                "hypotheses": [],
                "evidence_refs": [1],
                "actions": [],
                "claims": [],
                "missing_requirements": ["Done"],
            }
            bad_dec = {
                "assessment": "sufficient",
                "rationale": "Missing required citation.",
                "hypotheses": [],
                "evidence_refs": [],
                "actions": [],
                "claims": [],
                "missing_requirements": [],
            }
            br = root / "v2rc_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"mode_p = Path({str(mode_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        args = req['params'].get('arguments') or {}\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL_A!r}:'A',{MODEL_B!r}:'B'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            m = args.get('model') or {MODEL_A!r}\n"
                "            md = mode_p.read_text().strip()\n"
                f"            out = {json.dumps(bad_dec)} if md == 'bad' else {json.dumps(good_dec)}\n"
                "            sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':2,'result':{'content':[{'type':'text','text':json.dumps({'requested_model':m,'role':'critic','structured_output':out,'usage':{'total_tokens':18}})}],'isError':False}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)

            # Local offline LM Studio fixture HTTP server for cross-provider Antigravity -> LM Studio reassignment!
            lm_calls = []
            class _LMHandler(BaseHTTPRequestHandler):
                def log_message(self, fmt, *a):
                    pass
                def do_GET(self):
                    if self.path == "/api/v1/models":
                        body = json.dumps({"models": [{
                            "type": "llm",
                            "key": "local/r5-lm",
                            "size_bytes": 1000000,
                            "max_context_length": 131072,
                            "quantization": {"name": "Q4_K_M", "bits_per_weight": 4},
                            "loaded_instances": [{"id": "local/r5-lm", "config": {"context_length": 16384}}],
                        }]}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                def do_POST(self):
                    ln = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(ln)
                    lm_calls.append(self.path)
                    body = json.dumps({
                        "model": "local/r5-lm",
                        "choices": [{"message": {"content": json.dumps(good_dec)}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            srv = HTTPServer(("127.0.0.1", 0), _LMHandler)
            srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
            srv_thread.start()
            lm_base = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                p_a = enrich_profile(dict(
                    provider="antigravity", base=None, model=MODEL_A, context=16384,
                    bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
                ))
                p_b = enrich_profile(dict(
                    provider="antigravity", base=None, model=MODEL_B, context=16384,
                    bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
                ))
                from rea_role_policy import local_catalog
                p_lm = enrich_profile(local_catalog(lm_base)[0]["profile"])
                real_popen_v2 = subprocess.Popen
                def _redir_v2(cmd, *a, **kw):
                    if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith("ankare_antigravity_mcp_bridge_v4.py"):
                        cmd = [cmd[0], str(br), *cmd[2:]]
                    return real_popen_v2(cmd, *a, **kw)

                # 1) Cross-provider Antigravity -> LM Studio after pre-dispatch abort at limit=1!
                pol_xp = validate_policy(dict(
                    schema=SCHEMA, target_sha256=sha,
                    transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
                    profiles={"a": p_a},
                    roles={
                        r: dict(profile="a", mode="manual", locked=True,
                                reasoning=copy.deepcopy(LEGACY), calls=1,
                                full_intervention=False, rule="manual-pinned")
                        for r in ROLES
                    },
                    authority=copy.deepcopy(AUTHORITY),
                ), sha)
                db_xp = root / "xp.sqlite"
                st_xp = EvidenceStore(db_xp)
                try:
                    rx1, px1 = make_roles(pol_xp, sha)
                    reg_xp = registry_for(model=rx1)
                    register_routing_operations(reg_xp)
                    cfg_xp = configuration_for(model=rx1, goal="Cross-provider R5")
                    cfg_xp["role_models"] = rx1.identity
                    cfg_xp["role_policy"] = pol_xp
                    cx1 = RunCoordinator(target_file, st_xp, reg_xp, local_authority(reg_xp),
                                         configuration=cfg_xp, window_seconds=15, budgets={"model_calls": 1, "tokens": 131072})
                    run_xp = cx1.run_id
                    rx1.bind(cx1, px1)
                    ev_xp = cx1.once("seed", lambda: cx1.master.record("operator", "header_observation", {"ok": True}))
                    lx1 = LlmAnalysis(cx1.master, rx1, None, "Cross-provider R5")
                    orig_xp = rx1.expected("planner")._emit_event
                    def _cancel_xp(payload):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            cx1.master.stop.set()
                        return orig_xp(payload)
                    with patch.object(rx1.expected("planner"), "_emit_event", side_effect=_cancel_xp), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir_v2):
                        with self.assertRaises(AnalysisStopped):
                            lx1.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev_xp])
                    cx1.close(completed=False)
                    reassign_role_model(db_xp, run_xp, "planner", p_lm, reason="switch_ag_to_lmstudio")
                    rx2, px2 = make_roles(pol_xp, sha)
                    cx2 = RunCoordinator(target_file, st_xp, reg_xp, local_authority(reg_xp), run_id=run_xp,
                                         configuration=cfg_xp, window_seconds=15, budgets={"model_calls": 1, "tokens": 131072})
                    rx2.bind(cx2, px2)
                    lx2 = LlmAnalysis(cx2.master, rx2, None, "Cross-provider R5")
                    val_xp, _ = lx2.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev_xp])
                    self.assertIsInstance(val_xp, dict)
                    self.assertEqual(len(lm_calls), 1)
                    cx2.close(completed=True)
                    self.assertEqual(cx2.journal.run(run_xp)["state"], "completed")
                finally:
                    st_xp.close()

                # 2) Repair + Closing pre-dispatch abort + manual reassignment (A->B) cleanly completes!
                pol_rc = validate_policy(dict(
                    schema=SCHEMA, target_sha256=sha,
                    transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
                    profiles={"a": p_a},
                    roles={
                        r: dict(profile="a", mode="manual", locked=True,
                                reasoning=copy.deepcopy(LEGACY),
                                calls=2 if r in ("planner", "critic") else 1,
                                full_intervention=False, rule="manual-pinned")
                        for r in ROLES
                    },
                    authority=copy.deepcopy(AUTHORITY),
                ), sha)
                db_rc = root / "rc.sqlite"
                st_rc = EvidenceStore(db_rc)
                try:
                    # 2a) Repair pre-dispatch abort on Model A -> reassign A->B -> completes!
                    rr1, pr1 = make_roles(pol_rc, sha)
                    reg_rc = registry_for(model=rr1)
                    register_routing_operations(reg_rc)
                    cfg_rc = configuration_for(model=rr1, goal="Repair+Closing R5")
                    cfg_rc["role_models"] = rr1.identity
                    cfg_rc["role_policy"] = pol_rc
                    cr1 = RunCoordinator(target_file, st_rc, reg_rc, local_authority(reg_rc),
                                         configuration=cfg_rc, window_seconds=15, budgets={"model_calls": 4, "tokens": 524288})
                    run_rc = cr1.run_id
                    rr1.bind(cr1, pr1)
                    ev_rc = cr1.once("seed", lambda: cr1.master.record("operator", "header_observation", {"ok": True}))
                    lr1 = LlmAnalysis(cr1.master, rr1, None, "Repair+Closing R5")
                    mode_p.write_text("bad", encoding="utf-8")
                    call_num = [0]
                    orig_rc_emit = rr1.expected("critic")._emit_event
                    def _cancel_on_repair(payload):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            call_num[0] += 1
                            if call_num[0] == 2:
                                cr1.master.stop.set()
                        return orig_rc_emit(payload)
                    with patch.object(rr1.expected("critic"), "_emit_event", side_effect=_cancel_on_repair), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir_v2):
                        with self.assertRaises(AnalysisStopped):
                            lr1.decide("critic", "Review evidence", allowed_actions=[], required_refs=[ev_rc])
                    cr1.close(completed=False)
                    self.assertEqual(cr1.journal.run(run_rc)["state"], "paused")
                    mode_p.write_text("ok", encoding="utf-8")
                    reassign_role_model(db_rc, run_rc, "critic", p_b, reason="repair_a_to_b")
                    rr2, pr2 = make_roles(pol_rc, sha)
                    cr2 = RunCoordinator(target_file, st_rc, reg_rc, local_authority(reg_rc), run_id=run_rc,
                                         configuration=cfg_rc, window_seconds=15, budgets={"model_calls": 4, "tokens": 524288})
                    rr2.bind(cr2, pr2)
                    lr2 = LlmAnalysis(cr2.master, rr2, None, "Repair+Closing R5")
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir_v2):
                        val_rep, _ = lr2.decide("critic", "Review evidence", allowed_actions=[], required_refs=[ev_rc])
                    self.assertIsInstance(val_rep, dict)
                    self.assertEqual(
                        [e for e in st_rc.read(run_rc, sha, "model_repair_outcome") if e["payload"].get("state") == "unknown"],
                        [],
                    )
                    cr2.close(completed=True)
                    self.assertEqual(cr2.journal.run(run_rc)["state"], "completed")

                    # 2b) Closing review pre-dispatch abort on A -> reassign A->B -> succeeds!
                    db_cl = root / "closing_ok.sqlite"
                    st_cl = EvidenceStore(db_cl)
                    try:
                        rc1, pc1 = make_roles(pol_rc, sha)
                        cc1 = RunCoordinator(target_file, st_cl, reg_rc, local_authority(reg_rc),
                                             configuration=cfg_rc, window_seconds=15, budgets={"model_calls": 2, "tokens": 524288})
                        run_cl = cc1.run_id
                        rc1.bind(cc1, pc1)
                        ev_cl = cc1.once("seed", lambda: cc1.master.record("operator", "header_observation", {"ok": True}))
                        lc1 = LlmAnalysis(cc1.master, rc1, None, "Closing R5")
                        orig_cl = rc1.expected("critic")._emit_event
                        def _cancel_cl(payload):
                            if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                                cc1.master.stop.set()
                            return orig_cl(payload)
                        with patch.object(rc1.expected("critic"), "_emit_event", side_effect=_cancel_cl), \
                             patch.object(ag.subprocess, "Popen", side_effect=_redir_v2):
                            with self.assertRaises(AnalysisStopped):
                                lc1.decide("critic", CLOSING_REVIEW + " Final check", allowed_actions=[], required_refs=[ev_cl])
                        cc1.close(completed=False)
                        reassign_role_model(db_cl, run_cl, "critic", p_b, reason="closing_a_to_b")
                        rc2, pc2 = make_roles(pol_rc, sha)
                        cc2 = RunCoordinator(target_file, st_cl, reg_rc, local_authority(reg_rc), run_id=run_cl,
                                             configuration=cfg_rc, window_seconds=15, budgets={"model_calls": 2, "tokens": 524288})
                        rc2.bind(cc2, pc2)
                        lc2 = LlmAnalysis(cc2.master, rc2, None, "Closing R5")
                        with patch.object(ag.subprocess, "Popen", side_effect=_redir_v2):
                            val_cl, _ = lc2.decide("critic", CLOSING_REVIEW + " Final check", allowed_actions=[], required_refs=[ev_cl])
                        self.assertIsInstance(val_cl, dict)
                        cc2.close(completed=True)
                        self.assertEqual(cc2.journal.run(run_cl)["state"], "completed")
                    finally:
                        st_cl.close()

                    # 2c) Post-dispatch closing ambiguity (NO pre-dispatch proof) + reassign_role_model MUST STILL fail closed!
                    db_cl_fc = root / "closing_fc.sqlite"
                    st_cl_fc = EvidenceStore(db_cl_fc)
                    try:
                        rf1, pf1 = make_roles(pol_rc, sha)
                        cf1 = RunCoordinator(target_file, st_cl_fc, reg_rc, local_authority(reg_rc),
                                             configuration=cfg_rc, window_seconds=15, budgets={"model_calls": 4, "tokens": 524288})
                        run_fc = cf1.run_id
                        rf1.bind(cf1, pf1)
                        ev_fc = cf1.once("seed", lambda: cf1.master.record("operator", "header_observation", {"ok": True}))
                        req_fc = cf1.master.record("critic", "model_request", {"role": "critic"})
                        cf1.once("decision-response/decision/critic/0/issued-closure", lambda: {"request_id": req_fc})
                        cf1.close(completed=False)
                        reassign_role_model(db_cl_fc, run_fc, "critic", p_b, reason="cannot_bypass_closing_unknown")
                        rf2, pf2 = make_roles(pol_rc, sha)
                        cf2 = RunCoordinator(target_file, st_cl_fc, reg_rc, local_authority(reg_rc), run_id=run_fc,
                                             configuration=cfg_rc, window_seconds=15, budgets={"model_calls": 4, "tokens": 524288})
                        rf2.bind(cf2, pf2)
                        lf2 = LlmAnalysis(cf2.master, rf2, None, "Closing FC")
                        val_fc, _ = lf2.decide("critic", CLOSING_REVIEW + " Final check", allowed_actions=[], required_refs=[ev_fc])
                        self.assertIsNone(val_fc)
                        fails_fc = st_cl_fc.read(run_fc, sha, "model_failure")
                        self.assertTrue(any(f["payload"].get("reason") == "closing_response_unknown" for f in fails_fc))
                        cf2.close(completed=False)
                    finally:
                        st_cl_fc.close()
                finally:
                    st_rc.close()

                # 3) v2 receipt (routing-v2/) pre-dispatch abort -> supersede_pre_dispatch -> negative_tasks()==False & usage_summary()
                class _V2FakeAdapter:
                    def __init__(self, model_name):
                        self.model = model_name
                        self.provider = "antigravity"
                        self.context = 16384
                        self.output_tokens = 1024
                        self.max_calls = 4
                        self.request_timeout = 30
                        self.calls = 0
                        self._dispatch_seq = 0
                        self.unresolved = None
                        self._obs = []
                    @property
                    def identity(self):
                        return {"provider": "antigravity", "model": self.model, "receipt_schema": V2_SCHEMA, "decision_binding": "v2"}
                    def observing(self, fn):
                        from contextlib import contextmanager
                        @contextmanager
                        def _cm():
                            self._obs.append(fn)
                            try:
                                yield
                            finally:
                                self._obs.pop()
                        return _cm()
                    def prepare(self, check=lambda: None):
                        check()
                        return {"ready": True}
                    def complete(self, messages, schema=None, *, check=lambda: None, timeout=None):
                        check()
                        self._dispatch_seq += 1
                        self.calls += 1
                        term = {"schema": V2_SCHEMA, "model": self.model, "usage": {"input_tokens": 5, "output_tokens": 7, "total_tokens": 12, "output_tokens_details": {"reasoning_tokens": 0}}}
                        for obs in list(self._obs):
                            obs({"phase": "terminal_verified", "terminal_receipt": term})
                        return {"value": good_dec, "model": self.model, "transport": self.identity, "provenance": {"terminal_receipt": term}}

                db_v2 = root / "v2_sup.sqlite"
                st_v2 = EvidenceStore(db_v2)
                try:
                    from rea_role_models import RoleModels
                    from rea_operations import Authority, OperationRegistry
                    va = _V2FakeAdapter("v2-model-a")
                    vb = _V2FakeAdapter("v2-model-b")
                    rm_v2 = RoleModels({"planner": ("planner", va)}, {"planner": 1})
                    reg_v2 = OperationRegistry()
                    register_routing_operations(reg_v2, receipt_version=2)
                    auth_v2 = Authority("r5v2", {"local": {"operations": ["routing.inference", "routing.inference.v2"], "privileges": ["user"]}})
                    cfg_v2 = {"role_models": rm_v2.identity}
                    cv2 = RunCoordinator(target_file, st_v2, reg_v2, auth_v2, configuration=cfg_v2, window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    run_v2 = cv2.run_id
                    rm_v2.bind(cv2, lambda a, p, chk: a.prepare(check=chk))
                    ev_v2 = cv2.once("seed", lambda: cv2.master.record("operator", "header_observation", {"ok": True}))
                    msgs_v2 = [
                        {"role": "system", "content": "planner"},
                        {"role": "user", "content": json.dumps({"role": "planner", "instruction": "Plan"})},
                    ]
                    sch_v2 = {"type": "object"}
                    def _abort_v2():
                        raise AnalysisStopped("pre_dispatch_cancel_v2")
                    with self.assertRaises(AnalysisStopped):
                        rm_v2.complete(msgs_v2, sch_v2, check=_abort_v2)
                    # Find v2 task key (it recorded pre_claim_aborted; schedule/supersede via explicit TaskStore API!)
                    from rea_quality_routing import MeteredAdapter
                    ma = MeteredAdapter(va, cv2, {"id": "planner", "provider": "antigravity", "cost_per_call_micros": 0}, rm_v2.scope("planner", va), {}, lambda a, p, chk: a.prepare(check=chk), reserved=True)
                    tk_v2a = ma.inspect_dispatch_state(msgs_v2, sch_v2)["task_key"]
                    self.assertTrue(tk_v2a.startswith("routing-v2/"))
                    # Force add() + claim + pre_dispatch_aborted path to test routing-v2 waiting/0 supersession too:
                    from rea_inference_receipts import OP as V2_OP, binding_for
                    from rea_operations import Invocation
                    cv2.journal.add(run_v2, tk_v2a, cv2.specification(Invocation(V2_OP, binding_for(ma, msgs_v2, sch_v2)), ()))
                    self.assertIsNotNone(cv2.journal.proven_pre_dispatch_abort_info(run_v2, tk_v2a))
                    cv2.journal.supersede_pre_dispatch_task(run_v2, tk_v2a, cv2.owner, cv2.fence, {"role": "planner"}, [ev_v2], "Superseded v2 pre-dispatch")
                    self.assertFalse(negative_tasks(cv2.journal, run_v2))
                    # Now run vb on a separate v2 task and verify usage_summary + close(completed=True) -> completed!
                    mb = MeteredAdapter(vb, cv2, {"id": "planner", "provider": "antigravity", "cost_per_call_micros": 0}, rm_v2.scope("planner", vb) + "/override-2", {}, lambda a, p, chk: a.prepare(check=chk), reserved=True)
                    resp_vb = mb.complete(msgs_v2, sch_v2)
                    self.assertEqual(resp_vb["model"], "v2-model-b")
                    us = usage_summary(cv2.journal, run_v2)
                    self.assertEqual(us["verified_terminal_count"], 1)
                    self.assertEqual(len(us["not_sent"]), 1)
                    self.assertEqual(us["unknown"], [])
                    self.assertFalse(negative_tasks(cv2.journal, run_v2))
                    cv2.close(completed=True)
                    self.assertEqual(cv2.journal.run(run_v2)["state"], "completed")
                finally:
                    st_v2.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_r5_engineer_reassignment_chains_evidence_symmetry_and_cli_default_nonce(self):
        """AGCD R5 (AGCD-R4-F02): Verify engineer pre-dispatch cancel + intervening role_fallback_blocked /
        other-role model_provider_stop (request_nonce=None AND explicit nonce), engineer A->B->C->A chain
        at max_invocations=1 & 2, and real rea_engineer_cli default None reassignment resume."""
        import hashlib
        import io
        import sys
        import rea_antigravity_adapter as ag
        import rea_engineer_cli as eng_cli
        from rea_engineer_gateway import (
            MODE_REVIEW_ONLY,
            default_engineer_policy,
            invoke_engineer,
            reassign_engineer_model,
        )
        from rea_model_capabilities import enrich_profile
        from rea_operations import Authority, OperationRegistry
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted

        MODEL_A = "claude-sonnet-4-6"
        MODEL_B = "gemini-4-neon-high"
        MODEL_C = "gemini-4-carbon-low"

        with tempfile.TemporaryDirectory(prefix="agcd-r5-eng-") as temp:
            root = Path(temp)
            target_file = root / "eng_r5.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r5-eng\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            log_p = root / "eng_r5.log"
            eng_out = {
                "diagnosis": "R5 engineer verified.",
                "critique": "Clean.",
                "evidence_refs": [1],
                "proposed_actions": [],
                "recommended_next_steps": ["Done"],
                "limitations": ["Fixture"],
            }
            from rea_antigravity_accounts import expected_account_binding as _exp_bind_r5
            exp_r5 = _exp_bind_r5("cli.r5@example.invalid", label="R5 CLI", kind="normal")
            exp_r5_sha = exp_r5["account_sha256"]
            exp_r5_masked = exp_r5["masked_email"]
            br = root / "eng_r5_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        args = req['params'].get('arguments') or {}\n"
                "        with log.open('a') as f: f.write(f\"{name}:{args.get('model','')}\\n\")\n"
                "        if name == 'antigravity_health':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'schema':'ankare.antigravity-health/2','status':'ready','authenticated':True,'account_status':'verified','account_verified':True,'account_sha256':{exp_r5_sha!r},'account_masked':{exp_r5_masked!r},'account_match':True,'models':{{{MODEL_A!r}:'A',{MODEL_B!r}:'B',{MODEL_C!r}:'C'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        elif name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL_A!r}:'A',{MODEL_B!r}:'B',{MODEL_C!r}:'C'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            m = args.get('model') or {MODEL_A!r}\n"
                f"            payload = {{'requested_model':m,'role':'assistant-engineer','structured_output':{json.dumps(eng_out)},'usage':{{'total_tokens':16}}}}\n"
                "            if args.get('expected_account_sha256'):\n"
                f"                payload.update(expected_account_sha256={exp_r5_sha!r},observed_account_sha256={exp_r5_sha!r},observed_account_masked={exp_r5_masked!r},account_verified=True)\n"
                "            sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':2,'result':{'content':[{'type':'text','text':json.dumps(payload)}],'isError':False}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)

            def _prof(m):
                return enrich_profile(dict(
                    provider="antigravity", base=None, model=m, context=16384,
                    bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
                ))
            def _prof_v5(m):
                return enrich_profile(dict(
                    provider="antigravity", base=None, model=m, context=16384,
                    bridge_path=str(ag.V5_BRIDGE.resolve()), bridge_sha256=ag.V5_BRIDGE_SHA256,
                    expected_account=exp_r5,
                ))
            p_a, p_b, p_c = _prof(MODEL_A), _prof(MODEL_B), _prof(MODEL_C)
            p_a_v5, p_b_v5 = _prof_v5(MODEL_A), _prof_v5(MODEL_B)
            real_popen = subprocess.Popen
            def _redir(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith(("ankare_antigravity_mcp_bridge_v4.py", "ankare_antigravity_mcp_bridge_v5.py")):
                    cmd = [cmd[0], str(br), *cmd[2:]]
                return real_popen(cmd, *a, **kw)

            # 1) Intervening role_fallback_blocked + other-role model_provider_stop after pre-dispatch cancel
            #    works for BOTH request_nonce=None AND explicit request_nonce='fixed-1' at max_invocations=1!
            for nonce_val in (None, "fixed-1"):
                log_p.write_text("", encoding="utf-8")
                eng_pol = default_engineer_policy(
                    sha, mode=MODE_REVIEW_ONLY, profile=p_a,
                    transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                )
                eng_pol["max_invocations"] = 1
                db_p = root / f"ev_sym_{nonce_val}.sqlite"
                st = EvidenceStore(db_p)
                reg = OperationRegistry()
                register_routing_operations(reg)
                auth = Authority("r5e", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
                cfg = {"goal": "Evidence symmetry R5", "engineer_policy": eng_pol}
                try:
                    c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg, window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    run_id = c1.run_id
                    ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                    orig_emit = ag.AntigravityMcpAdapter._emit_event
                    def _cancel_eng(self_ad, payload):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            c1.master.stop.set()
                        return orig_emit(self_ad, payload)
                    with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _cancel_eng), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(AnalysisStopped):
                            invoke_engineer(c1, "Diagnose stall", focus_refs=[ev1], request_nonce=nonce_val)
                    c1.close(completed=False)

                    c2 = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg, window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    c2.master.record("model-router", "role_fallback_blocked", {"role": "critic", "block_reason": "auto_fallback_disabled"})
                    c2.master.record("routing-call/" + "9" * 64, "model_provider_stop", {"reason": "ProviderRejected", "role": "critic"})
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        res = invoke_engineer(c2, "Diagnose stall", focus_refs=[ev1], request_nonce=nonce_val)
                    self.assertEqual(res["proposal"]["diagnosis"], "R5 engineer verified.")
                    self.assertEqual(log_p.read_text().splitlines().count(f"antigravity_complete:{MODEL_A}"), 1)
                    # A subsequent distinct call at max_invocations=1 MUST hit BudgetExhausted!
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(BudgetExhausted):
                            invoke_engineer(c2, "Second distinct call", focus_refs=[ev1], request_nonce="distinct-2")
                    c2.close(completed=True)
                    self.assertEqual(c2.journal.run(run_id)["state"], "completed")
                finally:
                    st.close()

            # 2) Full Engineer A -> B -> C -> A chain at max_invocations=1 (both request_nonce=None and fixed 'n1')!
            for nonce_val in (None, "n1"):
                log_p.write_text("", encoding="utf-8")
                eng_pol = default_engineer_policy(
                    sha, mode=MODE_REVIEW_ONLY, profile=p_a,
                    transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                )
                eng_pol["max_invocations"] = 1
                db_p = root / f"eng_chain_{nonce_val}.sqlite"
                st = EvidenceStore(db_p)
                reg = OperationRegistry()
                register_routing_operations(reg)
                auth = Authority("r5ec", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
                cfg = {"goal": "Engineer chain R5", "engineer_policy": eng_pol}
                try:
                    c1 = RunCoordinator(target_file, st, reg, auth, configuration=cfg, window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    run_id = c1.run_id
                    ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                    orig_emit = ag.AntigravityMcpAdapter._emit_event
                    for step_prof in (None, p_b, p_c):
                        if step_prof is not None:
                            reassign_engineer_model(db_p, run_id, step_prof, reason="eng_chain_swap")
                            c_step = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg, window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                        else:
                            c_step = c1
                        def _cancel_step(self_ad, payload, stop=c_step.master.stop):
                            if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                                stop.set()
                            return orig_emit(self_ad, payload)
                        with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _cancel_step), \
                             patch.object(ag.subprocess, "Popen", side_effect=_redir):
                            with self.assertRaises(AnalysisStopped):
                                invoke_engineer(c_step, "Chain review", focus_refs=[ev1], request_nonce=nonce_val)
                        c_step.close(completed=False)
                    # Back to A!
                    reassign_engineer_model(db_p, run_id, p_a, reason="eng_back_to_a")
                    c_fin = RunCoordinator(target_file, st, reg, auth, run_id=run_id, configuration=cfg, window_seconds=15, budgets={"model_calls": 4, "tokens": 131072})
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        res_fin = invoke_engineer(c_fin, "Chain review", focus_refs=[ev1], request_nonce=nonce_val)
                    self.assertEqual(res_fin["model"], MODEL_A)
                    self.assertEqual(res_fin["invocation_ordinal"], 1)
                    spawns = [ln for ln in log_p.read_text().splitlines() if ln.startswith("antigravity_complete:")]
                    self.assertEqual(spawns, [f"antigravity_complete:{MODEL_A}"])
                    c_fin.close(completed=True)
                    self.assertEqual(c_fin.journal.run(run_id)["state"], "completed")
                finally:
                    st.close()

            # 3) Real rea_engineer_cli default request_nonce=None pre-dispatch cancel -> reassign -> CLI resume!
            from contextlib import redirect_stderr, redirect_stdout
            from rea_agent_tools import AgentTools
            from rea_durable_analysis import configuration_for as _cfg_for, local_authority as _loc_auth, registry_for as _reg_for
            from rea_operations import fingerprint as _fp
            from rea_role_policy import (
                AUTHORITY as _AUTH,
                NATIVE_DISPATCH_LIMIT as _NDL,
                ROLES as _ROLES,
                SCHEMA as _RSCH,
                make_roles as _mk_roles,
                validate_policy as _vpol,
            )
            from rea_model_capabilities import LEGACY as _LEG

            log_p.write_text("", encoding="utf-8")
            job_dir = root / "cli_job_r5"
            job_dir.mkdir()
            db_cli = job_dir / "state.sqlite"
            fake_eng_r5 = root / "fake_eng_r5"
            fake_eng_r5.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_eng_r5.chmod(0o755)
            eng_pol_cli = default_engineer_policy(
                sha, mode=MODE_REVIEW_ONLY, profile=p_a_v5,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            eng_pol_cli["max_invocations"] = 1
            pol_cli = _vpol({
                "schema": _RSCH, "target_sha256": sha,
                "roles": {
                    r: {"profile": "p_a", "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(_LEG), "calls": 1,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in _ROLES
                },
                "profiles": {"p_a": p_a_v5},
                "authority": copy.deepcopy(_AUTH),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)
            roles_cli, _ = _mk_roles(pol_cli, sha)
            tools_cli = AgentTools(fake_eng_r5)
            reg_cli = _reg_for(tools_cli, roles_cli)
            register_routing_operations(reg_cli)
            cfg_cli = _cfg_for(tools_cli, roles_cli, "CLI R5 reassign", rounds=2)
            cfg_cli.update(
                role_policy=pol_cli,
                role_models=roles_cli.identity,
                review_order="analysis_before_critic",
                native_dispatch_limit=_NDL,
                engineer_policy=eng_pol_cli,
                workflow="rea.goal-static/1",
            )
            st_cli = EvidenceStore(db_cli)
            try:
                cc1 = RunCoordinator(target_file, st_cli, reg_cli, _loc_auth(reg_cli), configuration=cfg_cli, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                run_cli = cc1.run_id
                ev_cli = cc1.once("seed", lambda: cc1.master.record("operator", "header_observation", {"ok": True}))
                cc1.close(completed=False)
            finally:
                tools_cli.close()
                st_cli.close()
            (job_dir / "engineer-policy.json").write_text(json.dumps(eng_pol_cli), encoding="utf-8")
            (job_dir / "engineer-policy.json").chmod(0o600)
            (job_dir / "role-policy.json").write_text(json.dumps(pol_cli), encoding="utf-8")
            (job_dir / "role-policy.json").chmod(0o600)
            (job_dir / "run.json").write_text(json.dumps({
                "run_id": run_cli, "target": str(target_file),
                "engine": str(fake_eng_r5), "goal": "CLI R5 reassign",
                "provider": "lmstudio", "base": "http://127.0.0.1:1234", "model": "fixture-local",
                "role_policy": pol_cli, "role_policy_sha256": _fp(pol_cli),
                "engineer_policy": eng_pol_cli, "engineer_policy_sha256": _fp(eng_pol_cli),
                "native_dispatch_limit": _NDL,
            }), encoding="utf-8")
            (job_dir / "run.json").chmod(0o600)

            orig_cli_emit = ag.AntigravityMcpAdapter._emit_event
            def _cancel_cli(self_ad, payload):
                if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                    raise AnalysisStopped("cli_pre_dispatch_cancel")
                return orig_cli_emit(self_ad, payload)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _cancel_cli), \
                 patch.object(ag.subprocess, "Popen", side_effect=_redir), \
                 redirect_stdout(out_buf), redirect_stderr(err_buf):
                with self.assertRaises(SystemExit) as sx_r5:
                    eng_cli.main([
                        "invoke", "--job-dir", str(job_dir),
                        "--purpose", "CLI R5 review", "--focus-refs", str(ev_cli),
                    ])
            self.assertEqual(sx_r5.exception.code, 1)
            reassign_engineer_model(db_cli, run_cli, p_b_v5, reason="cli_reassign_a_to_b")
            out_buf2 = io.StringIO()
            err_buf2 = io.StringIO()
            with patch.object(ag.subprocess, "Popen", side_effect=_redir), \
                 redirect_stdout(out_buf2), redirect_stderr(err_buf2):
                eng_cli.main([
                    "invoke", "--job-dir", str(job_dir),
                    "--purpose", "CLI R5 review", "--focus-refs", str(ev_cli),
                ])
            cli_payload = json.loads(out_buf2.getvalue())
            self.assertEqual(cli_payload["model"], MODEL_B)
            self.assertEqual(cli_payload["invocation_ordinal"], 1)

    def test_r5_fail_closed_post_dispatch_ambiguity_stale_fence_and_unproven_waiting(self):
        """AGCD R5: Strict fail-closed verification — post-dispatch unknown NEVER refunds budget or
        gets superseded pre-dispatch; engineer unknown stays blocked even if other roles write
        role_fallback_blocked/tool_result; unproven waiting/0 and stale fence are strictly refused."""
        import hashlib
        import sys
        import time
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_engineer_gateway import (
            MODE_REVIEW_ONLY,
            default_engineer_policy,
            invoke_engineer,
            reassign_engineer_model,
        )
        from rea_inference import InferenceUnresolved
        from rea_llm_orchestration import LlmAnalysis
        from rea_model_capabilities import LEGACY, enrich_profile
        from rea_operations import Authority, Invocation, OperationRegistry
        from rea_orchestrator import EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_role_policy import AUTHORITY, ROLES, SCHEMA, make_roles, reassign_role_model, validate_policy
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted, OwnershipLost, RecoveryRequired

        MODEL_A = "claude-sonnet-4-6"
        MODEL_B = "gemini-4-neon-high"

        with tempfile.TemporaryDirectory(prefix="agcd-r5-fc-") as temp:
            root = Path(temp)
            target_file = root / "fc_r5.bin"
            target_file.write_bytes(b"\x7fELF" + bytes(60) + b"r5-fc\x00")
            sha = hashlib.sha256(target_file.read_bytes()).hexdigest()
            mode_p = root / "fc_mode.txt"
            mode_p.write_text("hang", encoding="utf-8")
            log_p = root / "fc.log"
            dec_ok = {
                "assessment": "insufficient",
                "rationale": "Checked #1.",
                "hypotheses": [],
                "evidence_refs": [1],
                "actions": [],
                "claims": [],
                "missing_requirements": ["Done"],
            }
            eng_ok = {
                "diagnosis": "OK",
                "critique": "Clean",
                "evidence_refs": [1],
                "proposed_actions": [],
                "recommended_next_steps": ["Done"],
                "limitations": ["Fixture"],
            }
            br = root / "fc_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys, time\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                f"mode_p = Path({str(mode_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        args = req['params'].get('arguments') or {}\n"
                "        with log.open('a') as f: f.write(f\"{name}:{args.get('model','')}\\n\")\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL_A!r}:'A',{MODEL_B!r}:'B'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                "            if mode_p.read_text().strip() == 'hang':\n"
                "                time.sleep(2.0)\n"
                f"            m = args.get('model') or {MODEL_A!r}\n"
                "            role = args.get('role') or 'planner'\n"
                f"            out = {json.dumps(eng_ok)} if role == 'assistant-engineer' else {json.dumps(dec_ok)}\n"
                "            sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':2,'result':{'content':[{'type':'text','text':json.dumps({'requested_model':m,'role':role,'structured_output':out,'usage':{'total_tokens':15}})}],'isError':False}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)

            def _prof(m):
                return enrich_profile(dict(
                    provider="antigravity", base=None, model=m, context=16384,
                    bridge_path=str(DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
                ))
            p_a, p_b = _prof(MODEL_A), _prof(MODEL_B)
            real_popen_fc = subprocess.Popen
            def _redir_fc(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith("ankare_antigravity_mcp_bridge_v4.py"):
                    cmd = [cmd[0], str(br), *cmd[2:]]
                return real_popen_fc(cmd, *a, **kw)

            # 1) RoleModels post-Popen unknown MUST NOT refund limit=1 after reassign_role_model!
            pol = validate_policy(dict(
                schema=SCHEMA, target_sha256=sha,
                transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
                profiles={"a": p_a},
                roles={
                    r: dict(profile="a", mode="manual", locked=True,
                            reasoning=copy.deepcopy(LEGACY), calls=1,
                            full_intervention=False, rule="manual-pinned")
                    for r in ROLES
                },
                authority=copy.deepcopy(AUTHORITY),
            ), sha)
            db_r = root / "role_unk.sqlite"
            st_r = EvidenceStore(db_r)
            try:
                r1, pr1 = make_roles(pol, sha)
                reg_r = registry_for(model=r1)
                register_routing_operations(reg_r)
                cfg_r = configuration_for(model=r1, goal="Role unknown FC")
                cfg_r["role_models"] = r1.identity
                cfg_r["role_policy"] = pol
                c1 = RunCoordinator(target_file, st_r, reg_r, local_authority(reg_r), configuration=cfg_r,
                                    window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                run_r = c1.run_id
                r1.bind(c1, pr1)
                ev_r = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                c1.wall_deadline = time.time() + 0.25
                loop_r = LlmAnalysis(c1.master, r1, None, "Role unknown FC")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir_fc):
                    with self.assertRaises(InferenceUnresolved):
                        loop_r.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev_r])
                c1.close(completed=False)
                self.assertEqual(c1.journal.run(run_r)["state"], "approval_required")

                reassign_role_model(db_r, run_r, "planner", p_b, reason="cannot_refund_unknown")
                mode_p.write_text("ok", encoding="utf-8")
                r2, pr2 = make_roles(pol, sha)
                c2 = RunCoordinator(target_file, st_r, reg_r, local_authority(reg_r), run_id=run_r, configuration=cfg_r,
                                    window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                r2.bind(c2, pr2)
                # Unknown task MUST STILL consume the 1 planner call slot!
                self.assertEqual(r2.remaining_calls("planner"), 0)
                unk_tids = [k for k, t in c2.journal.tasks(run_r).items() if k.startswith("routing-call/") and t["state"] == "unknown"]
                self.assertEqual(len(unk_tids), 1)
                # supersede_pre_dispatch_task MUST refuse unknown task!
                with self.assertRaises(RecoveryRequired):
                    c2.journal.supersede_pre_dispatch_task(run_r, unk_tids[0], c2.owner, c2.fence, {}, [ev_r], "forged")
                # And stale fence MUST raise OwnershipLost!
                with self.assertRaises(OwnershipLost):
                    c2.journal.supersede_pre_dispatch_task(run_r, unk_tids[0], c2.owner, c2.fence - 1, {}, [ev_r], "stale")
                # Attempting planner on Model B at limit=1 MUST raise BudgetExhausted!
                loop_r2 = LlmAnalysis(c2.master, r2, None, "Role unknown FC")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir_fc):
                    with self.assertRaises(BudgetExhausted):
                        loop_r2.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev_r])
                c2.close(completed=False)
            finally:
                st_r.close()

            # 2) Engineer post-Popen unknown MUST stay blocked even when another role writes role_fallback_blocked/tool_result,
            #    AND MUST NOT refund max_invocations=1 after reassign_engineer_model!
            mode_p.write_text("hang", encoding="utf-8")
            log_p.write_text("", encoding="utf-8")
            eng_pol = default_engineer_policy(
                sha, mode=MODE_REVIEW_ONLY, profile=p_a,
                transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            )
            eng_pol["max_invocations"] = 1
            db_e = root / "eng_unk.sqlite"
            st_e = EvidenceStore(db_e)
            reg_e = OperationRegistry()
            register_routing_operations(reg_e)
            auth_e = Authority("r5eu", {"local": {"operations": ["routing.inference"], "privileges": ["user"]}})
            cfg_e = {"goal": "Engineer unknown FC", "engineer_policy": eng_pol}
            try:
                ce1 = RunCoordinator(target_file, st_e, reg_e, auth_e, configuration=cfg_e,
                                     window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 131072})
                run_e = ce1.run_id
                ev_e = ce1.once("seed", lambda: ce1.master.record("operator", "header_observation", {"ok": True}))
                ce1.wall_deadline = time.time() + 0.25
                with patch.object(ag.subprocess, "Popen", side_effect=_redir_fc):
                    with self.assertRaises(InferenceUnresolved):
                        invoke_engineer(ce1, "Check unknown", focus_refs=[ev_e])
                ce1.close(completed=False)
                self.assertEqual(log_p.read_text().splitlines().count(f"antigravity_complete:{MODEL_A}"), 1)

                # Even after another role appends role_fallback_blocked AND tool_result, default-nonce resume MUST fail closed!
                mode_p.write_text("ok", encoding="utf-8")
                ce2 = RunCoordinator(target_file, st_e, reg_e, auth_e, run_id=run_e, configuration=cfg_e,
                                     window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 131072})
                ce2.master.record("model-router", "role_fallback_blocked", {"role": "critic", "block_reason": "auto_fallback_disabled"})
                ce2.master.record("analyst", "tool_result", {"action": {"operation": "headers"}, "result": {"ok": True}})
                with patch.object(ag.subprocess, "Popen", side_effect=_redir_fc):
                    with self.assertRaises(RecoveryRequired):
                        invoke_engineer(ce2, "Check unknown", focus_refs=[ev_e])
                self.assertEqual(log_p.read_text().splitlines().count(f"antigravity_complete:{MODEL_A}"), 1)
                ce2.close(completed=False)

                # After reassign_engineer_model at max_invocations=1, MUST hit BudgetExhausted (0 refund of unknown)!
                reassign_engineer_model(db_e, run_e, p_b, reason="cannot_refund_eng_unknown")
                ce3 = RunCoordinator(target_file, st_e, reg_e, auth_e, run_id=run_e, configuration=cfg_e,
                                     window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 131072})
                with patch.object(ag.subprocess, "Popen", side_effect=_redir_fc):
                    with self.assertRaises(BudgetExhausted):
                        invoke_engineer(ce3, "Check unknown", focus_refs=[ev_e])
                ce3.close(completed=False)
            finally:
                st_e.close()

            # 3) Unproven waiting/0 task (no fenced pre_dispatch_aborted/pre_claim_aborted event) MUST be refused!
            db_u = root / "unproven.sqlite"
            st_u = EvidenceStore(db_u)
            try:
                cu = RunCoordinator(target_file, st_u, reg_e, auth_e, configuration={"goal": "Unproven waiting"},
                                    window_seconds=15, budgets={"model_calls": 2, "tokens": 131072})
                ev_u = cu.once("seed", lambda: cu.master.record("operator", "header_observation", {"ok": True}))
                unproven_tk = "routing-call/" + "e" * 64
                cu.journal.add(cu.run_id, unproven_tk, cu.specification(
                    Invocation("routing.inference", {"request": "e" * 64, "profile": "planner"}), (),
                ))
                self.assertIsNone(cu.journal.proven_pre_dispatch_abort_info(cu.run_id, unproven_tk))
                with self.assertRaises(RecoveryRequired):
                    cu.journal.supersede_pre_dispatch_task(cu.run_id, unproven_tk, cu.owner, cu.fence, {}, [ev_u], "no_proof")
                cu.close(completed=False)
            finally:
                st_u.close()

    def test_r5_legacy_r4_checkpoint_same_model_diff_endpoint_429_401_and_live_refusal(self):
        """AGCD R5: Verify legacy R4 checkpoint carry-over (no reserved_charges/override_ref) when fenced
        pre-dispatch abort is proven, same-model different-endpoint reassignment, 429/401 non-refund,
        and strict refusal of reassign_role_model / reassign_engineer_model during active running state."""
        import hashlib
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import io
        import os
        import threading
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_engineer_gateway import (
            MODE_REVIEW_ONLY,
            default_engineer_policy,
            reassign_engineer_model,
        )
        from rea_llm_orchestration import LlmAnalysis
        from rea_model_capabilities import LEGACY, enrich_profile, local_snapshot
        from rea_operations import Authority, OperationRegistry, fingerprint
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_role_policy import AUTHORITY, ROLES, SCHEMA, make_roles, reassign_role_model, validate_policy
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted, RecoveryRequired

        MODEL_A = "claude-sonnet-4-6"
        MODEL_B = "gemini-4-neon-high"
        dec_ok = {
            "assessment": "insufficient",
            "rationale": "Verified header #1.",
            "hypotheses": [],
            "evidence_refs": [1],
            "actions": [],
            "claims": [],
            "missing_requirements": ["Done"],
        }

        def _make_lm_server(hit_list, model_name="local/same-model"):
            class _H(BaseHTTPRequestHandler):
                def log_message(self, fmt, *a):
                    pass
                def do_GET(self):
                    body = json.dumps({"models": [{
                        "type": "llm",
                        "key": model_name, "size_bytes": 1000000, "max_context_length": 131072,
                        "quantization": {"name": "Q4_K_M", "bits_per_weight": 4},
                        "loaded_instances": [{"id": model_name, "config": {"context_length": 16384}}],
                    }]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                def do_POST(self):
                    _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                    hit_list.append(self.path)
                    body = json.dumps({
                        "model": model_name,
                        "choices": [{"message": {"content": json.dumps(dec_ok)}}],
                        "usage": {"total_tokens": 20},
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            srv = HTTPServer(("127.0.0.1", 0), _H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            return srv, f"http://127.0.0.1:{srv.server_address[1]}"

        with tempfile.TemporaryDirectory(prefix="agcd-r5-extra-") as temp:
            root = Path(temp)
            target = root / "ex.bin"
            target.write_bytes(b"\x7fELF" + bytes(60) + b"r5-extra\x00")
            sha = hashlib.sha256(target.read_bytes()).hexdigest()

            hits1, hits2 = [], []
            srv1, base1 = _make_lm_server(hits1)
            srv2, base2 = _make_lm_server(hits2)
            try:
                from rea_role_policy import local_catalog
                p_ep1 = enrich_profile(local_catalog(base1)[0]["profile"])
                p_ep2 = enrich_profile(local_catalog(base2)[0]["profile"])

                # 1) Same model name on DIFFERENT endpoint/account after pre-dispatch abort at limit=1!
                pol_ep = validate_policy(dict(
                    schema=SCHEMA, target_sha256=sha,
                    transfer=dict(allow_goal=False, allow_excerpts=False, allow_task_scope=False),
                    profiles={"ep1": p_ep1},
                    roles={
                        r: dict(profile="ep1", mode="manual", locked=True,
                                reasoning=copy.deepcopy(LEGACY), calls=1,
                                full_intervention=False, rule="manual-pinned")
                        for r in ROLES
                    },
                    authority=copy.deepcopy(AUTHORITY),
                ), sha)
                db_ep = root / "same_model_diff_ep.sqlite"
                st_ep = EvidenceStore(db_ep)
                try:
                    re1, pe1 = make_roles(pol_ep, sha)
                    reg_ep = registry_for(model=re1)
                    register_routing_operations(reg_ep)
                    cfg_ep = configuration_for(model=re1, goal="Same model diff endpoint")
                    cfg_ep["role_models"] = re1.identity
                    cfg_ep["role_policy"] = pol_ep
                    # Tight token budget (exact 1 call: 2 * (16384 + 1024) = 34816) to also prove zero double token charge!
                    tight_budgets = {"model_calls": 1, "tokens": 2 * (16384 + 1024)}
                    ce1 = RunCoordinator(target, st_ep, reg_ep, local_authority(reg_ep),
                                         configuration=cfg_ep, window_seconds=15, budgets=tight_budgets)
                    run_ep = ce1.run_id
                    re1.bind(ce1, pe1)
                    ev_ep = ce1.once("seed", lambda: ce1.master.record("operator", "header_observation", {"ok": True}))
                    le1 = LlmAnalysis(ce1.master, re1, None, "Same model diff endpoint")
                    # Abort pre-dispatch during read-only prepare() (catalog check before dispatch_entered=True)
                    def _pre_cancel_prep(ad, prof, chk):
                        ce1.master.stop.set()
                        chk()
                        return pe1(ad, prof, chk)
                    re1.prepare = _pre_cancel_prep
                    with self.assertRaises(AnalysisStopped):
                        le1.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev_ep])
                    ce1.close(completed=False)
                    self.assertEqual(hits1, [])

                    # Simulate legacy R4 checkpoint shape: strip 'reserved_charges' from issued-initial-1
                    # and verify legacy_match carry-over STILL succeeds within tight token & call budget!
                    row_cp = ce1.journal.db.execute(
                        "SELECT payload FROM durable_checkpoints WHERE run=? AND key='decision-response/decision/planner/0/issued-initial-1'",
                        (run_ep,),
                    ).fetchone()
                    self.assertIsNotNone(row_cp)
                    from rea_operations import canonical, fingerprint
                    env = json.loads(row_cp[0])
                    env["state"]["result"].pop("reserved_charges", None)
                    ce1.journal.db.execute(
                        "UPDATE durable_checkpoints SET payload=?, digest=? WHERE run=? AND key='decision-response/decision/planner/0/issued-initial-1'",
                        (canonical(env), fingerprint(env), run_ep),
                    )
                    ce1.journal.db.commit()

                    reassign_role_model(db_ep, run_ep, "planner", p_ep2, reason="switch_endpoint")
                    re2, pe2 = make_roles(pol_ep, sha)
                    ce2 = RunCoordinator(target, st_ep, reg_ep, local_authority(reg_ep), run_id=run_ep,
                                         configuration=cfg_ep, window_seconds=15, budgets=tight_budgets)
                    re2.bind(ce2, pe2)
                    le2 = LlmAnalysis(ce2.master, re2, None, "Same model diff endpoint")
                    val_ep, _ = le2.decide("planner", "Plan step", allowed_actions=[], required_refs=[ev_ep])
                    self.assertIsInstance(val_ep, dict)
                    self.assertEqual(hits1, [])
                    self.assertEqual(len(hits2), 1)
                    ce2.close(completed=True)
                    self.assertEqual(ce2.journal.run(run_ep)["state"], "completed")
                finally:
                    st_ep.close()

                # 2) Provider rejection (429 / 401 offline Gemini mock) MUST NOT refund limit=1 after reassignment!
                for http_code in (429, 401):
                    p_gem = enrich_profile(dict(provider="gemini", base=None, model="gemini-2.5-pro", context=16384, api_key_env="GEMINI_API_KEY"))
                    pol_g = validate_policy(dict(
                        schema=SCHEMA, target_sha256=sha,
                        transfer=dict(allow_goal=True, allow_excerpts=False, allow_task_scope=True),
                        profiles={"g": p_gem},
                        roles={
                            r: dict(profile="g", mode="manual", locked=True,
                                    reasoning=copy.deepcopy(LEGACY), calls=1,
                                    full_intervention=False, rule="manual-pinned")
                            for r in ROLES
                        },
                        authority=copy.deepcopy(AUTHORITY),
                    ), sha)
                    db_g = root / f"gem_{http_code}.sqlite"
                    st_g = EvidenceStore(db_g)
                    class _FakeResp:
                        def __init__(self, status, body):
                            self.status = status
                            self._b = body
                        def read(self):
                            return self._b
                    class _FakeConn:
                        def __init__(self, *a, **kw):
                            self.sock = None
                        def request(self, *a, **kw):
                            pass
                        def getresponse(self):
                            err_code = "RESOURCE_EXHAUSTED" if http_code == 429 else "UNAUTHENTICATED"
                            return _FakeResp(http_code, json.dumps({"error": {"code": http_code, "status": err_code, "message": "mock"}}).encode())
                        def close(self):
                            pass
                    try:
                        with patch.dict(os.environ, {"GEMINI_API_KEY": "synthetic-r5-offline-test-key"}, clear=False):
                            rg1, pg1 = make_roles(pol_g, sha)
                            reg_g = registry_for(model=rg1)
                            register_routing_operations(reg_g)
                            cfg_g = configuration_for(model=rg1, goal=f"Gemini {http_code} R5")
                            cfg_g["role_models"] = rg1.identity
                            cfg_g["role_policy"] = pol_g
                            cg1 = RunCoordinator(target, st_g, reg_g, local_authority(reg_g),
                                                 configuration=cfg_g, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                            run_g = cg1.run_id
                            rg1.bind(cg1, pg1)
                            ev_g = cg1.once("seed", lambda: cg1.master.record("operator", "header_observation", {"ok": True}))
                            lg1 = LlmAnalysis(cg1.master, rg1, None, f"Gemini {http_code} R5")
                            with patch("rea_gemini_adapter.http.client.HTTPSConnection", side_effect=_FakeConn):
                                with self.assertRaises(RecoveryRequired):
                                    lg1.decide("planner", "Plan", allowed_actions=[], required_refs=[ev_g])
                            cg1.close(completed=False)
                            reassign_role_model(db_g, run_g, "planner", p_ep2, reason=f"after_{http_code}")
                            rg2, pg2 = make_roles(pol_g, sha)
                            cg2 = RunCoordinator(target, st_g, reg_g, local_authority(reg_g), run_id=run_g,
                                                 configuration=cfg_g, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                            rg2.bind(cg2, pg2)
                            self.assertEqual(rg2.remaining_calls("planner"), 0)
                            lg2 = LlmAnalysis(cg2.master, rg2, None, f"Gemini {http_code} R5")
                            with self.assertRaises(BudgetExhausted):
                                lg2.decide("planner", "Plan", allowed_actions=[], required_refs=[ev_g])
                            cg2.close(completed=False)
                    finally:
                        st_g.close()

                # 3) Active live owner / running task MUST still refuse reassign_role_model and reassign_engineer_model!
                eng_pol_live = default_engineer_policy(
                    sha, mode=MODE_REVIEW_ONLY, profile=p_ep1,
                    transfer={"allow_goal": False, "allow_excerpts": False, "allow_task_scope": False},
                )
                db_live = root / "live_refuse.sqlite"
                st_live = EvidenceStore(db_live)
                try:
                    rl, pl = make_roles(pol_ep, sha)
                    reg_l = registry_for(model=rl)
                    register_routing_operations(reg_l)
                    cfg_l = configuration_for(model=rl, goal="Live refusal check")
                    cfg_l["role_models"] = rl.identity
                    cfg_l["role_policy"] = pol_ep
                    cfg_l["engineer_policy"] = eng_pol_live
                    cl = RunCoordinator(target, st_live, reg_l, local_authority(reg_l),
                                        configuration=cfg_l, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                    # Live coordinator owns the run -> reassign_engineer_model MUST refuse!
                    with self.assertRaises(RecoveryRequired):
                        reassign_engineer_model(db_live, cl.run_id, p_ep2, reason="active_owner_refuse")
                    # Simulate a running planner task under live owner -> reassign_role_model MUST refuse!
                    from rea_operations import Invocation
                    run_tk = "routing-call/" + "f" * 64
                    cl.journal.add(cl.run_id, run_tk, cl.specification(Invocation("routing.inference", {"request": "f" * 64, "profile": "planner"}), ()))
                    self.assertTrue(cl.journal.claim(cl.run_id, run_tk, cl.owner, cl.fence))
                    with self.assertRaises(RecoveryRequired):
                        reassign_role_model(db_live, cl.run_id, "planner", p_ep2, reason="active_task_refuse")
                    cl.close(completed=False)
                finally:
                    st_live.close()
            finally:
                srv1.shutdown(); srv1.server_close()
                srv2.shutdown(); srv2.server_close()

    def test_r6_temporal_fencing_round_repair_and_later_unknown_preservation(self):
        """AGCD R6 (AGCD-R5-F01a/b): Verify temporal reassignment fencing (before_seq < rseq).
        1) Round 0 A->B completes; Round 1 pre-dispatch cancel on B -> resume on B completes cleanly
           (never prematurely superseded, never KeyError: 'kind').
        2) Critic A->B completes attempt=0 with repairable output; attempt=1 repair aborts pre-dispatch
           -> resume on B accepts repair cleanly.
        3) Round 0 A->B completes; Round 1 times out post-dispatch (unknown) on B -> reopen + roles.bind()
           MUST preserve unknown (no silent wipe!). Then explicit NEW B->C reassignment succeeds and
           ONLY THEN reconciles Round 1's unknown citing the new reassignment evidence id.
        """
        import hashlib
        import sys
        import time
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_inference import InferenceUnresolved
        from rea_llm_orchestration import LlmAnalysis
        from rea_model_capabilities import LEGACY, enrich_profile
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_role_policy import AUTHORITY, ROLES, SCHEMA, make_roles, reassign_role_model, validate_policy
        from rea_run_coordinator import RunCoordinator

        MODEL_A = "claude-sonnet-4-6"
        MODEL_B = "gemini-4-neon-high"
        MODEL_C = "gemini-4-carbon-low"

        with tempfile.TemporaryDirectory(prefix="agcd-r6-f01ab-") as temp:
            root = Path(temp)
            target = root / "r6_f01ab.bin"
            target.write_bytes(b"\x7fELF" + bytes(60) + b"r6-f01ab\x00")
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            log_p = root / "bridge.log"
            mode_p = root / "mode.txt"
            dec_ok = {
                "assessment": "insufficient",
                "rationale": "Checked header #1.",
                "hypotheses": [],
                "evidence_refs": [1],
                "actions": [],
                "claims": [],
                "missing_requirements": ["Done"],
            }
            dec_bad = {
                "assessment": "sufficient",
                "rationale": "Missing required citation.",
                "hypotheses": [],
                "evidence_refs": [],
                "actions": [],
                "claims": [],
                "missing_requirements": [],
            }
            br = root / "r6_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys, time\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                f"mode_p = Path({str(mode_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        args = req['params'].get('arguments') or {}\n"
                "        with log.open('a') as f: f.write(f\"{name}:{args.get('model','')}\\n\")\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL_A!r}:'A',{MODEL_B!r}:'B',{MODEL_C!r}:'C'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                "            md = mode_p.read_text().strip() if mode_p.exists() else 'ok'\n"
                "            if md == 'hang':\n"
                "                time.sleep(2.0)\n"
                f"            m = args.get('model') or {MODEL_A!r}\n"
                "            role = args.get('role') or 'planner'\n"
                f"            out = {json.dumps(dec_bad)} if md == 'bad' else {json.dumps(dec_ok)}\n"
                "            sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':2,'result':{'content':[{'type':'text','text':json.dumps({'requested_model':m,'role':role,'structured_output':out,'usage':{'total_tokens':12}})}],'isError':False}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)
            orig_popen = ag.subprocess.Popen
            def _redir(cmd, *a, **kw):
                if isinstance(cmd, list) and any("antigravity_mcp_bridge" in str(x) for x in cmd):
                    return orig_popen([sys.executable, str(br)], *a, **kw)
                return orig_popen(cmd, *a, **kw)
            def _prof(m):
                return enrich_profile(dict(
                    provider="antigravity", base=None, model=m, context=16384,
                    bridge_path=str(ag.DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
                ))
            p_a, p_b, p_c = _prof(MODEL_A), _prof(MODEL_B), _prof(MODEL_C)
            pol = validate_policy({
                "schema": SCHEMA, "target_sha256": sha,
                "roles": {
                    r: {"profile": "p_a", "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 3,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {"p_a": p_a},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)
            orig_emit = ag.AntigravityMcpAdapter._emit_event

            # 1) Round 0 A->B succeeds -> Round 1 pre-dispatch cancel on B -> resume on B
            db1 = root / "r6_1a.sqlite"
            st1 = EvidenceStore(db1)
            try:
                r0, pr0 = make_roles(pol, sha)
                reg1 = registry_for(model=r0); register_routing_operations(reg1)
                cfg1 = configuration_for(model=r0, goal="R6 1a")
                cfg1["role_models"] = r0.identity; cfg1["role_policy"] = pol
                c1 = RunCoordinator(target, st1, reg1, local_authority(reg1), configuration=cfg1, window_seconds=15, budgets={"model_calls": 6, "tokens": 262144})
                rid1 = c1.run_id; r0.bind(c1, pr0)
                ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                c1.close(completed=False)
                reassign_role_model(db1, rid1, "planner", p_b, reason="r6_round0_a_to_b")
                r1, pr1 = make_roles(pol, sha)
                c2 = RunCoordinator(target, st1, reg1, local_authority(reg1), run_id=rid1, configuration=cfg1, window_seconds=15, budgets={"model_calls": 6, "tokens": 262144})
                r1.bind(c2, pr1)
                loop2 = LlmAnalysis(c2.master, r1, None, "R6 1a")
                mode_p.write_text("ok", encoding="utf-8")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    v0, _ = loop2.decide("planner", "Round 0", allowed_actions=[], required_refs=[ev1])
                self.assertIsNotNone(v0)
                def _stop_r1(self_ad, payload):
                    if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                        c2.master.stop.set()
                    return orig_emit(self_ad, payload)
                with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _stop_r1), \
                     patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    with self.assertRaises(AnalysisStopped):
                        loop2.decide("planner", "Round 1", allowed_actions=[], required_refs=[ev1])
                c2.close(completed=False)
                r2, pr2 = make_roles(pol, sha)
                c3 = RunCoordinator(target, st1, reg1, local_authority(reg1), run_id=rid1, configuration=cfg1, window_seconds=15, budgets={"model_calls": 6, "tokens": 262144})
                r2.bind(c3, pr2)
                loop3 = LlmAnalysis(c3.master, r2, None, "R6 1a")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    loop3.decide("planner", "Round 0", allowed_actions=[], required_refs=[ev1])
                    v1, _ = loop3.decide("planner", "Round 1", allowed_actions=[], required_refs=[ev1])
                self.assertIsNotNone(v1)
                self.assertEqual(st1.read(rid1, sha, "model_failure"), [])
                c3.close(completed=True)
                self.assertEqual(c3.journal.run(rid1)["state"], "completed")
            finally:
                st1.close()

            # 2) Critic A->B attempt=0 bad output -> attempt=1 repair pre-dispatch cancel -> resume on B
            db2 = root / "r6_1b.sqlite"
            st2 = EvidenceStore(db2)
            try:
                r0, pr0 = make_roles(pol, sha)
                reg2 = registry_for(model=r0); register_routing_operations(reg2)
                cfg2 = configuration_for(model=r0, goal="R6 1b")
                cfg2["role_models"] = r0.identity; cfg2["role_policy"] = pol
                c1 = RunCoordinator(target, st2, reg2, local_authority(reg2), configuration=cfg2, window_seconds=15, budgets={"model_calls": 6, "tokens": 262144})
                rid2 = c1.run_id; r0.bind(c1, pr0)
                ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                c1.close(completed=False)
                reassign_role_model(db2, rid2, "critic", p_b, reason="r6_critic_a_to_b")
                r1, pr1 = make_roles(pol, sha)
                c2 = RunCoordinator(target, st2, reg2, local_authority(reg2), run_id=rid2, configuration=cfg2, window_seconds=15, budgets={"model_calls": 6, "tokens": 262144})
                r1.bind(c2, pr1)
                loop2 = LlmAnalysis(c2.master, r1, None, "R6 1b")
                mode_p.write_text("bad", encoding="utf-8")
                seen_disp = {"n": 0}
                def _stop_repair(self_ad, payload):
                    if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                        seen_disp["n"] += 1
                        if seen_disp["n"] == 2:
                            c2.master.stop.set()
                    return orig_emit(self_ad, payload)
                with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _stop_repair), \
                     patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    with self.assertRaises(AnalysisStopped):
                        loop2.decide("critic", "Review", allowed_actions=[], required_refs=[ev1])
                c2.close(completed=False)
                mode_p.write_text("ok", encoding="utf-8")
                r2, pr2 = make_roles(pol, sha)
                c3 = RunCoordinator(target, st2, reg2, local_authority(reg2), run_id=rid2, configuration=cfg2, window_seconds=15, budgets={"model_calls": 6, "tokens": 262144})
                r2.bind(c3, pr2)
                loop3 = LlmAnalysis(c3.master, r2, None, "R6 1b")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    vrep, _ = loop3.decide("critic", "Review", allowed_actions=[], required_refs=[ev1])
                self.assertIsNotNone(vrep)
                outcomes = [e["payload"] for e in st2.read(rid2, sha, "model_repair_outcome")]
                self.assertTrue(any(o.get("state") == "accepted" for o in outcomes))
                c3.close(completed=True)
                self.assertEqual(c3.journal.run(rid2)["state"], "completed")
            finally:
                st2.close()

            # 3) Round 0 A->B completes -> Round 1 post-dispatch unknown on B -> roles.bind() keeps unknown
            #    -> explicit NEW B->C reassignment reconciles Round 1's unknown ONLY after C succeeds!
            db3 = root / "r6_1c.sqlite"
            st3 = EvidenceStore(db3)
            try:
                r0, pr0 = make_roles(pol, sha)
                reg3 = registry_for(model=r0); register_routing_operations(reg3)
                cfg3 = configuration_for(model=r0, goal="R6 1c")
                cfg3["role_models"] = r0.identity; cfg3["role_policy"] = pol
                c1 = RunCoordinator(target, st3, reg3, local_authority(reg3), configuration=cfg3, window_seconds=15, wall_seconds=60, budgets={"model_calls": 6, "tokens": 262144})
                rid3 = c1.run_id; r0.bind(c1, pr0)
                ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                c1.close(completed=False)
                reassign_role_model(db3, rid3, "planner", p_b, reason="r6_1c_a_to_b")
                r1, pr1 = make_roles(pol, sha)
                c2 = RunCoordinator(target, st3, reg3, local_authority(reg3), run_id=rid3, configuration=cfg3, window_seconds=15, wall_seconds=60, budgets={"model_calls": 6, "tokens": 262144})
                r1.bind(c2, pr1)
                loop2 = LlmAnalysis(c2.master, r1, None, "R6 1c")
                mode_p.write_text("ok", encoding="utf-8")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    loop2.decide("planner", "Round 0", allowed_actions=[], required_refs=[ev1])
                mode_p.write_text("hang", encoding="utf-8")
                # Trigger deterministic post-Popen wall-clock timeout on the 2nd Popen (antigravity_complete, after antigravity_models)
                popen_cnt = {"n": 0}
                def _expire_after_popen(cmd, *a, **kw):
                    proc = _redir(cmd, *a, **kw)
                    if isinstance(cmd, list) and any("antigravity_mcp_bridge" in str(x) for x in cmd):
                        popen_cnt["n"] += 1
                        if mode_p.read_text().strip() == "hang" and popen_cnt["n"] >= 2:
                            c2.wall_deadline = time.time() + 0.08
                    return proc
                with patch.object(ag.subprocess, "Popen", side_effect=_expire_after_popen):
                    with self.assertRaises(InferenceUnresolved):
                        loop2.decide("planner", "Round 1", allowed_actions=[], required_refs=[ev1])
                c2.close(completed=False)
                unk_keys = [k for k, v in c2.journal.tasks(rid3).items() if k.startswith("routing-call/") and v["state"] == "unknown"]
                self.assertEqual(len(unk_keys), 1)
                unk_tk = unk_keys[0]
                with st3.condition:
                    st3.db.execute("UPDATE durable_runs SET deadline=? WHERE id=?", (time.time() + 60, rid3))
                    st3.db.commit()
                # Reopen + bind WITHOUT new reassignment -> MUST keep unknown!
                r2, pr2 = make_roles(pol, sha)
                c3 = RunCoordinator(target, st3, reg3, local_authority(reg3), run_id=rid3, configuration=cfg3, window_seconds=15, wall_seconds=60, budgets={"model_calls": 6, "tokens": 262144})
                r2.bind(c3, pr2)
                self.assertEqual(c3.journal.tasks(rid3)[unk_tk]["state"], "unknown")
                c3.close(completed=False)
                # Explicit NEW reassignment B -> C -> after C succeeds, Round 1's unknown is reconciled citing new ev_id!
                re_bc = reassign_role_model(db3, rid3, "planner", p_c, reason="r6_1c_b_to_c")
                mode_p.write_text("ok", encoding="utf-8")
                r3, pr3 = make_roles(pol, sha)
                c4 = RunCoordinator(target, st3, reg3, local_authority(reg3), run_id=rid3, configuration=cfg3, window_seconds=15, wall_seconds=60, budgets={"model_calls": 6, "tokens": 262144})
                r3.bind(c4, pr3)
                # Still unknown before C completes!
                self.assertEqual(c4.journal.tasks(rid3)[unk_tk]["state"], "unknown")
                loop4 = LlmAnalysis(c4.master, r3, None, "R6 1c")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    loop4.decide("planner", "Round 0", allowed_actions=[], required_refs=[ev1])
                    vc, _ = loop4.decide("planner", "Round 1", allowed_actions=[], required_refs=[ev1])
                self.assertIsNotNone(vc)
                self.assertEqual(c4.journal.tasks(rid3)[unk_tk]["state"], "completed")
                rcpt_unk = c4.journal.receipt(rid3, unk_tk)
                self.assertEqual(rcpt_unk.get("superseded_by_evidence"), re_bc["evidence_ref"])
                c4.close(completed=True)
                self.assertEqual(c4.journal.run(rid3)["state"], "completed")
            finally:
                st3.close()

    def test_r6_same_model_budget_reclaim_concurrency_and_v1_v2_superseded_receipts(self):
        """AGCD R6 (AGCD-R5-F01c + Invariants 3 & 4):
        1) Same-model complete_critic_followup() repeated pre-dispatch cancel under tight calls=2 &
           tight budgets={'model_calls': 3} resumes cleanly & closes 'completed'.
        2) Shared group limit=1 atomic admission reclaim prevents double-spend across competing tasks.
        3) v1 & v2 superseded_pre_dispatch receipts: has_response is False, direct re-execute raises
           RecoveryRequired, malformed receipt without 'kind' never raises KeyError, v2 usage_summary
           classifies as not_sent and negative_tasks is False.
        """
        import hashlib
        import sys
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_inference_receipts import negative_tasks, usage_summary
        from rea_llm_orchestration import LlmAnalysis
        from rea_model_capabilities import LEGACY, enrich_profile
        from rea_operations import Invocation
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import MeteredAdapter, register_routing_operations
        from rea_role_policy import AUTHORITY, ROLES, SCHEMA, make_roles, validate_policy
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted, RecoveryRequired

        MODEL_A = "claude-sonnet-4-6"
        with tempfile.TemporaryDirectory(prefix="agcd-r6-f01c-") as temp:
            root = Path(temp)
            target = root / "r6_f01c.bin"
            target.write_bytes(b"\x7fELF" + bytes(60) + b"r6-f01c\x00")
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            log_p = root / "bridge.log"
            dec_fu = {
                "assessment": "insufficient",
                "rationale": "Checked #1 and #2.",
                "hypotheses": ["Check strings"],
                "evidence_refs": [1, 2],
                "actions": [{"operation": "strings", "procedure": ""}],
                "claims": [],
                "missing_requirements": ["Strings"],
            }
            br = root / "r6_fu_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        args = req['params'].get('arguments') or {}\n"
                "        with log.open('a') as f: f.write(f\"{name}:{args.get('model','')}\\n\")\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL_A!r}:'A'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            m = args.get('model') or {MODEL_A!r}\n"
                "            role = args.get('role') or 'planner'\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':m,'role':role,'structured_output':{json.dumps(dec_fu)},'usage':{{'total_tokens':14}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)
            orig_popen = ag.subprocess.Popen
            def _redir(cmd, *a, **kw):
                if isinstance(cmd, list) and any("antigravity_mcp_bridge" in str(x) for x in cmd):
                    return orig_popen([sys.executable, str(br)], *a, **kw)
                return orig_popen(cmd, *a, **kw)
            p_a = enrich_profile(dict(
                provider="antigravity", base=None, model=MODEL_A, context=16384,
                bridge_path=str(ag.DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
            ))
            pol = validate_policy({
                "schema": SCHEMA, "target_sha256": sha,
                "roles": {
                    r: {"profile": "p_a", "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 2,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {"p_a": p_a},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)
            orig_emit = ag.AntigravityMcpAdapter._emit_event

            # 1) Repeated same-model complete_critic_followup pre-dispatch cancel -> clean resume!
            db1 = root / "r6_fu.sqlite"
            st1 = EvidenceStore(db1)
            try:
                r1, pr1 = make_roles(pol, sha)
                reg1 = registry_for(model=r1); register_routing_operations(reg1)
                cfg1 = configuration_for(model=r1, goal="R6 followup")
                cfg1["role_models"] = r1.identity; cfg1["role_policy"] = pol
                c1 = RunCoordinator(target, st1, reg1, local_authority(reg1), configuration=cfg1, window_seconds=15, budgets={"model_calls": 8, "tokens": 524288})
                rid1 = c1.run_id; r1.bind(c1, pr1)
                ev1 = c1.once("seed1", lambda: c1.master.record("analyst", "tool_result", {"action": {"operation": "headers", "procedure": ""}, "result": {"ok": True}, "limitations": ["static"]}))
                crit_dec = {
                    "assessment": "insufficient",
                    "rationale": "Checked #1.",
                    "hypotheses": ["Check strings"],
                    "evidence_refs": [ev1],
                    "actions": [{"operation": "strings", "procedure": ""}],
                    "claims": [],
                    "missing_requirements": ["Strings"],
                }
                ev2 = c1.once("seed2", lambda: c1.master.record("critic", "agent_decision", {"role": "critic", "model": MODEL_A, "decision": crit_dec}, [ev1]))
                loop1 = LlmAnalysis(c1.master, r1, None, "R6 followup")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    loop1.decide("planner", "Initial plan", allowed_actions=[{"operation": "strings", "procedure": ""}], required_refs=[ev1, ev2])
                for _attempt in range(2):
                    def _stop_fu(self_ad, payload, stop=c1.master.stop):
                        if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                            stop.set()
                        return orig_emit(self_ad, payload)
                    with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _stop_fu), \
                         patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        with self.assertRaises(AnalysisStopped):
                            loop1.complete_critic_followup(crit_dec, ev2, previous_critic_id=0)
                    c1.close(completed=False)
                    r1, pr1 = make_roles(pol, sha)
                    c1 = RunCoordinator(target, st1, reg1, local_authority(reg1), run_id=rid1, configuration=cfg1, window_seconds=15, budgets={"model_calls": 8, "tokens": 524288})
                    r1.bind(c1, pr1)
                    self.assertEqual(r1.remaining_calls("planner"), 1)
                    loop1 = LlmAnalysis(c1.master, r1, None, "R6 followup")
                    with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                        loop1.decide("planner", "Initial plan", allowed_actions=[{"operation": "strings", "procedure": ""}], required_refs=[ev1, ev2])
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    loop1.complete_critic_followup(crit_dec, ev2, previous_critic_id=0)
                self.assertNotEqual(loop1.followup_state, "role_model_call_budget")
                self.assertNotEqual(loop1.followup_state, "model_call_budget")
                c1.close(completed=True)
                self.assertEqual(c1.journal.run(rid1)["state"], "completed")
            finally:
                st1.close()

            # 2) Shared group limit=1: reclaimed pre-dispatch slot cannot be double-spent by competing prompt!
            pol_lim1 = validate_policy({
                "schema": SCHEMA, "target_sha256": sha,
                "roles": {
                    r: {"profile": "p_a", "mode": "manual", "locked": True,
                        "reasoning": copy.deepcopy(LEGACY), "calls": 1,
                        "full_intervention": False, "rule": "manual-pinned"}
                    for r in ROLES
                },
                "profiles": {"p_a": p_a},
                "authority": copy.deepcopy(AUTHORITY),
                "transfer": {"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
            }, sha)
            db2 = root / "r6_reclaim.sqlite"
            st2 = EvidenceStore(db2)
            try:
                rr1, prr1 = make_roles(pol_lim1, sha)
                reg2 = registry_for(model=rr1); register_routing_operations(reg2)
                cfg2 = configuration_for(model=rr1, goal="R6 reclaim")
                cfg2["role_models"] = rr1.identity; cfg2["role_policy"] = pol_lim1
                c2 = RunCoordinator(target, st2, reg2, local_authority(reg2), configuration=cfg2, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                rid2 = c2.run_id; rr1.bind(c2, prr1)
                ev1 = c2.once("seed", lambda: c2.master.record("operator", "header_observation", {"ok": True}))
                ev2 = c2.once("seed2", lambda: c2.master.record("analyst", "tool_result", {"action": {"operation": "headers", "procedure": ""}, "result": {"ok": True}, "limitations": ["static"]}, [ev1]))
                l2 = LlmAnalysis(c2.master, rr1, None, "R6 reclaim")
                def _stop_first(self_ad, payload):
                    if isinstance(payload, dict) and payload.get("phase") == "mcp_dispatch_started":
                        c2.master.stop.set()
                    return orig_emit(self_ad, payload)
                with patch.object(ag.AntigravityMcpAdapter, "_emit_event", _stop_first), \
                     patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    with self.assertRaises(AnalysisStopped):
                        l2.decide("planner", "Task A", allowed_actions=[{"operation": "strings", "procedure": ""}], required_refs=[ev1, ev2])
                c2.close(completed=False)
                # Reopen: Task A's pre-dispatch abort allows remaining_calls == 1; Task B uses the 1 slot,
                # so resuming Task A MUST now raise BudgetExhausted (no double-spend)!
                rr2, prr2 = make_roles(pol_lim1, sha)
                c2b = RunCoordinator(target, st2, reg2, local_authority(reg2), run_id=rid2, configuration=cfg2, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                rr2.bind(c2b, prr2)
                self.assertEqual(rr2.remaining_calls("planner"), 1)
                l2b = LlmAnalysis(c2b.master, rr2, None, "R6 reclaim")
                l2b.decision_positions["planner"] = 1
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    vb, _ = l2b.decide("planner", "Task B", allowed_actions=[{"operation": "strings", "procedure": ""}], required_refs=[ev1, ev2])
                self.assertIsNotNone(vb)
                self.assertEqual(rr2.remaining_calls("planner"), 0)
                l2b_a = LlmAnalysis(c2b.master, rr2, None, "R6 reclaim")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    with self.assertRaises(BudgetExhausted):
                        l2b_a.decide("planner", "Task A", allowed_actions=[{"operation": "strings", "procedure": ""}], required_refs=[ev1, ev2])
                c2b.close(completed=False)
            finally:
                st2.close()

            # 3) v1 & v2 superseded_pre_dispatch receipts: has_response False, re-execute RecoveryRequired,
            #    legacy/malformed receipt without 'kind' never raises KeyError, v2 usage_summary & negative_tasks
            db3 = root / "r6_receipts.sqlite"
            st3 = EvidenceStore(db3)
            try:
                from rea_inference_receipts import register as register_v2
                from rea_run_coordinator import local_discovery
                rv, prv = make_roles(pol, sha)
                reg3 = registry_for(model=rv); register_routing_operations(reg3); register_v2(reg3, local_discovery)
                cfg3 = configuration_for(model=rv, goal="R6 receipts")
                cfg3["role_models"] = rv.identity; cfg3["role_policy"] = pol
                c3 = RunCoordinator(target, st3, reg3, local_authority(reg3), configuration=cfg3, window_seconds=15, budgets={"model_calls": 4, "tokens": 262144})
                rid3 = c3.run_id; rv.bind(c3, prv)
                ev1 = c3.once("seed", lambda: c3.master.record("operator", "header_observation", {"ok": True}))
                _, _, meter = rv.selected([{"role": "system", "content": "s"}, {"role": "user", "content": json.dumps({"role": "planner"})}])
                msg = [{"role": "system", "content": "s"}, {"role": "user", "content": json.dumps({"role": "planner", "x": 1})}]
                sch = {"type": "object"}
                st_info = meter.inspect_dispatch_state(msg, sch)
                tk_v1 = st_info["task_key"]
                req_v1 = tk_v1.split("/", 1)[1]
                c3.journal.add(rid3, tk_v1, c3.specification(Invocation("routing.inference", {"request": req_v1, "profile": "planner"}), ()))
                c3.journal.record_pre_dispatch_abort(rid3, tk_v1, c3.owner, c3.fence, stage="test_v1")
                c3.journal.supersede_pre_dispatch_task(rid3, tk_v1, c3.owner, c3.fence, {"role": "planner"}, [ev1], "test_v1_sup")
                self.assertEqual(c3.journal.receipt(rid3, tk_v1)["kind"], "superseded_pre_dispatch")
                self.assertFalse(meter.has_response(msg, sch))
                with self.assertRaises(RecoveryRequired):
                    meter.complete(msg, sch)
                # v2 superseded receipt
                tk_v2 = "routing-v2/" + "a" * 64
                c3.journal.add(rid3, tk_v2, c3.specification(Invocation("routing.inference.v2", {"request": "a" * 64, "profile": "planner", "model_identity": "c" * 64, "admission": "d" * 64}), ()))
                c3.journal.record_pre_dispatch_abort(rid3, tk_v2, c3.owner, c3.fence, stage="test_v2")
                c3.journal.supersede_pre_dispatch_task(rid3, tk_v2, c3.owner, c3.fence, {"role": "planner"}, [ev1], "test_v2_sup")
                rcpt_v2 = c3.journal.receipt(rid3, tk_v2)
                self.assertEqual(rcpt_v2["status"], "not_sent")
                self.assertEqual(rcpt_v2["kind"], "superseded_pre_dispatch")
                self.assertFalse(negative_tasks(c3.journal, rid3))
                us = usage_summary(c3.journal, rid3)
                self.assertIn("a" * 64, us["not_sent"])
                self.assertEqual(us["verified_terminal_count"], 0)
                self.assertEqual(us["unknown"], [])
                # Legacy/malformed v1 receipt without 'kind' must NOT raise KeyError
                msg_mal = [{"role": "system", "content": "s"}, {"role": "user", "content": json.dumps({"role": "planner", "x": 2})}]
                tk_mal = meter.inspect_dispatch_state(msg_mal, sch)["task_key"]
                req_mal = tk_mal.split("/", 1)[1]
                c3.journal.add(rid3, tk_mal, c3.specification(Invocation("routing.inference", {"request": req_mal, "profile": "planner"}), ()))
                self.assertTrue(c3.journal.claim(rid3, tk_mal, c3.owner, c3.fence))
                c3.journal.finish(rid3, tk_mal, c3.owner, c3.fence, {"ok": False, "request_not_sent": True}, [ev1])
                from rea_inference import InferenceNotSent
                with self.assertRaises(InferenceNotSent):
                    meter.complete(msg_mal, sch)
                c3.close(completed=False)
            finally:
                st3.close()

    def test_r6_engineer_pre_claim_rebind_explicit_nonce_gate_and_hard_crash_boundary(self):
        """AGCD R6 (AGCD-R5-F02a/b + Invariant 5):
        1) Pre-claim abort (admitted_task is None) -> new evidence -> rebind atomically -> post-dispatch
           unknown -> resume (same model & reassign_engineer_model under max_invocations=1) MUST fail
           closed (0 refund, 0 bypass, 1 complete spawn total).
        2) Early reassign -> later post-dispatch unknown on explicit nonce 'n1' -> different explicit
           nonce 'n2' MUST fail closed (0 bypass, 0 false reconciliation).
        3) Hard-crash boundary: admission checkpoint exists with admitted_task is None and NO
           pre_claim_aborted event -> intervening evidence rebind MUST fail closed with RecoveryRequired.
        """
        import hashlib
        import sys
        import time
        import rea_antigravity_adapter as ag
        from rea_durable_analysis import configuration_for, local_authority, registry_for
        from rea_engineer_gateway import (
            MODE_REVIEW_ONLY,
            default_engineer_policy,
            invoke_engineer,
            reassign_engineer_model,
        )
        from rea_inference import InferenceUnresolved
        from rea_model_capabilities import enrich_profile
        from rea_orchestrator import AnalysisStopped, EvidenceStore
        from rea_quality_routing import register_routing_operations
        from rea_run_coordinator import RunCoordinator
        from rea_task_store import BudgetExhausted, RecoveryRequired

        MODEL_A = "claude-sonnet-4-6"
        MODEL_B = "gemini-4-neon-high"

        with tempfile.TemporaryDirectory(prefix="agcd-r6-f02-") as temp:
            root = Path(temp)
            target = root / "r6_f02.bin"
            target.write_bytes(b"\x7fELF" + bytes(60) + b"r6-f02\x00")
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            log_p = root / "eng.log"
            mode_p = root / "eng_mode.txt"
            eng_ok = {
                "diagnosis": "Engineer R6 verified.",
                "critique": "Clean.",
                "evidence_refs": [1],
                "proposed_actions": [],
                "recommended_next_steps": ["Done"],
                "limitations": ["Fixture"],
            }
            br = root / "r6_eng_bridge.py"
            br.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys, time\n"
                "from pathlib import Path\n"
                f"log = Path({str(log_p)!r})\n"
                f"mode_p = Path({str(mode_p)!r})\n"
                "for line in sys.stdin:\n"
                "    req = json.loads(line)\n"
                "    if req.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':1,'result':{'protocolVersion':'2025-06-18','serverInfo':{'name':'ankare-antigravity-bridge'}}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif req.get('method') == 'tools/call':\n"
                "        name = req['params']['name']\n"
                "        args = req['params'].get('arguments') or {}\n"
                "        with log.open('a') as f: f.write(f\"{name}:{args.get('model','')}\\n\")\n"
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL_A!r}:'A',{MODEL_B!r}:'B'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                "            md = mode_p.read_text().strip() if mode_p.exists() else 'ok'\n"
                "            if md == 'hang':\n"
                "                time.sleep(2.0)\n"
                f"            m = args.get('model') or {MODEL_A!r}\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':m,'role':'assistant-engineer','structured_output':{json.dumps(eng_ok)},'usage':{{'total_tokens':16}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br.chmod(0o755)
            orig_popen = ag.subprocess.Popen
            def _redir(cmd, *a, **kw):
                if isinstance(cmd, list) and any("antigravity_mcp_bridge" in str(x) for x in cmd):
                    return orig_popen([sys.executable, str(br)], *a, **kw)
                return orig_popen(cmd, *a, **kw)
            def _prof(m):
                return enrich_profile(dict(
                    provider="antigravity", base=None, model=m, context=16384,
                    bridge_path=str(ag.DEFAULT_BRIDGE.resolve()), bridge_sha256=ag.BRIDGE_SHA256,
                ))
            p_a, p_b = _prof(MODEL_A), _prof(MODEL_B)

            # 1) Pre-claim abort (admitted_task is None) -> new evidence -> rebind -> post-dispatch unknown
            #    -> BOTH reassign (max_invocations=1) AND same-model retry MUST fail closed!
            for mode_variant in ("reassign", "same_model"):
                log_p.write_text("", encoding="utf-8")
                db = root / f"r6_3_{mode_variant}.sqlite"
                st = EvidenceStore(db)
                try:
                    reg = registry_for(); register_routing_operations(reg)
                    eng_pol = default_engineer_policy(
                        sha, mode=MODE_REVIEW_ONLY, profile=p_a,
                        transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                    )
                    eng_pol["max_invocations"] = 1
                    cfg = configuration_for(goal=f"R6 3 {mode_variant}")
                    cfg["engineer_policy"] = eng_pol
                    c1 = RunCoordinator(target, st, reg, local_authority(reg), configuration=cfg, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                    rid = c1.run_id
                    ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                    # Abort pre-claim during prepare() -> admitted_task is None in durable_tasks!
                    def _abort_prep(self_ad, check=lambda: None):
                        raise AnalysisStopped("pre_claim_prepare_abort")
                    with patch.object(ag.AntigravityMcpAdapter, "prepare", _abort_prep):
                        with self.assertRaises(AnalysisStopped):
                            invoke_engineer(c1, "Diagnose", focus_refs=[ev1], request_nonce="n1")
                    self.assertEqual([k for k in c1.journal.tasks(rid) if k.startswith("routing-call/")], [])
                    c1.close(completed=False)

                    # Append intervening evidence -> Call 2 rebinds admission atomically and times out post-Popen!
                    c2 = RunCoordinator(target, st, reg, local_authority(reg), run_id=rid, configuration=cfg, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                    c2.master.record("analyst", "tool_result", {"note": "e2"}, [ev1])
                    mode_p.write_text("hang", encoding="utf-8")
                    pc2 = {"n": 0}
                    def _exp_popen(cmd, *a, **kw):
                        proc = _redir(cmd, *a, **kw)
                        if isinstance(cmd, list) and any("antigravity_mcp_bridge" in str(x) for x in cmd):
                            pc2["n"] += 1
                            if mode_p.read_text().strip() == "hang" and pc2["n"] >= 2:
                                c2.wall_deadline = time.time() + 0.08
                        return proc
                    with patch.object(ag.subprocess, "Popen", side_effect=_exp_popen):
                        with self.assertRaises(InferenceUnresolved):
                            invoke_engineer(c2, "Diagnose", focus_refs=[ev1], request_nonce="n1")
                    c2.close(completed=False)
                    with st.condition:
                        st.db.execute("UPDATE durable_runs SET deadline=? WHERE id=?", (time.time() + 60, rid))
                        st.db.commit()
                    mode_p.write_text("ok", encoding="utf-8")
                    if mode_variant == "reassign":
                        reassign_engineer_model(db, rid, p_b, reason="r6_test_no_refund")
                        c3 = RunCoordinator(target, st, reg, local_authority(reg), run_id=rid, configuration=cfg, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                        with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                            with self.assertRaises(BudgetExhausted):
                                invoke_engineer(c3, "Diagnose", focus_refs=[ev1], request_nonce="n1")
                    else:
                        c3 = RunCoordinator(target, st, reg, local_authority(reg), run_id=rid, configuration=cfg, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                        c3.master.record("analyst", "tool_result", {"note": "e3"}, [ev1])
                        with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                            with self.assertRaises(RecoveryRequired):
                                invoke_engineer(c3, "Diagnose", focus_refs=[ev1], request_nonce="n1")
                    c3.close(completed=True)
                    self.assertEqual(c3.journal.run(rid)["state"], "approval_required")
                    spawns = [ln for ln in log_p.read_text().splitlines() if ln.startswith("antigravity_complete:")]
                    self.assertEqual(len(spawns), 1)
                finally:
                    st.close()

            # 2) Early reassign -> later unknown on explicit nonce 'n1' -> different explicit nonce 'n2' MUST fail closed!
            log_p.write_text("", encoding="utf-8")
            db4 = root / "r6_4_explicit_nonce.sqlite"
            st4 = EvidenceStore(db4)
            try:
                reg4 = registry_for(); register_routing_operations(reg4)
                eng_pol4 = default_engineer_policy(
                    sha, mode=MODE_REVIEW_ONLY, profile=p_a,
                    transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                )
                eng_pol4["max_invocations"] = 3
                cfg4 = configuration_for(goal="R6 4 explicit nonce")
                cfg4["engineer_policy"] = eng_pol4
                c1 = RunCoordinator(target, st4, reg4, local_authority(reg4), configuration=cfg4, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                rid4 = c1.run_id
                ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                c1.close(completed=False)
                reassign_engineer_model(db4, rid4, p_b, reason="r6_early_eng_a_to_b")
                c2 = RunCoordinator(target, st4, reg4, local_authority(reg4), run_id=rid4, configuration=cfg4, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                mode_p.write_text("hang", encoding="utf-8")
                pc4 = {"n": 0}
                def _exp_popen4(cmd, *a, **kw):
                    proc = _redir(cmd, *a, **kw)
                    if isinstance(cmd, list) and any("antigravity_mcp_bridge" in str(x) for x in cmd):
                        pc4["n"] += 1
                        if mode_p.read_text().strip() == "hang" and pc4["n"] >= 2:
                            c2.wall_deadline = time.time() + 0.08
                    return proc
                with patch.object(ag.subprocess, "Popen", side_effect=_exp_popen4):
                    with self.assertRaises(InferenceUnresolved):
                        invoke_engineer(c2, "Diagnose", focus_refs=[ev1], request_nonce="n1")
                c2.close(completed=False)
                with st4.condition:
                    st4.db.execute("UPDATE durable_runs SET deadline=? WHERE id=?", (time.time() + 60, rid4))
                    st4.db.commit()
                mode_p.write_text("ok", encoding="utf-8")
                c3 = RunCoordinator(target, st4, reg4, local_authority(reg4), run_id=rid4, configuration=cfg4, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    with self.assertRaises(RecoveryRequired):
                        invoke_engineer(c3, "Diagnose", focus_refs=[ev1], request_nonce="n2")
                tasks4 = {k: v["state"] for k, v in c3.journal.tasks(rid4).items() if k.startswith("routing-call/")}
                self.assertEqual(list(tasks4.values()), ["unknown"])
                c3.close(completed=True)
                self.assertEqual(c3.journal.run(rid4)["state"], "approval_required")
            finally:
                st4.close()

            # 3) Hard-crash boundary: admission checkpoint exists with admitted_task=None and NO pre_claim_aborted event
            #    -> intervening evidence rebind MUST fail closed with RecoveryRequired!
            db5 = root / "r6_5_hard_crash.sqlite"
            st5 = EvidenceStore(db5)
            try:
                reg5 = registry_for(); register_routing_operations(reg5)
                eng_pol5 = default_engineer_policy(
                    sha, mode=MODE_REVIEW_ONLY, profile=p_a,
                    transfer={"allow_goal": True, "allow_excerpts": False, "allow_task_scope": True},
                )
                eng_pol5["max_invocations"] = 2
                cfg5 = configuration_for(goal="R6 5 hard crash")
                cfg5["engineer_policy"] = eng_pol5
                c1 = RunCoordinator(target, st5, reg5, local_authority(reg5), configuration=cfg5, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                rid5 = c1.run_id
                ev1 = c1.once("seed", lambda: c1.master.record("operator", "header_observation", {"ok": True}))
                # Simulate hard crash right after admission write by raising BaseException/RuntimeError in prepare()
                # without recording pre_claim_aborted!
                def _hard_crash_prep(self_ad, check=lambda: None):
                    raise RuntimeError("simulated_hard_crash_no_pre_claim_proof")
                with patch.object(ag.AntigravityMcpAdapter, "prepare", _hard_crash_prep):
                    with self.assertRaises(RecoveryRequired):
                        invoke_engineer(c1, "Diagnose", focus_refs=[ev1], request_nonce="hc1")
                c1.close(completed=False)
                c2 = RunCoordinator(target, st5, reg5, local_authority(reg5), run_id=rid5, configuration=cfg5, window_seconds=15, wall_seconds=60, budgets={"model_calls": 4, "tokens": 262144})
                c2.master.record("analyst", "tool_result", {"note": "new_ev"}, [ev1])
                mode_p.write_text("ok", encoding="utf-8")
                with patch.object(ag.subprocess, "Popen", side_effect=_redir):
                    with self.assertRaises(RecoveryRequired):
                        invoke_engineer(c2, "Diagnose", focus_refs=[ev1], request_nonce="hc1")
                c2.close(completed=False)
            finally:
                st5.close()


if __name__=="__main__":
    unittest.main()
