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
        from rehkc_role_panel import RolePanel
        self.qt_app=app=QApplication.instance() or QApplication([])
        panel=RolePanel(lambda:("lmstudio","http://127.0.0.1:1234","local-fixture"))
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
        self.assertEqual(assigned["profiles"][assigned["roles"]["planner"]["profile"]]["provider"],"antigravity")
        before=copy.deepcopy(panel.catalog)
        panel.set_locked(True);panel._antigravity_result([],"late")
        self.assertEqual(panel.catalog,before)
        self.assertFalse(panel.antigravity_button.isEnabled())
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


if __name__=="__main__":
    unittest.main()
