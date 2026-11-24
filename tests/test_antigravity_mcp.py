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
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':{MODEL!r},'role':'assistant-engineer','structured_output':{json.dumps(eng_out)},'usage':{{'total_tokens':14}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            br_eng.chmod(0o755)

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
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]).endswith("ankare_antigravity_mcp_bridge_v4.py"):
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
            self.assertEqual(eng_log.read_text().splitlines(), ["antigravity_models"])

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
                "        if name == 'antigravity_models':\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'models':{{{MODEL!r}:'Sonnet'}}}})}}],'isError':False}}}}) + '\\n')\n"
                "        else:\n"
                f"            sys.stdout.write(json.dumps({{'jsonrpc':'2.0','id':2,'result':{{'content':[{{'type':'text','text':json.dumps({{'requested_model':{MODEL!r},'role':'planner','structured_output':{json.dumps(replan_dec)},'usage':{{'total_tokens':16}}}})}}],'isError':False}}}}) + '\\n')\n"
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
                with patch.object(pl_rp, "_emit_event", side_effect=_cancel_replan), \
                     patch.object(ag, "trusted_bridge", return_value=br_rep), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    with self.assertRaises(AnalysisStopped):
                        loop_rp1.complete_critic_followup(critique, cr_id)
                crp1.close(completed=False)
                self.assertEqual(crp1.journal.run(run_rp)["state"], "paused")

                roles_rp2, prep_rp2 = make_roles(pol, sha)
                crp2 = RunCoordinator(target_file, st_rep, reg_rp, local_authority(reg_rp), run_id=run_rp,
                                      configuration=cfg_rp, window_seconds=15, budgets={"model_calls": 6, "tokens": 524288})
                roles_rp2.bind(crp2, prep_rp2)
                loop_rp2 = LlmAnalysis(crp2.master, roles_rp2, None, "Replan R4")
                with patch.object(ag, "trusted_bridge", return_value=br_rep), \
                     patch.object(ag, "bridge_digest", return_value=ag.BRIDGE_SHA256):
                    loop_rp2.complete_critic_followup(critique, cr_id)
                self.assertEqual(loop_rp2.followup_state, "planner_declined_or_failed")
                self.assertEqual(st_rep.read(run_rp, crp2.master.digest, "model_failure"), [])
                self.assertEqual(replan_log.read_text().splitlines().count("antigravity_complete"), 1)
                crp2.close(completed=True)
                self.assertEqual(crp2.journal.run(run_rp)["state"], "completed")
            finally:
                st_rep.close()


if __name__=="__main__":
    unittest.main()
