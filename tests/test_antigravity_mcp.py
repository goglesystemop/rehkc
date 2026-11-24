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


if __name__=="__main__":
    unittest.main()
