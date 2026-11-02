"""Linux regression/contract tests, NOT Windows API proof; live suite is separate."""
from dataclasses import replace
import base64,hashlib,json,os
from pathlib import Path
import subprocess,sys,tempfile,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_platform import get_platform,backend_for,using_backend,PlatformUnavailable
from rea_lab_execution import execution_host,WindowsExecutionHost
from rea_lab_worker import native_backend,operation_id
from rea_operations import Invocation
from rea_lab_store import LabStore
from rea_task_store import OwnershipLost

class WindowsContractTests(unittest.TestCase):
    def setUp(self):self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
    def test_nt_dll_module_is_explicitly_unavailable_on_linux(self):
        p=subprocess.run([sys.executable,'-B','-c',"import sys;sys.path.insert(0,'app');import rea_win32"],cwd=ROOT,capture_output=True)
        self.assertNotEqual(p.returncode,0);self.assertIn(b'Win32 primitives require Windows',p.stderr)
    def test_native_windows_registry_selection_without_linux_tool_boot(self):
        # Trusted backend-name double only; no Win32 APIs are emulated.
        with using_backend(replace(get_platform(),name='windows-native-foreground')):
            tools,registry=native_backend({})
        self.assertIsNone(tools);self.assertEqual(set(registry.operations),{'lab.file.sha256'})
        with self.assertRaises(ValueError):registry.resolve(Invocation('lab.file.sha256',{'python':'arbitrary'}))
    def test_host_factory_uses_windows_launch_boundary(self):
        with using_backend(replace(get_platform(),name='windows-native-foreground')),patch.object(WindowsExecutionHost,'__init__',return_value=None):
            self.assertIsInstance(execution_host('trusted fixture'),WindowsExecutionHost)
    def test_posix_resource_guard_cannot_run_when_capability_missing(self):
        from rea_analysis import StaticAnalysis
        original=get_platform();caps=dict(original.capabilities,posix_native_guard=False)
        path=self.root/'inert';path.write_bytes(b'known fixture')
        with using_backend(replace(original,capabilities=caps)),patch.object(original.processes,'spawn') as spawn:
            with self.assertRaises(PlatformUnavailable):StaticAnalysis(path).command(['unused'])
            spawn.assert_not_called()
    def test_secure_temporary_artifact_interface_on_posix(self):
        path,stream=get_platform().storage.temporary_file(self.root)
        with stream:
            self.assertEqual(path.stat().st_mode&0o777,0o600);stream.write(b'known');get_platform().storage.flush_file(stream)
        self.assertEqual(path.read_bytes(),b'known')
    def test_stale_completion_cannot_publish_or_change_receipts(self):
        store=LabStore(self.root/'state')
        try:
            run='a'*32;target='b'*64;holder='c'*64;params={};op='fixture.read';fence=store.claim_run(run,target,'realm',holder)
            doc=dict(operation_id=operation_id(store.worker_id,run,'one',op,target,params),run_id=run,task_id='one',operation=op,
                parameters=params,target_sha256=target,machine_id=store.machine_id,manifest_sha256='d'*64)
            store.submit(doc,'realm',holder,fence);store.start(doc['operation_id'],['exclusive']);store.unknown(doc['operation_id'],'fixture interruption')
            before=set(store.artifacts.root.iterdir())
            with self.assertRaises(OwnershipLost):store.complete(doc['operation_id'],{'stale':'result'})
            self.assertEqual(before,set(store.artifacts.root.iterdir()));self.assertIsNone(store.operation(doc['operation_id'])['receipt'])
        finally:store.close()
    def test_bootstrap_rejects_source_path_traversal_before_loading(self):
        raw=b'raise AssertionError("must never execute")';payload=dict(schema='rea.windows-w2ba-bundle/1',sources={'app/../../escape.py':dict(data=base64.b64encode(raw).decode(),sha256=hashlib.sha256(raw).hexdigest())})
        p=subprocess.run([sys.executable,'-I','-B',str(ROOT/'tests/windows_worker_bootstrap.py')],input=json.dumps(payload).encode(),capture_output=True)
        self.assertNotEqual(p.returncode,0);self.assertIn(b'AssertionError',p.stderr);self.assertNotIn(b'Win32 primitives',p.stderr)
if __name__=='__main__':unittest.main()
