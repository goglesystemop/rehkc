"""Real Linux core/pure-policy regressions. NOT Windows SCM/API execution."""
import copy,hashlib,json
from pathlib import Path
import sys,tempfile,threading,time,unittest,uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_service_policy import service_names,validate_manifest
from rea_lab_worker import LabService,operation_id
from rea_lab_store import LabStore
from rea_lab_execution import ControlGateway
from rea_operations import Operation,OperationRegistry
from rea_model_adapter import object_schema
from rea_task_store import RecoveryRequired,OwnershipLost
from rea_lab_protocol import LabTransport

def discovery(master,invocation):return {'ready':True}

class PolicyTests(unittest.TestCase):
    def manifest(self):
        root='C:\\ProgramData\\REA-Lab-'+'a'*32;names=service_names('REA-Test-'+'b'*16)
        return dict(schema='rea.windows-services/1',pair='REA-Test-'+'b'*16,root=root,test_profile=True,drain_seconds=5,
            roles={role:dict(name=name,account='NT SERVICE\\'+name,sid='S-1-5-80-1-2-3-4-'+str(i),config=root+'\\'+role+'\\server.json',config_sha256='c'*64) for i,(role,name) in enumerate(names.items())},
            files={p:'d'*64 for p in ('runtime/python.exe','runtime/python311.dll','runtime/python311._pth','runtime/app/rea_lab_windows_service.py')})
    def test_owned_names_cannot_target_existing_windows_services(self):
        self.assertEqual(service_names('REA-Lab')['executor'],'REA-Lab-Executor')
        for name in ('sshd','IDA MCP','REA-Test-nothex','REA-Lab-Executor','REA-Lab\0'):
            with self.assertRaises(ValueError):service_names(name)
    def test_distinct_virtual_accounts_and_source_pins(self):
        value=self.manifest();self.assertIs(validate_manifest(value),value)
        value['roles']['control']['sid']=value['roles']['executor']['sid']
        with self.assertRaises(ValueError):validate_manifest(value)
    def test_system_account_and_test_registry_cannot_be_substituted(self):
        value=self.manifest();value['roles']['executor']['account']='LocalSystem'
        with self.assertRaises(ValueError):validate_manifest(value)
        value=self.manifest();value['test_profile']=False
        with self.assertRaises(ValueError):validate_manifest(value)
    def test_path_traversal_unc_and_missing_runtime_pins_refused(self):
        for transform in (
            lambda v:v['roles']['executor'].update(config=v['root']+'\\executor\\..\\client\\key'),
            lambda v:v.update(root='\\\\server\\share\\REA-Lab-'+'a'*32),
            lambda v:v['files'].update({'runtime/../../escape':'d'*64}),
            lambda v:v['files'].update({'runtime/x:alternate':'d'*64}),
            lambda v:v.update(files={})):
            value=self.manifest();transform(value)
            with self.assertRaises(ValueError):validate_manifest(value)
    def test_drain_budget_is_bounded(self):
        for seconds in (0,1,121,99999,True):
            value=self.manifest();value['drain_seconds']=seconds
            with self.assertRaises(ValueError):validate_manifest(value)
        value=self.manifest();value['test_profile']='true'
        with self.assertRaises(ValueError):validate_manifest(value)
    def test_control_gate_cannot_forward_before_ready(self):
        class Host:
            calls=0
            def forward(self,request):self.calls+=1;return request
        host=Host();gateway=ControlGateway(host,ready=False)
        with self.assertRaises(RecoveryRequired):gateway.rpc({'fixture':True})
        self.assertEqual(host.calls,0);gateway.ready=True;self.assertEqual(gateway.rpc({'fixture':True}),{'fixture':True})

class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.target=self.root/'inert';self.target.write_bytes(b'known inert core fixture');self.sha=hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.key=self.root/'key';self.key.write_bytes(b'a'*64);self.key.chmod(0o600);self.store=LabStore(self.root/'store');self.service=None
        self.addCleanup(self.cleanup);self.calls=[];self.event=threading.Event();registry=OperationRegistry()
        def handler(ctx,parameters):self.calls.append(True);self.event.set();return {'known':True}
        registry.register(Operation('fixture.read','1',object_schema({}),handler,discover=discovery))
        self.clients={'user':dict(token_file=str(self.key),realm='user',targets=[self.sha],operations=['fixture.read'])}
        self.registry=registry;self.run=uuid.uuid4().hex;self.holder='b'*64
    def cleanup(self):
        if self.service:self.service.close()
        self.store.close()
    def make(self,**kwargs):
        self.service=LabService(self.store,self.registry,{self.sha:str(self.target)},self.clients,start_dispatcher=False,**kwargs);return self.service
    def claim(self):return self.service.command('user','claim',dict(run=self.run,target=self.sha,holder=self.holder))['fence']
    def args(self,fence,**extra):return dict(run=self.run,holder=self.holder,fence=fence,**extra)
    def document(self):
        return dict(operation_id=operation_id(self.store.worker_id,self.run,'one','fixture.read',self.sha,{}),run_id=self.run,task_id='one',operation='fixture.read',
            parameters={},target_sha256=self.sha,machine_id=self.store.machine_id,manifest_sha256=self.service.manifest)
    def test_executor_rejects_admission_until_ready(self):
        service=self.make(ready=False);self.assertFalse(service.command('user','capabilities',{})['readiness']['ready'])
        with self.assertRaises(RecoveryRequired):self.claim()
        service.mark_ready();self.assertEqual(self.claim(),1);service.mark_unready()
        with self.assertRaises(RecoveryRequired):self.claim()
    def test_persisted_accepted_work_not_dispatched_during_start_pending(self):
        service=self.make(ready=False);fence=self.store.claim_run(self.run,self.sha,'user',self.holder);doc=self.document()
        self.store.submit(doc,'user',self.holder,fence);service.start_dispatcher()
        self.assertFalse(self.event.wait(.1));self.assertEqual(self.store.operation(doc['operation_id'])['state'],'accepted')
        service.mark_ready();self.assertTrue(self.event.wait(2))
        until=time.monotonic()+2
        while self.store.operation(doc['operation_id'])['state']!='completed' and time.monotonic()<until:time.sleep(.01)
        self.assertEqual(self.store.fetch(doc['operation_id'])['receipt']['state'],'completed');service.mark_ready();self.assertEqual(len(self.calls),1)
    def test_diagnostics_require_grant_and_current_fence(self):
        service=self.make();fence=self.claim()
        with self.assertRaises(PermissionError):service.command('user','diagnostics',self.args(fence))
        self.clients['user']['diagnostics']=True
        value=service.command('user','diagnostics',self.args(fence));self.assertEqual(value['operations'],[]);self.assertEqual(value['synchronous'],2)
        with self.assertRaises(OwnershipLost):service.command('user','diagnostics',self.args(fence-1))
    def test_diagnostics_cannot_read_another_realm(self):
        service=self.make();self.clients['user']['diagnostics']=True;other=uuid.uuid4().hex
        fence=self.store.claim_run(other,self.sha,'other',self.holder)
        with self.assertRaises(OwnershipLost):service.command('user','diagnostics',dict(run=other,holder=self.holder,fence=fence))
    def test_service_health_does_not_disclose_other_run_leases(self):
        service=self.make();self.clients['user']['diagnostics']=True;fence=self.claim()
        self.store.claim_run(uuid.uuid4().hex,self.sha,'foreign','e'*64)
        self.store.event(None,'service_ready',{'known':True})
        value=service.command('user','diagnostics',self.args(fence))
        self.assertIn('service_ready',[x['event'] for x in value['lifecycle_audit']])
        self.assertNotIn('run_lease',[x['event'] for x in value['lifecycle_audit']])
    def test_control_audit_is_typed_and_cannot_admit_tools(self):
        service=self.make(ready=False)
        with self.assertRaises(PermissionError):service.command('user','control_audit',{'phase':'ready'})
        self.clients['user']['control_audit']=True;self.assertTrue(service.command('user','control_audit',{'phase':'ready'})['recorded'])
        with self.assertRaises(PermissionError):service.command('user','control_audit',{'phase':'ready','python':'must not run'})
        with self.assertRaises(RecoveryRequired):self.claim()
    def test_server_sid_pin_cannot_silently_change_https_or_unix(self):
        for endpoint in ('unix:/tmp/unused','https://example.invalid/rpc'):
            with self.assertRaises(ValueError):LabTransport(endpoint,'user',self.key,'a'*32,expected_server_sid='S-1-5-80-1-2-3-4-5')

if __name__=='__main__':unittest.main()
