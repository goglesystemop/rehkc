"""Contracts/simulated providers on Linux. Never real Windows/IDA proof."""
import copy,hashlib,json
from pathlib import Path
import sys,tempfile,time,unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app'),str(Path(__file__).parent)]
import test_ida as ida_fixtures
SHA,DB=ida_fixtures.SHA,ida_fixtures.DB
from rea_ida import IdaProvider,IDA_OPERATIONS
from rea_mcp_http import McpError
from rea_lab_windows_backend import validate_ida_profile,windows_backend
from rea_lab_platform import get_platform,using_backend
from rea_lab_relay_policy import validate_call,BOOTSTRAP
from rea_lab_ssh_transport import SshLabTransport
from rea_operations import fingerprint,canonical,Invocation
from rea_lab_worker import LabService,operation_id
from rea_lab_store import LabStore
from rea_lab_client import LabTools
from rea_task_store import RecoveryRequired
from rea_llm_orchestration import LlmAnalysis
from lab_inventory_fixtures import profile

class InstanceTests(unittest.TestCase):
    setUp=ida_fixtures.ProviderTests.setUp
    tool=ida_fixtures.ProviderTests.tool
    def test_changed_instance_refused_before_execute(self):
        self.p.instances={SHA:'previous-db'}
        with self.assertRaisesRegex(McpError,'instance changed'):self.p.query(SHA,'ida_functions')
        self.assertFalse(any(n=='execute_python' for n,a in self.calls))
    def test_matching_instance_pinned_in_provenance(self):
        self.p.instances={SHA:'fixture-db'};r=self.p.query(SHA,'ida_functions')
        self.assertTrue(r['validation']['instance_pin_matches']);self.assertEqual(r['provenance']['template_version'],'rea.ida-read/1')
    def test_pinned_instance_cannot_open(self):
        with self.assertRaises(ValueError):IdaProvider('http://127.0.0.1:8737/mcp',{SHA:DB},self.p.state,instances={SHA:'x'},allow_open=True)
    def test_invalid_or_unmapped_instance_refused(self):
        for pins in ({'f'*64:'db'},{SHA:'db;code'},{SHA:''}):
            with self.assertRaises(ValueError):IdaProvider('http://127.0.0.1:8737/mcp',{SHA:DB},self.p.state,instances=pins)
    def test_shared_path_does_not_select_another_targets_instance_pin(self):
        other='f'*64;self.p.targets[other]=DB;self.p.instances={SHA:'fixture-db',other:'other-approved-instance'}
        self.data['identity']['sha256']=other
        with self.assertRaisesRegex(McpError,'instance changed'):self.p.query(other,'ida_functions')
        self.assertFalse(any(n=='execute_python' for n,a in self.calls))

class WindowsAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.policy=dict(endpoint='http://127.0.0.1:8737/mcp',targets={SHA:DB},instances={SHA:'fixture-db'},timeout=30)
    def test_loopback_only_and_no_permission_expansion(self):
        for mutation in ({'endpoint':'http://external.test/mcp'},{'endpoint':'http://127.0.0.1:8737/mcp?x=y'},
                         {'allow_open':True},{'instances':{}},{'timeout':True},{'targets':{SHA:'C:\\x:stream'}}):
            with self.assertRaises(ValueError):validate_ida_profile(dict(self.policy,**mutation),{SHA:'local'})
    def test_only_four_existing_ida_contracts_added(self):
        tools,registry=windows_backend(dict(root=str(self.root),targets={SHA:'input'},ida=self.policy))
        try:
            self.assertEqual(set(registry.operations),{'lab.file.sha256',*('analysis.'+n for n in IDA_OPERATIONS)})
            for op in registry.operations.values():self.assertNotIn(op.effect,('destructive','sandbox','persistent'))
            with self.assertRaises(ValueError):registry.resolve(Invocation('analysis.ida_functions',{'procedure':'main'}))
            with self.assertRaises(ValueError):registry.resolve(Invocation('analysis.ida_pseudocode',{'procedure':'__import__("os")'}))
        finally:tools.close()
    def test_existing_hash_only_registry_unchanged(self):
        tools,registry=windows_backend({});self.assertIsNone(tools);self.assertEqual(set(registry.operations),{'lab.file.sha256'})
    def test_planner_schema_excludes_unavailable_engines(self):
        t=SimpleNamespace(ida=object(),sandbox=None,capabilities={'operations':{'analysis.ida_pseudocode':{}}})
        a=LlmAnalysis(SimpleNamespace(),object(),t,'known target')
        names=[n for b in a.schema['properties']['actions']['items']['anyOf'] for n in b['properties']['operation']['enum']]
        self.assertEqual(names,['ida_pseudocode'])
    def packet(self):
        target=self.root/'input';target.write_bytes(b'known fixture');self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(),SHA)
        key=self.root/'key';key.write_text('a'*64);key.chmod(0o600)
        tools,registry=windows_backend(dict(root=str(self.root),targets={SHA:str(target)},ida=self.policy));self.addCleanup(tools.close)
        p=tools.ida;p.client.initialize=lambda check:setattr(p.client,'server',{'name':'ida','version':'fixture'})
        p.client.call=lambda *a,**kw:{'tools':[{'name':n,'inputSchema':{'properties':dict.fromkeys(k,{})}} for n,k in
            {'open_database':['path','set_current'],'execute_python':['code','instance_id','timeout'],'list_databases':[],'reference':['query']}.items()]}
        def tool(n,a,c):
            if n=='reference':return 'IDA Domain API reference 0.5.1'
            if n=='list_databases':return {'instances':[dict(path=DB,status='current',instance_id='fixture-db')]}
            if n=='execute_python':return {'result':dict(identity=dict(sha256=SHA,path=DB),functions=[],returned=0,truncated=False)}
            raise AssertionError(n)
        p.client.tool=tool;p.client.close=lambda:None
        metadata=dict(sid='S-1-5-80-1-2-3-4-5',role='executor',session_id=0)
        execution=dict(code_identity='a'*64,configuration_sha256='b'*64,service=metadata)
        store=LabStore(self.root/'journal');self.addCleanup(store.close)
        service=LabService(store,registry,{SHA:target},{'test':dict(token_file=str(key),targets=[SHA],operations=list(registry.operations))},
            backend_identity={'native_backend':tools.native_identity},execution_identity=execution);self.addCleanup(service.close)
        run='c'*32;holder='d'*64;fence=service.command('test','claim',dict(run=run,holder=holder,target=SHA))['fence']
        doc=dict(run_id=run,task_id='one',operation='analysis.ida_functions',target_sha256=SHA,parameters={'procedure':''},
            machine_id=store.machine_id,manifest_sha256=service.manifest)
        doc['operation_id']=operation_id(store.worker_id,run,'one',doc['operation'],SHA,doc['parameters'])
        backend=replace(get_platform(),lifecycle=SimpleNamespace(execution_metadata=lambda:metadata))
        # ContextVar does not propagate to worker threads; bind metadata explicitly
        # in the trusted fixture callback, never claim native Windows execution.
        original=registry.operations[doc['operation']].handler
        registry.operations[doc['operation']]=replace(registry.operations[doc['operation']],handler=lambda c,p:self.in_backend(backend,original,c,p))
        service.command('test','submit',dict(run=run,holder=holder,fence=fence,document=doc))
        until=time.monotonic()+3
        while store.operation(doc['operation_id'])['state'] in ('accepted','running') and time.monotonic()<until:time.sleep(.01)
        self.assertEqual(store.operation(doc['operation_id'])['state'],'completed',store.operation(doc['operation_id'])['error'])
        packet=store.fetch(doc['operation_id']);client=LabTools.__new__(LabTools);client.capabilities=service.identity
        return client,doc,packet
    @staticmethod
    def in_backend(backend,callback,ctx,params):
        with using_backend(backend):return callback(ctx,params)
    def test_native_receipt_chain_validates(self):
        c,d,p=self.packet();c.validate_packet(d,p)
    def test_rehashed_wrong_instance_or_template_still_rejected(self):
        c,d,p=self.packet()
        for field in ('instance','template','operation'):
            bad=copy.deepcopy(p);obs=bad['body']['observations'][0]['payload']
            if field=='instance':obs['database']['instance_id']='other'
            if field=='template':obs['provenance']['template_sha256']='f'*64
            if field=='operation':obs['provenance']['operation_identity']['operation_id']='f'*64
            raw=canonical(bad['body']).encode();bad['receipt']['artifact'].update(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw));bad['receipt_sha256']=fingerprint(bad['receipt'])
            with self.assertRaises(RecoveryRequired):c.validate_packet(d,bad)
    def test_wrong_executor_sid_rejected_even_with_rehashed_receipt(self):
        c,d,p=self.packet();p['receipt']['execution']['service']['sid']='S-1-5-80-9-9-9-9-9'
        p['receipt_sha256']=fingerprint(p['receipt'])
        with self.assertRaises(RecoveryRequired):c.validate_packet(d,p)
    def test_missing_provider_observation_rejected(self):
        c,d,p=self.packet();p['body']['observations']=[];raw=canonical(p['body']).encode()
        p['receipt']['artifact'].update(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw));p['receipt_sha256']=fingerprint(p['receipt'])
        with self.assertRaises(RecoveryRequired):c.validate_packet(d,p)
    def test_rehashed_result_and_observation_disagreement_rejected(self):
        c,d,p=self.packet();p['body']['result']['result']['returned']=999;self.rehash(p)
        with self.assertRaises(RecoveryRequired):c.validate_packet(d,p)
    def test_rehashed_provider_worker_session_mismatch_rejected(self):
        c,d,p=self.packet()
        for value in (p['body']['result'],p['body']['observations'][0]['payload']):
            value['provenance']['operation_identity']['worker_session']='foreign-session'
        self.rehash(p)
        with self.assertRaises(RecoveryRequired):c.validate_packet(d,p)
    @staticmethod
    def rehash(p):
        raw=canonical(p['body']).encode();p['receipt']['artifact'].update(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw));p['receipt_sha256']=fingerprint(p['receipt'])

class RelayTests(unittest.TestCase):
    def test_no_shell_python_path_or_service_rpc(self):
        for method,args in [('execute_python',{'code':'x'}),('stop',{}),('capabilities',{'path':'C:\\elsewhere'}),('claim',{'run':'x'})]:
            with self.assertRaises(ValueError):validate_call(method,args)
    def test_scope_fence_and_input_limit(self):
        for fence in (True,0,-1,2**54):
            with self.assertRaises(ValueError):validate_call('renew',dict(run='a'*32,holder='b'*64,fence=fence))
        validate_call('capabilities',{})
    def make(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);p=Path(tmp.name)/'registry.json';p.write_text(json.dumps(profile()));p.chmod(0o600)
        cfg=dict(schema='rea.lab-ssh-client/1',registry_profile=str(p),root='C:\\ProgramData\\REA-Lab-'+'a'*32,
            expected_worker_id='b'*32,expected_machine_id='c'*32,**{k:'d'*64 for k in ('manifest_sha256','relay_sha256','client_profile_sha256','expected_worker_manifest')})
        return SshLabTransport(cfg)
    def test_ssh_pins_fixed_bootstrap_and_no_forwarding(self):
        t=self.make();seen=[]
        def process(argv,raw,*a):
            seen.append((argv,json.loads(raw)));result=dict(worker_id='b'*32,machine_id='c'*32,manifest_sha256='d'*64)
            return 0,json.dumps(dict(schema='rea.lab-relay-result/1',ok=True,result=result,route=dict(worker_id='b'*32,installation_manifest_sha256='d'*64,relay_source_sha256='d'*64))).encode(),b''
        with patch.object(t.observer,'_pin',return_value=('ssh-ed25519','AAA')),patch('rea_lab_ssh_transport.bounded_process',side_effect=process):
            t.call('capabilities',{})
        argv,payload=seen[0];self.assertIn('StrictHostKeyChecking=yes',argv);self.assertIn('ClearAllForwardings=yes',argv)
        self.assertNotIn('token_file',payload);self.assertEqual(payload['request'],dict(method='capabilities',arguments={}))
        self.assertIn('base64.b64decode',argv[-1]);self.assertNotIn('cmd.exe',BOOTSTRAP)
    def test_disconnect_no_automatic_replay(self):
        t=self.make()
        with patch.object(t.observer,'_pin',return_value=('ssh-ed25519','AAA')),patch('rea_lab_ssh_transport.bounded_process',return_value=(1,b'',b'')) as call:
            with self.assertRaises(RecoveryRequired):t.call('capabilities',{})
            self.assertEqual(call.call_count,1)
    def test_timeout_no_automatic_replay(self):
        t=self.make()
        with patch.object(t.observer,'_pin',return_value=('ssh-ed25519','AAA')),patch('rea_lab_ssh_transport.bounded_process',side_effect=TimeoutError('simulated SSH deadline')) as call:
            with self.assertRaises(TimeoutError):t.call('capabilities',{})
            self.assertEqual(call.call_count,1)
    def test_malformed_and_wrong_route_fail_closed(self):
        t=self.make()
        for raw in (b'not JSON',b'{}',json.dumps(dict(schema='rea.lab-relay-result/1',ok=True,result={},route={})).encode()):
            with patch.object(t.observer,'_pin',return_value=('ssh-ed25519','AAA')),patch('rea_lab_ssh_transport.bounded_process',return_value=(0,raw,b'')):
                with self.assertRaises((ValueError,RecoveryRequired)):t.call('capabilities',{})
    def test_shell_meta_in_runtime_enrollment_refused(self):
        t=self.make()
        for root in ('C:\\ProgramData\\REA-Lab-'+'a'*32+' & calc','C:\\%TEMP%\\REA-Lab-'+'a'*32):
            with self.assertRaises(ValueError):SshLabTransport(dict(t.profile,root=root))
    def test_extra_command_or_python_field_refused(self):
        t=self.make()
        with self.assertRaises(ValueError):SshLabTransport(dict(t.profile,command='arbitrary'))

if __name__=='__main__':unittest.main()
