"""REAL Windows W2b-A proof, source-known children and new private profiles only.

No mock Windows APIs. Persistent SCM and production analysis toolchains are outside
this test. Keep logs/databases/receipts; only our own child processes are stopped.
"""
import argparse,hashlib,io,json,msvcrt,os
from pathlib import Path
import secrets,socketserver,subprocess,sys,threading,time,traceback,unittest,uuid
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_platform import get_platform
from rea_lab_execution import WindowsExecutionHost
from rea_lab_store import LabStore
from rea_lab_protocol import LabTransport,sign,decode,MAX_MESSAGE
from rea_lab_worker import operation_id
from rea_operations import canonical,fingerprint,Operation,OperationRegistry,Authority,Invocation
from rea_model_adapter import object_schema
from rea_task_store import OwnershipLost,RecoveryRequired
from rea_trace import ArtifactStore
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator,code_identity
from rea_win32 import *
from rea_lab_windows_ipc import Revert
PLATFORM=get_platform();STORAGE=PLATFORM.storage;PROC=PLATFORM.processes
FIXTURE=ROOT/'tests/windows_worker_fixture.py';CHILD=ROOT/'tests/windows_benign_child.py'
WORK=None;WORKER_PROOFS=[]
def write(path,data):
    with os.fdopen(STORAGE.open_file(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL),'wb') as f:f.write(data);STORAGE.flush_file(f)
def wait(fn,timeout=15):
    until=time.monotonic()+timeout
    while True:
        value=fn()
        if value:return value
        if time.monotonic()>until:raise TimeoutError('Windows proof condition deadline')
        time.sleep(.03)
class Harness:
    def __init__(self,root):
        self.root=STORAGE.private_directory(root);self.target=self.root/'inert.txt';write(self.target,b'REA known inert W2b-A input\n')
        self.sha=hashlib.sha256(self.target.read_bytes()).hexdigest();key=self.root/'client.key';write(key,secrets.token_hex(32).encode())
        store=LabStore(self.root/'state');worker=store.worker_id;store.close()
        self.config=dict(root=str(self.root/'state'),endpoint=PLATFORM.channel.control_endpoint(self.root,worker),fixture=str(self.root),targets={self.sha:str(self.target)},
            clients={'test':dict(token_file=str(key),targets=[self.sha],operations=['analysis.fixture'])})
        self.path=self.root/'server.json';write(self.path,canonical(self.config).encode())
        self.profile=dict(endpoint=self.config['endpoint'],client_id='test',token_file=str(key),expected_worker_id=worker)
        self.transport=LabTransport(**self.profile);self.controls=[];self.identity=None
        self.host=WindowsExecutionHost(self.path,command=[sys.executable,'-I','-S','-B',str(FIXTURE),'executor','--config',str(self.path)])
        self.run=uuid.uuid4().hex;self.holder=secrets.token_hex(32);self.fence=None
    def start(self):
        fd=STORAGE.open_file(self.root/('control-'+str(len(self.controls))+'.log'),os.O_WRONLY|os.O_CREAT|os.O_EXCL)
        try:child=PROC.spawn_executor([sys.executable,'-I','-S','-B',str(FIXTURE),'serve','--config',str(self.path)],stdout=fd,stderr=fd)
        finally:os.close(fd)
        self.controls.append(child)
        def ready():
            if child.poll() is not None:raise RuntimeError('Windows control exited '+str(child.returncode)+'; inspect private log '+str(self.root))
            try:return self.transport.call('capabilities',{},timeout=1)
            except (OSError,TimeoutError,EOFError):return None
        self.identity=wait(ready);return child
    def claim(self):self.fence=self.transport.call('claim',dict(run=self.run,target=self.sha,holder=self.holder))['fence']
    def call(self,method,**args):return self.transport.call(method,dict(run=self.run,holder=self.holder,fence=self.fence,**args))
    def doc(self,task='one'):
        params={'procedure':task};op='analysis.fixture'
        return dict(operation_id=operation_id(self.profile['expected_worker_id'],self.run,task,op,self.sha,params),run_id=self.run,task_id=task,
            operation=op,parameters=params,target_sha256=self.sha,machine_id=self.identity['machine_id'],manifest_sha256=self.identity['manifest_sha256'])
    def submit(self,task='one'):
        doc=self.doc(task);self.call('submit',document=doc)
        marker=self.root/(task+'.pid.json')
        def written_identity():
            # The fixture creates the file before its write/flush finishes.
            try:return json.loads(marker.read_text(encoding='utf-8'))
            except (FileNotFoundError,json.JSONDecodeError):return None
        return doc,wait(written_identity)
    def finish(self,doc):
        write(self.root/(doc['task_id']+'.release'),b'release\n')
        wait(lambda:self.call('status',operation_id=doc['operation_id'])['state'] in ('completed','failed','unknown'))
        packet=self.call('fetch',operation_id=doc['operation_id']);receipt=packet['receipt']
        assert receipt['state']=='completed' and receipt['input_sha256']==fingerprint(doc)
        assert packet['receipt_sha256']==fingerprint(receipt) and receipt['artifact']['sha256']==fingerprint(packet['body'])
        assert packet['body']['result']['result']['sha256']==self.sha
        return packet
    def rows(self,table):
        import sqlite3
        with sqlite3.connect('file:'+str(self.root/'state/worker.sqlite')+'?mode=ro',uri=True) as db:
            db.row_factory=sqlite3.Row;return [dict(r) for r in db.execute('SELECT * FROM '+table)]
    def close(self):
        for task in ('one','two','three'):
            p=self.root/(task+'.release')
            if not p.exists():write(p,b'release\n')
        for child in self.controls:
            if child.poll() is None:
                try:PROC.signal_identity(child.identity);child.wait(timeout=8)
                except (OSError,subprocess.TimeoutExpired):child.terminate();child.wait(timeout=5)
            child.close()
        try:self.host.stop_owned(timeout=15)
        except FileNotFoundError:pass

class WindowsTests(unittest.TestCase):
    def setUp(self):self.root=STORAGE.private_directory(WORK/(self._testMethodName+'-'+uuid.uuid4().hex))
    def test_actual_backend_and_no_posix(self):
        self.assertEqual(sys.platform,'win32');self.assertEqual(PLATFORM.name,'windows-native-foreground')
        self.assertNotIn('rea_lab_platform_posix',sys.modules);self.assertFalse(PLATFORM.capabilities['mcp_stdio']);self.assertFalse(PLATFORM.capabilities['scm_service'])
    def test_kernel_boot_identity_and_foreign_owner(self):
        owner=PROC.coordinator_identity();self.assertRegex(owner['boot_guid'],'^[a-f0-9]{32}$')
        self.assertTrue(PROC.owner_alive(owner));self.assertFalse(PROC.owner_alive(dict(owner,boot_guid='previous-boot')))
        self.assertIsNone(PROC.owner_alive(dict(owner,host='foreign-host')))
    def test_private_acl_and_foreign_grant_refusal(self):
        fd=STORAGE.open_file(self.root/'private',os.O_CREAT|os.O_EXCL|os.O_RDWR)
        try:self.assertEqual(validate_acl(msvcrt.get_osfhandle(fd),STORAGE.sid)['owner_sid'],STORAGE.sid)
        finally:os.close(fd)
        sd=P();checked(SDDL('O:'+STORAGE.sid+'D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;'+STORAGE.sid+')',1,c.byref(sd),None))
        try:
            sa=SA(c.sizeof(SA),sd,False);checked(CreateDirectory(str(self.root/'shared'),c.byref(sa)))
        finally:LocalFree(sd)
        with self.assertRaises(PermissionError):STORAGE.private_directory(self.root/'shared')
    def test_reparse_hardlink_and_path_refusal(self):
        import _winapi
        private=STORAGE.private_directory(self.root/'private');_winapi.CreateJunction(str(private),str(self.root/'junction'))
        with self.assertRaises(PermissionError):STORAGE.private_directory(self.root/'junction')
        p=self.root/'file';write(p,b'known');os.link(p,self.root/'hard')
        with self.assertRaises(PermissionError):STORAGE.open_file(p,os.O_RDONLY)
        for value in ('\\\\server\\share\\x','C:\\x\\..\\secret','C:\\x:alternate','C:\\NUL'):
            with self.assertRaises(ValueError):STORAGE.path(value)
    def test_real_lockfileex_contention(self):
        path=self.root/'lock';fd=STORAGE.acquire_lock(path,False)
        try:
            with self.assertRaises(BlockingIOError):STORAGE.acquire_lock(path,False)
            result=PROC.run_bounded([sys.executable,'-I','-S','-B',str(CHILD),'lock',str(path)])
            self.assertEqual(result['exit_code'],0);self.assertEqual(result['stdout'].strip(),b'locked')
        finally:STORAGE.release_lock(fd)
        fd=STORAGE.acquire_lock(path,False);STORAGE.release_lock(fd)
    def test_secure_artifact_secret_and_corruption(self):
        store=ArtifactStore(self.root/'objects');ref=store.put(io.BytesIO(b'known NTFS artifact'));self.assertTrue(store.verify(ref))
        self.assertFalse(STORAGE.flush_directory(store.root)['directory_fsync'])
        key=self.root/'key';write(key,b'a'*64);self.assertEqual(PLATFORM.secrets.hmac_key(key),bytes.fromhex('a'*64))
        with self.assertRaises(ValueError):PLATFORM.secrets.read_file(key,8)
        fd=STORAGE.open_file(store.root/ref['sha256'],os.O_WRONLY|os.O_TRUNC)
        with os.fdopen(fd,'wb') as f:f.write(b'corrupt');STORAGE.flush_file(f)
        with self.assertRaises(ValueError):store.verify(ref)
    def test_ntfs_unicode_path_and_unsafe_secret_acl(self):
        path=self.root/'Örnek Araç ıİ.txt';raw='Türkçe ıİşŞğĞçÇöÖüÜ'.encode('utf-8');write(path,raw)
        self.assertEqual(PLATFORM.secrets.read_file(path,128),raw)
        sd=P();checked(SDDL('O:'+STORAGE.sid+'D:P(A;;FA;;;WD)(A;;FA;;;'+STORAGE.sid+')',1,c.byref(sd),None))
        try:
            sa=SA(c.sizeof(SA),sd,False);h=handle(CreateFile(str(self.root/'unsafe-key'),0x40000000,3,c.byref(sa),1,0x80,None))
            try:count=DWORD();data=c.create_string_buffer(b'not a secret');checked(WriteFile(h,data,12,c.byref(count),None))
            finally:Close(h)
        finally:LocalFree(sd)
        with self.assertRaises(PermissionError):PLATFORM.secrets.read_file(self.root/'unsafe-key',128)
    def test_job_native_child_utf8_and_owned_identity(self):
        result=PROC.run_bounded([sys.executable,'-I','-S','-B',str(CHILD),'echo'])
        self.assertEqual(result['exit_code'],0);self.assertIn('Türkçe',result['stdout'].decode('utf-8'))
        child=PROC.spawn([sys.executable,'-I','-S','-B',str(CHILD),'sleep'])
        try:
            with self.assertRaises(ValueError):PROC.signal_identity(dict(child.identity,created_filetime=0),force=True)
            self.assertIsNone(child.poll());child.terminate();child.wait(timeout=5);self.assertTrue(PROC.exited(child.identity))
        finally:child.close()
    def test_native_output_and_wall_budget(self):
        with self.assertRaisesRegex(ValueError,'output'):PROC.run_bounded([sys.executable,'-I','-S','-B',str(CHILD),'flood'],stdout_bytes=4096)
        with self.assertRaises(TimeoutError):PROC.run_bounded([sys.executable,'-I','-S','-B',str(CHILD),'sleep'],timeout=.2)
    def test_real_job_memory_budget_without_host_oom(self):
        result=PROC.run_bounded([sys.executable,'-I','-S','-B',str(CHILD),'memory'],memory_bytes=32*1024**2)
        self.assertEqual(result['exit_code'],0);self.assertIn(b'job memory limit enforced',result['stdout'])
    def test_real_named_pipe_bounded_roundtrip_and_anonymous_denial(self):
        class Echo(socketserver.StreamRequestHandler):
            def handle(self):self.wfile.write(self.rfile.readline(64))
        endpoint='pipe:rea-'+uuid.uuid4().hex;server,cleanup=PLATFORM.channel.listen(endpoint,Echo,object)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            self.assertEqual(PLATFORM.channel.request(endpoint,b'known',1,64),b'known')
            anonymous=api(A,'ImpersonateAnonymousToken',w.BOOL,[HANDLE]);checked(anonymous(CurrentThread()))
            try:
                with self.assertRaises(OSError):PLATFORM.channel.request(endpoint,b'forbidden',1,64)
            finally:checked(Revert())
            self.assertEqual(PLATFORM.channel.request(endpoint,b'after denial',1,64),b'after denial')
        finally:server.shutdown();thread.join(timeout=3);server.server_close();cleanup()
    def test_real_taskstore_resume_uses_windows_process_identity(self):
        target=self.root/'inert';write(target,b'known inert');store=EvidenceStore(self.root/'evidence.sqlite');calls=[]
        def discover(master,invocation):return {'ready':True}
        def read(ctx,parameters):calls.append(True);return ctx.publish('windows_fixture',{'known':True})
        registry=OperationRegistry();registry.register(Operation('fixture.read','1',object_schema({}),read,discover=discover))
        authority=Authority('fixture',{'local':{'operations':['fixture.read'],'privileges':['user']}})
        try:
            first=RunCoordinator(target,store,registry,authority);run=first.run_id
            self.assertTrue(PLATFORM.processes.owner_alive(first.owner));first.execute('one',Invocation('fixture.read'));first.close(completed=True)
            resumed=RunCoordinator(target,store,registry,authority,run_id=run);resumed.execute('one',Invocation('fixture.read'));resumed.close(completed=True)
            self.assertEqual(len(calls),1);self.assertEqual(store.db.execute('PRAGMA synchronous').fetchone()[0],2)
        finally:store.close()
    def test_real_named_pipe_early_disconnect_keeps_listener_alive(self):
        from rea_lab_windows_ipc import pipe_name,WaitPipe
        class Echo(socketserver.StreamRequestHandler):
            def handle(self):self.wfile.write(self.rfile.readline(64))
        endpoint='pipe:rea-'+uuid.uuid4().hex;server,cleanup=PLATFORM.channel.listen(endpoint,Echo,object)
        failures=[]
        def serve():
            try:server.serve_forever()
            except BaseException as exc:failures.append(repr(exc))
        thread=threading.Thread(target=serve,daemon=True);thread.start()
        try:
            for _ in range(64):
                until=time.monotonic()+2
                while True:
                    h=CreateFile(pipe_name(endpoint),0x12019b,0,None,3,0x40000000|0x00100000|0x00010000,None)
                    if h not in (None,0,INVALID):break
                    if c.get_last_error()!=231 or time.monotonic()>until:raise c.WinError(c.get_last_error())
                    WaitPipe(pipe_name(endpoint),50)
                Close(h)  # Deliberately no request/frame/acknowledgement.
            self.assertEqual(PLATFORM.channel.request(endpoint,b'after disconnect',5,64),b'after disconnect')
            self.assertTrue(thread.is_alive());self.assertEqual(failures,[])
        finally:server.shutdown();thread.join(timeout=3);server.server_close();cleanup()
    def test_injected_exit_during_birth_query_requires_signalled_handle(self):
        # Fault injection on actual Windows; separate from real kernel API proof.
        from unittest.mock import patch
        import rea_lab_windows_process as processes
        identity=PROC.identity();error=PermissionError('injected image query race')
        with patch.object(processes,'birth',side_effect=error),patch.object(processes,'Wait',side_effect=[258,0]):
            self.assertTrue(PROC.exited(identity))
        with patch.object(processes,'birth',side_effect=error),patch.object(processes,'Wait',return_value=258):
            with self.assertRaises(PermissionError):PROC.exited(identity)
        with patch.object(processes,'birth',side_effect=error),patch.object(processes,'Wait',side_effect=[258,0]):
            with self.assertRaises(FileNotFoundError):PROC.identity(identity['pid'])
    def test_worker_control_crash_receipts_duplicate_and_restart(self):
        h=Harness(self.root/'lab')
        try:
            control=h.start();h.claim();doc,child=h.submit();execution=h.identity['execution']
            PROC.signal_identity(control.identity,force=True);control.wait(timeout=5)
            self.assertFalse(PROC.exited(child));h.start();self.assertEqual(h.identity['execution'],execution)
            packet=h.finish(doc);h.call('submit',document=doc);self.assertEqual(h.call('fetch',operation_id=doc['operation_id']),packet)
            h.host.stop_owned(timeout=10);h.host.ensure();self.assertEqual(h.call('fetch',operation_id=doc['operation_id']),packet)
            events=h.rows('lab_events');self.assertEqual(sum(x['event']=='native_dispatch' for x in events),1)
            WORKER_PROOFS.append(dict(case='control_crash',run_id=h.run,doc=doc,child=child,execution=execution,packet=packet,events=events,operations=h.rows('lab_operations')))
        finally:h.close()
    def test_worker_executor_death_unknown_and_stale_session(self):
        h=Harness(self.root/'lab')
        try:
            h.start();h.claim();doc,child=h.submit();old=h.identity['execution'];PROC.signal_identity(old['process'],force=True)
            wait(lambda:PROC.exited(old['process']));wait(lambda:PROC.exited(child));h.host.ensure()
            self.assertEqual(h.call('status',operation_id=doc['operation_id'])['state'],'unknown')
            h.call('submit',document=doc)
            with self.assertRaises(RecoveryRequired):h.call('fetch',operation_id=doc['operation_id'])
            self.assertEqual(sum(e['event']=='native_dispatch' for e in h.rows('lab_events')),1)
            WORKER_PROOFS.append(dict(case='executor_death',run_id=h.run,doc=doc,old_execution=old,child=child,operations=h.rows('lab_operations'),events=h.rows('lab_events')))
            h.host.stop_owned(timeout=10);store=LabStore(h.root/'state')
            try:
                store.session=old['process'].get('nonce','stale-generation')
                before=set(store.artifacts.root.iterdir())
                with self.assertRaises(OwnershipLost):store.complete(doc['operation_id'],{'forged':'late'})
                self.assertEqual(set(store.artifacts.root.iterdir()),before)
            finally:store.close()
        finally:h.close()
    def test_worker_wrong_client_and_persistent_nonce_replay(self):
        h=Harness(self.root/'lab')
        try:
            h.start();content=dict(protocol='rea.lab/1',client='test',nonce=secrets.token_hex(16),utc=time.time(),method='capabilities',arguments={},worker_id=h.profile['expected_worker_id'])
            raw=canonical(dict(content=content,mac=sign(h.transport.key,content))).encode()
            self.assertTrue(decode(PLATFORM.channel.request(h.profile['endpoint'],raw,2,MAX_MESSAGE))['content']['ok'])
            with self.assertRaises((OSError,EOFError,TimeoutError)):PLATFORM.channel.request(h.profile['endpoint'],raw,2,MAX_MESSAGE)
            h.host.stop_owned(timeout=10);h.host.ensure()
            with self.assertRaises((OSError,EOFError,TimeoutError)):PLATFORM.channel.request(h.profile['endpoint'],raw,2,MAX_MESSAGE)
            content['client']='forbidden';content['nonce']=secrets.token_hex(16);raw=canonical(dict(content=content,mac=sign(h.transport.key,content))).encode()
            with self.assertRaises((OSError,EOFError,TimeoutError)):PLATFORM.channel.request(h.profile['endpoint'],raw,2,MAX_MESSAGE)
            self.assertEqual(h.transport.call('capabilities',{})['worker_id'],h.profile['expected_worker_id'])
        finally:h.close()
    def test_normal_product_cli_approved_input_hash(self):
        target=self.root/'Örnek Araç ıİ.txt';write(target,b'known product CLI input\n');lab=self.root/'product';script=ROOT/'app/rea_lab_worker.py'
        result=PROC.run_bounded([sys.executable,'-S','-B',str(script),'init','--root',str(lab),'--target',str(target)],timeout=15)
        self.assertEqual(result['exit_code'],0,result['stderr']);paths=json.loads(result['stdout'])
        profile=json.loads(Path(paths['client']).read_text());host=WindowsExecutionHost(paths['server']);transport=LabTransport(**profile)
        fd=STORAGE.open_file(self.root/'product-control.log',os.O_WRONLY|os.O_CREAT|os.O_EXCL)
        try:control=PROC.spawn_executor([sys.executable,'-S','-B',str(script),'serve','--config',paths['server']],stdout=fd,stderr=fd)
        finally:os.close(fd)
        try:
            def ready():
                if control.poll() is not None:raise RuntimeError('Product gateway exited')
                try:return transport.call('capabilities',{},timeout=1)
                except OSError:return None
            identity=wait(ready);self.assertEqual(set(identity['operations']),{'lab.file.sha256'})
            run=uuid.uuid4().hex;holder=secrets.token_hex(32);sha=hashlib.sha256(target.read_bytes()).hexdigest()
            fence=transport.call('claim',dict(run=run,holder=holder,target=sha))['fence'];args=dict(run=run,holder=holder,fence=fence)
            doc=dict(operation_id=operation_id(identity['worker_id'],run,'hash','lab.file.sha256',sha,{}),run_id=run,task_id='hash',
                operation='lab.file.sha256',parameters={},target_sha256=sha,machine_id=identity['machine_id'],manifest_sha256=identity['manifest_sha256'])
            transport.call('submit',dict(args,document=doc))
            wait(lambda:transport.call('status',dict(args,operation_id=doc['operation_id']))['state'] in ('completed','failed','unknown'))
            packet=transport.call('fetch',dict(args,operation_id=doc['operation_id']))
            self.assertEqual(packet['body']['result']['result']['sha256'],sha);self.assertFalse(packet['body']['result']['target_executed'])
            self.assertEqual(fingerprint(packet['body']),packet['receipt']['artifact']['sha256'])
            transport.call('submit',dict(args,document=doc));self.assertEqual(transport.call('fetch',dict(args,operation_id=doc['operation_id'])),packet)
            WORKER_PROOFS.append(dict(case='normal_product_cli',run_id=run,doc=doc,packet=packet,execution=identity['execution']))
        finally:
            if control.poll() is None:PROC.signal_identity(control.identity);control.wait(timeout=10)
            control.close();host.stop_owned(timeout=15)
    def test_named_pipe_rejects_oversized_frame(self):
        from rea_lab_windows_ipc import pipe_name
        import struct
        class Echo(socketserver.StreamRequestHandler):
            def handle(self):self.wfile.write(self.rfile.readline(64))
        endpoint='pipe:rea-'+uuid.uuid4().hex;server,cleanup=PLATFORM.channel.listen(endpoint,Echo,object)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        h=handle(CreateFile(pipe_name(endpoint),0x12019b,0,None,3,0x40000000|0x00110000,None))
        try:
            write_all(h,struct.pack('<I',MAX_MESSAGE+1),1)
            with self.assertRaises(OSError):read_exact(h,4,1)
            self.assertEqual(PLATFORM.channel.request(endpoint,b'valid after rejection',1,64),b'valid after rejection')
        finally:Close(h);server.shutdown();thread.join(timeout=3);server.server_close();cleanup()

def main():
    global WORK
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);a=p.parse_args();WORK=STORAGE.private_directory(a.work)
    report=dict(schema='rea.windows-w2ba-live/1',classification='real_windows_with_explicit_boundary_injection',runtime_code_identity=code_identity(),python=sys.version,
        native_api_tests=18,fault_injection_tests=1,
        windows_build=sys.getwindowsversion().build,
        platform=sys.platform,capabilities=PLATFORM.capabilities,durability=STORAGE.durability,source_manifest=json.loads((ROOT/'sources.json').read_text()))
    output=io.StringIO();result=unittest.TextTestRunner(stream=output,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(WindowsTests))
    report.update(status='passed' if result.wasSuccessful() else 'failed',tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),
        log=output.getvalue(),worker_proofs=WORKER_PROOFS,posix_backend_loaded='rea_lab_platform_posix' in sys.modules,
        permanent_service_installed=False,production_analysis_toolchain_tested=False)
    if result.wasSuccessful():
        h=Harness(WORK/'ssh-lifetime');control=h.start();h.claim();doc,child=h.submit()
        persistence=dict(root=str(h.root),run=h.run,holder=h.holder,profile=h.profile,config_path=str(h.path),
            identity=h.identity,doc=doc,child=child,control=control.identity,control_breakaway=control.breakaway)
        write(WORK/'persistence.json',canonical(persistence).encode());report['ssh_persistence_prepared']=True
    write(WORK/'report.json',json.dumps(report,ensure_ascii=False,indent=2).encode('utf-8'))
    print(output.getvalue());return 0 if result.wasSuccessful() else 1
if __name__=='__main__':raise SystemExit(main())
