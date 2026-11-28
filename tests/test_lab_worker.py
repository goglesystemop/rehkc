"""Real local Lab journal/threads/RPC; native handlers are explicit benign fixtures."""
import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
import uuid
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_store import LabStore
from rea_lab_worker import LabService,operation_id,serve,NativeOperationFailed
from rea_lab_protocol import LabTransport,sign
from rea_operations import Operation,OperationRegistry,canonical,fingerprint
from rea_model_adapter import object_schema
from rea_task_store import RecoveryRequired,OwnershipLost


def discover(master,inv):return {'ready':True}


class LabTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='rea-lab-test-');self.root=Path(self.tmp.name)
        self.target=self.root/'known';self.target.write_bytes(b'known inert fixture');self.sha=hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.key=self.root/'client.key';self.key.write_text('a'*64);self.key.chmod(0o600)
        self.store=LabStore(self.root/'worker');self.service=None;self.server=None;self.thread=None;self.cleanup=None
        self.calls=[];self.holder='b'*64;self.run=uuid.uuid4().hex;self.fence=None;self.registry=None

    def tearDown(self):
        if self.server:self.server.shutdown();self.server.server_close();self.thread.join(timeout=3);self.cleanup()
        if self.service:self.service.close()
        self.store.close();self.tmp.cleanup()

    def start(self,handler=None,resource='native',workers=2):
        def work(ctx,p):self.calls.append(ctx.operation_identity);return {'engine':'fixture','value':p['procedure']}
        registry=OperationRegistry();registry.register(Operation('analysis.fixture','1',object_schema({'procedure':{'type':'string','maxLength':256}}),handler or work,
            effect='temporary',resource=resource,discover=discover))
        self.registry=registry
        clients={'client':dict(token_file=str(self.key),targets=[self.sha],operations=['analysis.fixture'],realm='operators')}
        self.service=LabService(self.store,registry,{self.sha:self.target},clients,workers=workers)
        self.fence=self.service.command('client','claim',dict(run=self.run,target=self.sha,holder=self.holder))['fence']
        return self.service

    def args(self,**kwargs):return dict(run=self.run,holder=self.holder,fence=self.fence,**kwargs)

    def doc(self,task='native/one',**kwargs):
        params={'procedure':'known'};op='analysis.fixture'
        result=dict(operation_id=operation_id(self.store.worker_id,self.run,task,op,self.sha,params),
            run_id=self.run,task_id=task,operation=op,parameters=params,target_sha256=self.sha,
            machine_id=self.store.machine_id,manifest_sha256=self.service.manifest)
        result.update(kwargs);return result

    def submit(self,doc=None):
        doc=doc or self.doc();return self.service.command('client','submit',self.args(document=doc))

    def done(self,doc=None):
        doc=doc or self.doc();until=time.monotonic()+3
        while True:
            row=self.store.operation(doc['operation_id'])
            if row['state'] in ('completed','unknown','failed','cancelled'):return row
            if time.monotonic()>until:self.fail('fixture did not finish')
            time.sleep(.01)

    def test_native_completion_receipt_and_result_hash(self):
        self.start();d=self.doc();self.submit(d);self.assertEqual(self.done(d)['state'],'completed')
        p=self.service.command('client','fetch',self.args(operation_id=d['operation_id']))
        self.assertEqual(p['body']['result']['value'],'known');self.assertEqual(p['receipt']['target_sha256'],self.sha)
        self.assertEqual(len(self.calls),1);self.assertEqual(p['receipt_sha256'],fingerprint(p['receipt']))

    def test_duplicate_submit_has_one_native_dispatch(self):
        self.start();d=self.doc()
        threads=[threading.Thread(target=lambda:self.submit(d)) for _ in range(4)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.done(d);self.submit(d);self.assertEqual(len(self.calls),1)

    def test_changed_input_same_identity_rejected(self):
        self.start();d=self.doc();self.submit(d)
        changed=copy.deepcopy(d);changed['parameters']['procedure']='different'
        with self.assertRaises(ValueError):self.submit(changed)
        changed['operation_id']=operation_id(self.store.worker_id,self.run,changed['task_id'],changed['operation'],self.sha,changed['parameters'])
        with self.assertRaises(RecoveryRequired):self.submit(changed)

    def test_stale_client_fence_cannot_submit_or_fetch(self):
        self.start();d=self.doc();self.submit(d);self.done(d)
        self.store.db.execute('UPDATE lab_leases SET expires=0');self.store.db.commit()
        newer=self.service.command('client','claim',dict(run=self.run,target=self.sha,holder='c'*64))['fence'];self.assertGreater(newer,self.fence)
        for method in ('status','fetch'):
            with self.assertRaises(OwnershipLost):self.service.command('client',method,self.args(operation_id=d['operation_id']))
        with self.assertRaises(OwnershipLost):self.submit(d)

    def test_active_client_lease_not_stolen(self):
        self.start()
        with self.assertRaises(OwnershipLost):self.service.command('client','claim',dict(run=self.run,target=self.sha,holder='c'*64))

    def test_foreign_run_operation_rejected(self):
        self.start();d=self.doc();self.submit(d);self.done(d)
        other=uuid.uuid4().hex;f=self.service.command('client','claim',dict(run=other,target=self.sha,holder=self.holder))['fence']
        with self.assertRaises(PermissionError):self.service.command('client','fetch',dict(run=other,holder=self.holder,fence=f,operation_id=d['operation_id']))

    def test_unauthorized_operation_target_machine_and_shell_refused(self):
        self.start();d=self.doc()
        for change in [dict(operation='shell'),dict(target_sha256='0'*64),dict(machine_id='other-machine')]:
            with self.assertRaises((PermissionError,ValueError)):self.submit(dict(d,**change))
        with self.assertRaises(PermissionError):self.service.command('client','execute_python',{})
        self.assertFalse(self.calls)

    def test_same_native_resource_serializes_independent_jobs(self):
        gate=threading.Event();entered=[]
        def work(ctx,p):entered.append(ctx.operation_identity['operation_id']);gate.wait(2);return {'ok':True}
        self.start(work);a=self.doc();b=self.doc('native/two');self.submit(a);self.submit(b)
        time.sleep(.1);self.assertEqual(len(entered),1);gate.set();self.done(a);self.done(b);self.assertEqual(len(entered),2)

    def test_distinct_resources_parallel(self):
        barrier=threading.Barrier(2)
        def work(ctx,p):barrier.wait(2);return {'ok':True}
        self.start(work,resource='');a=self.doc();b=self.doc('native/two');self.submit(a);self.submit(b)
        self.assertEqual(self.done(a)['state'],'completed');self.assertEqual(self.done(b)['state'],'completed')

    def test_missing_and_corrupt_artifact_never_recomputed(self):
        self.start();d=self.doc();self.submit(d);self.done(d);p=self.store.fetch(d['operation_id'])
        (self.store.artifacts.root/p['receipt']['artifact']['sha256']).write_bytes(b'corrupt')
        with self.assertRaises(ValueError):self.store.fetch(d['operation_id'])
        self.submit(d);self.assertEqual(len(self.calls),1)

    def test_corrupt_receipt_rejected(self):
        self.start();d=self.doc();self.submit(d);self.done(d)
        self.store.db.execute("UPDATE lab_operations SET receipt='{}' WHERE id=?",(d['operation_id'],));self.store.db.commit()
        with self.assertRaises(RecoveryRequired):self.store.fetch(d['operation_id'])

    def test_worker_restart_retains_receipt_and_does_not_repeat(self):
        self.start();d=self.doc();self.submit(d);self.done(d);first=self.store.fetch(d['operation_id'])
        registry=self.registry;clients=self.service.clients;self.service.close();self.service=None;self.store.close()
        self.store=LabStore(self.root/'worker');self.service=LabService(self.store,registry,{self.sha:self.target},clients)
        self.assertEqual(self.store.fetch(d['operation_id']),first);self.submit(d);time.sleep(.05);self.assertEqual(len(self.calls),1)

    def test_worker_restart_marks_running_unknown_and_keeps_reservation(self):
        self.start();self.service.close();self.service=None
        # Directly model the durable dispatch boundary, without a simulated native completion.
        run=self.run;doc=dict(operation_id='f'*64,run_id=run,task_id='cut',target_sha256=self.sha,operation='analysis.fixture',parameters={'procedure':'known'},manifest_sha256='x',machine_id=self.store.machine_id)
        self.store.submit(doc,'operators',self.holder,self.fence);self.store.start(doc['operation_id'],['native'])
        self.store.close();self.store=LabStore(self.root/'worker')
        self.assertEqual(self.store.operation(doc['operation_id'])['state'],'unknown')
        self.assertTrue(self.store.db.execute('SELECT 1 FROM lab_resources').fetchone())
        with self.assertRaises(RecoveryRequired):self.store.fetch(doc['operation_id'])

    def test_late_worker_completion_fenced(self):
        self.start();self.service.close();self.service=None
        doc=dict(operation_id='e'*64,run_id=self.run,task_id='late',target_sha256=self.sha,operation='analysis.fixture',parameters={'procedure':'known'},manifest_sha256='x',machine_id=self.store.machine_id)
        self.store.submit(doc,'operators',self.holder,self.fence);self.store.start(doc['operation_id'],['native'])
        self.store.db.execute("UPDATE lab_operations SET session='new-owner'");self.store.db.commit()
        with self.assertRaises(OwnershipLost):self.store.complete(doc['operation_id'],{'late':True})

    def test_second_worker_cannot_open_live_state(self):
        with self.assertRaises(BlockingIOError):LabStore(self.root/'worker')

    def rpc_server(self):
        endpoint='unix:'+str(self.root/'rpc.sock');self.server,self.cleanup=serve(self.service,endpoint)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        return LabTransport(endpoint,'client',self.key,self.store.worker_id)

    def test_real_authenticated_unix_rpc(self):
        self.start();t=self.rpc_server();identity=t.call('capabilities',{})
        self.assertEqual(identity['worker_id'],self.store.worker_id)
        lease=t.call('claim',dict(run=self.run,target=self.sha,holder=self.holder));self.assertEqual(lease['fence'],self.fence)
        d=self.doc();t.call('submit',self.args(document=d));self.done(d);self.assertEqual(t.call('fetch',self.args(operation_id=d['operation_id']))['body']['result']['value'],'known')

    def test_tampered_and_replayed_requests_rejected(self):
        self.start();content=dict(protocol='rea.lab/1',client='client',nonce=uuid.uuid4().hex,utc=time.time(),method='capabilities',arguments={},worker_id=self.store.worker_id)
        request=dict(content=content,mac=sign(bytes.fromhex('a'*64),content));self.service.rpc(request)
        with self.assertRaises(PermissionError):self.service.rpc(request)
        bad=copy.deepcopy(request);bad['content']['nonce']=uuid.uuid4().hex
        with self.assertRaises(PermissionError):self.service.rpc(bad)

    def test_https_required_and_secret_mode_checked(self):
        with self.assertRaises(ValueError):LabTransport('http://192.0.2.1/rpc','client',self.key,self.store.worker_id)
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):LabTransport('unix:/tmp/not-used','client',self.key,self.store.worker_id)

    def test_final_native_error_has_durable_failed_receipt(self):
        def work(ctx,p):raise NativeOperationFailed('known final API error')
        self.start(work);d=self.doc();self.submit(d);self.assertEqual(self.done(d)['state'],'failed')
        result=self.store.fetch(d['operation_id']);self.assertEqual(result['body']['error'],'known final API error')

    def test_uncertain_connection_error_never_gets_completion_receipt(self):
        def work(ctx,p):raise ConnectionError('unknown remote outcome')
        self.start(work);d=self.doc();self.submit(d);self.assertEqual(self.done(d)['state'],'unknown')
        with self.assertRaises(RecoveryRequired):self.store.fetch(d['operation_id'])

    def test_cancel_queued_work_does_not_execute(self):
        gate=threading.Event()
        def work(ctx,p):self.calls.append(1);gate.wait(2);return {'ok':True}
        self.start(work);a=self.doc();b=self.doc('queued');self.submit(a);self.submit(b);time.sleep(.05)
        self.service.command('client','cancel',self.args(operation_id=b['operation_id']));gate.set();self.done(a)
        self.assertEqual(self.store.operation(b['operation_id'])['state'],'cancelled');self.assertEqual(self.calls,[1])

    def test_replay_cache_survives_service_restart(self):
        self.start();content=dict(protocol='rea.lab/1',client='client',nonce=uuid.uuid4().hex,utc=time.time(),method='capabilities',arguments={},worker_id=self.store.worker_id)
        request=dict(content=content,mac=sign(bytes.fromhex('a'*64),content));self.service.rpc(request)
        registry=self.registry;clients=self.service.clients;self.service.close();self.service=LabService(self.store,registry,{self.sha:self.target},clients)
        with self.assertRaises(PermissionError):self.service.rpc(request)

    def test_worker_actual_process_crash_reopens_as_unknown(self):
        # Independent real child process; no executable analysis, VM or native service involved.
        root=self.root/'child'
        script='''import sys,pathlib,json,uuid
sys.path.insert(0,sys.argv[1])
from rea_lab_store import LabStore
s=LabStore(sys.argv[2]);r=uuid.uuid4().hex;f=s.claim_run(r,'a'*64,'test','holder')
d=dict(operation_id='d'*64,run_id=r,task_id='cut',target_sha256='a'*64,operation='fixture',parameters={},manifest_sha256='x',machine_id=s.machine_id)
s.submit(d,'test','holder',f);s.start('d'*64,['native']);pathlib.Path(sys.argv[2],'ready').write_text('yes')
import time
time.sleep(30)
'''
        p=subprocess.Popen([sys.executable,'-c',script,str(Path(__file__).resolve().parents[1]/'app'),str(root)])
        try:
            until=time.monotonic()+3
            while not (root/'ready').exists():
                if p.poll() is not None or time.monotonic()>until:self.fail('child did not reach dispatch boundary')
                time.sleep(.01)
            p.kill();p.wait(timeout=3);self.assertEqual(p.returncode,-9)
            reopened=LabStore(root)
            try:self.assertEqual(reopened.operation('d'*64)['state'],'unknown')
            finally:reopened.close()
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=3)

    def test_verified_https_roundtrip_and_wrong_ca_refusal(self):
        import shutil,ssl
        if not shutil.which('openssl'):self.skipTest('openssl unavailable for local TLS fixture')
        self.start();cert=self.root/'cert.pem';key=self.root/'tls.key'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),
            '-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1'],check=True,capture_output=True)
        key.chmod(0o600)
        self.server,self.cleanup=serve(self.service,'https://127.0.0.1:0/rpc',cert=cert,key=key)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        url='https://127.0.0.1:'+str(self.server.server_address[1])+'/rpc'
        t=LabTransport(url,'client',self.key,self.store.worker_id,ca_file=str(cert));self.assertEqual(t.call('capabilities',{})['worker_id'],self.store.worker_id)
        untrusted=LabTransport(url,'client',self.key,self.store.worker_id)
        with self.assertRaises(ssl.SSLCertVerificationError):untrusted.call('capabilities',{})

    def test_connection_dropped_after_submit_does_not_lose_or_duplicate_operation(self):
        self.start();transport=self.rpc_server();doc=self.doc()
        content=dict(protocol='rea.lab/1',client='client',nonce=uuid.uuid4().hex,utc=time.time(),method='submit',
                     arguments=self.args(document=doc),worker_id=self.store.worker_id)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
            connection.connect(transport.path);connection.sendall((canonical(dict(content=content,mac=sign(bytes.fromhex('a'*64),content)))+'\n').encode())
            connection.shutdown(socket.SHUT_WR)
        until=time.monotonic()+2
        while not self.store.db.execute('SELECT 1 FROM lab_operations').fetchone():
            if time.monotonic()>until:self.fail('submitted request not received')
            time.sleep(.01)
        self.done(doc);transport.call('submit',self.args(document=doc));packet=transport.call('fetch',self.args(operation_id=doc['operation_id']))
        self.assertEqual(packet['body']['result']['value'],'known');self.assertEqual(len(self.calls),1)

    def test_known_ghidra_error_is_final_only_after_owned_cleanup(self):
        from unittest.mock import Mock
        from rea_lab_worker import native_backend
        for active,alive,final in [(False,False,True),(True,False,False),(False,True,False)]:
            fake=SimpleNamespace(engine='fixture',ida=None,sandbox=None,
                pool=SimpleNamespace(active=active),clients=[SimpleNamespace(process=SimpleNamespace(poll=lambda:None if alive else 0))],
                execute=Mock(side_effect=ValueError('Ghidra returned failure: unknown symbol')))
            with patch.dict(os.environ,dict(os.environ)),patch('rea_agent_tools.AgentTools',return_value=fake):
                tools,registry=native_backend({'engine':'fixture'})
                exception=NativeOperationFailed if final else ValueError
                with self.assertRaises(exception):registry.operations['analysis.ghidra_decompile'].handler(None,{'procedure':'missing'})

    def test_run_target_binding_cannot_be_changed_by_an_authorized_client(self):
        self.start();doc=self.doc();doc['target_sha256']='c'*64
        with self.assertRaises(PermissionError):self.store.submit(doc,'operators',self.holder,self.fence)

    def test_different_client_realm_cannot_take_over_run(self):
        self.start()
        with self.assertRaises(PermissionError):self.store.claim_run(self.run,self.sha,'foreign','new-holder')

    def test_cancel_fence_is_rechecked_inside_mutation_transaction(self):
        self.start();self.service.close();self.service=None
        doc=dict(operation_id='9'*64,run_id=self.run,task_id='queued',target_sha256=self.sha,operation='analysis.fixture',parameters={},manifest_sha256='x',machine_id=self.store.machine_id)
        self.store.submit(doc,'operators',self.holder,self.fence)
        self.store.db.execute('UPDATE lab_leases SET fence=fence+1');self.store.db.commit()
        with self.assertRaises(OwnershipLost):self.store.cancel_queued(doc['operation_id'],self.run,'operators',self.holder,self.fence)
        self.assertEqual(self.store.operation(doc['operation_id'])['state'],'accepted')

    def test_authority_change_changes_manifest_and_does_not_replay_old_queue(self):
        self.start();registry=self.registry;clients=self.service.clients;manifest=self.service.manifest
        self.service.close();self.service=None;d=dict(operation_id='8'*64,run_id=self.run,task_id='queued',target_sha256=self.sha,
            operation='analysis.fixture',parameters={'procedure':'known'},manifest_sha256=manifest,machine_id=self.store.machine_id)
        self.store.submit(d,'operators',self.holder,self.fence)
        changed=copy.deepcopy(clients);changed['client']['privileges']=['user','operator-admin']
        self.service=LabService(self.store,registry,{self.sha:self.target},changed)
        self.assertNotEqual(self.service.manifest,manifest)
        self.assertEqual(self.store.operation(d['operation_id'])['state'],'reconciliation_required')

    def test_receipt_records_admission_without_disclosing_control_holder(self):
        self.start();d=self.doc();self.submit(d);self.done(d);receipt=self.store.fetch(d['operation_id'])['receipt']
        self.assertEqual(receipt['admission']['fence'],self.fence)
        self.assertEqual(receipt['admission']['principal'],'client')
        self.assertNotIn('holder',receipt['admission']);self.assertEqual(receipt['admission']['holder_sha256'],fingerprint(self.holder))


if __name__=='__main__':unittest.main()
