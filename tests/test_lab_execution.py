"""Real POSIX process cuts with inert fixture; no real IDA/Ghidra/model claims."""
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_execution import PosixExecutionHost,configuration_identity,process_identity,execution_endpoint
from rea_lab_platform_posix import PosixProcesses
from rea_lab_protocol import LabTransport
from rea_lab_store import LabStore
from rea_lab_worker import operation_id
from rea_task_store import RecoveryRequired,OwnershipLost
from rea_operations import fingerprint

FIXTURE=Path(__file__).with_name('lab_executor_fixture.py').resolve()


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='rea-exec-test-');self.root=Path(self.temp.name)
        self.target=self.root/'inert';self.target.write_bytes(b'known inert source fixture');self.sha=hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.key=self.root/'key';self.key.write_text('a'*64);self.key.chmod(0o600)
        store=LabStore(self.root/'state');self.worker=store.worker_id;store.close()
        self.config=dict(root=str(self.root/'state'),endpoint='unix:'+str(self.root/'control.sock'),fixture=str(self.root),targets={self.sha:str(self.target)},
            clients={'test':dict(token_file=str(self.key),targets=[self.sha],operations=['analysis.fixture'])})
        self.path=self.root/'server.json';self.path.write_text(json.dumps(self.config));self.path.chmod(0o600)
        self.profile=dict(endpoint=self.config['endpoint'],client_id='test',token_file=str(self.key),expected_worker_id=self.worker)
        self.transport=LabTransport(**self.profile);self.host=self.new_host();self.controls=[];self.identity=None
        self.run=uuid.uuid4().hex;self.holder='b'*64;self.fence=None

    def new_host(self):return PosixExecutionHost(self.path,command=[sys.executable,str(FIXTURE),'executor','--config',str(self.path)])

    def tearDown(self):
        # Release only OUR source-known children so graceful executor cleanup is bounded.
        for task in ('one','two','three'):(self.root/(task+'.release')).touch()
        for control in self.controls:
            if control.poll() is None:control.terminate()
            control.wait(timeout=8)
        try:self.host.stop_owned(timeout=8)
        except (FileNotFoundError,ConnectionRefusedError):pass
        self.temp.cleanup()

    def wait(self,fn,timeout=8):
        until=time.monotonic()+timeout
        while True:
            try:
                result=fn()
                if result:return result
            except (ConnectionRefusedError,FileNotFoundError):pass
            if time.monotonic()>until:self.fail('fixture condition deadline')
            time.sleep(.02)

    def start(self, *, pause_ready=False):
        out=(self.root/('control-'+str(len(self.controls))+'.log')).open('wb')
        child=subprocess.Popen([sys.executable,str(FIXTURE),'serve','--config',str(self.path),
                                *(['--pause-ready'] if pause_ready else [])],stdout=out,stderr=out,
                               env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'));out.close();self.controls.append(child)
        if not pause_ready:self.identity=self.wait(lambda:self.transport.call('capabilities',{}))
        return child

    def claim(self,holder=None):
        if holder:self.holder=holder
        self.fence=self.transport.call('claim',dict(run=self.run,target=self.sha,holder=self.holder))['fence']

    def call(self,method,**args):return self.transport.call(method,dict(run=self.run,holder=self.holder,fence=self.fence,**args))

    def doc(self,task='one'):
        params={'procedure':task};op='analysis.fixture'
        return dict(operation_id=operation_id(self.worker,self.run,task,op,self.sha,params),run_id=self.run,task_id=task,
            operation=op,parameters=params,target_sha256=self.sha,machine_id=self.identity['machine_id'],manifest_sha256=self.identity['manifest_sha256'])

    def dispatched(self):
        path=self.root/'dispatches.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def finish(self,d):
        (self.root/(d['task_id']+'.release')).touch()
        self.wait(lambda:self.call('status',operation_id=d['operation_id'])['state'] in ('completed','failed'))
        return self.call('fetch',operation_id=d['operation_id'])

    def test_first_control_request_during_ready_notification(self):
        self.start(pause_ready=True)
        try:
            self.wait((self.root/'control-notifying').exists)
            identity=self.transport.call('capabilities',{})
            self.assertEqual(identity['worker_id'],self.worker)
            self.assertTrue(identity['readiness']['ready'])
        finally:
            (self.root/'control-notified').touch()

    def test_control_killed_before_submission_does_not_dispatch(self):
        c=self.start();identity=self.identity;c.kill();c.wait();self.start()
        self.assertEqual(self.identity['runtime'],identity['runtime']);self.assertFalse(self.dispatched())
        profiles=identity['execution']['capabilities']['profiles']
        for name in ('ida','ghidra'):
            self.assertFalse(profiles[name]['server_completion_receipt']);self.assertFalse(profiles[name]['server_operation_status'])

    def test_slow_active_executor_never_spawns_second_executor(self):
        self.start()
        with patch.object(self.host,'probe',side_effect=TimeoutError('simulated unresponsive API')):
            with self.assertRaises(BlockingIOError):self.host.ensure()
        self.assertIsNone(self.host.child);self.assertFalse(self.dispatched())

    def test_executor_endpoint_refusal_releases_writer_without_dispatch(self):
        path=Path(execution_endpoint(self.config)[5:]);path.write_text('refuse unsafe socket replacement')
        try:
            p=subprocess.run([sys.executable,str(FIXTURE),'executor','--config',str(self.path)],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
            self.assertNotEqual(p.returncode,0);self.assertIn(b'Refusing unsafe socket',p.stderr)
            store=LabStore(self.root/'state');store.close();self.assertFalse(self.dispatched())
        finally:path.unlink()

    def test_control_sigkill_inflight_native_finishes_without_replay(self):
        c=self.start();self.claim();d=self.doc();self.call('submit',document=d);self.wait(self.dispatched)
        owner=self.identity['execution'];c.kill();c.wait();(self.root/'one.release').touch();self.start()
        p=self.finish(d);self.assertEqual(p['receipt']['state'],'completed');self.assertEqual(len(self.dispatched()),1)
        self.assertEqual(self.identity['execution'],owner);self.assertEqual(p['receipt']['execution'],owner)
        self.call('submit',document=d);self.assertEqual(len(self.dispatched()),1)

    def test_completion_before_client_fetch_survives_repeated_control_cuts(self):
        c=self.start();self.claim();d=self.doc();self.call('submit',document=d)
        packet=self.finish(d)
        for _ in range(3):
            c.kill();c.wait();c=self.start()
            self.assertEqual(self.call('fetch',operation_id=d['operation_id']),packet)
        self.assertEqual(len(self.dispatched()),1)

    def test_duplicate_operation_during_running_has_single_native_child(self):
        self.start();self.claim();d=self.doc();self.call('submit',document=d);self.wait(self.dispatched)
        for _ in range(4):self.call('submit',document=d)
        self.finish(d);self.assertEqual(len(self.dispatched()),1)

    def test_control_dies_with_accepted_not_dispatched_operation(self):
        c=self.start();self.claim();one=self.doc();two=self.doc('two')
        self.call('submit',document=one);self.wait(self.dispatched);self.call('submit',document=two)
        self.assertEqual(self.call('status',operation_id=two['operation_id'])['state'],'accepted')
        c.kill();c.wait();self.start()
        self.assertEqual(self.call('status',operation_id=two['operation_id'])['state'],'accepted')
        self.finish(one);self.finish(two)
        self.assertEqual([v['task'] for v in self.dispatched()],['one','two'])

    def test_native_child_death_is_failed_receipt_not_control_recovery_success(self):
        self.start();self.claim();d=self.doc();self.call('submit',document=d);child=self.wait(self.dispatched)[0]
        os.kill(child['pid'],signal.SIGKILL)
        self.wait(lambda:self.call('status',operation_id=d['operation_id'])['state']=='failed')
        packet=self.call('fetch',operation_id=d['operation_id'])
        self.assertEqual(packet['receipt']['state'],'failed');self.assertIn('final exit -9',packet['body']['error'])

    def test_executor_death_leaves_unknown_reservation_and_never_adopts_pid(self):
        self.start();self.claim();d=self.doc();self.call('submit',document=d);self.wait(self.dispatched)
        old=self.identity['execution']['process'];os.kill(old['pid'],signal.SIGKILL)
        self.wait(lambda:Path('/proc',str(old['pid']),'stat').read_text().rsplit(')',1)[1].split()[0]=='Z')
        self.identity=self.host.ensure()
        row=self.call('status',operation_id=d['operation_id']);self.assertEqual(row['state'],'unknown')
        self.call('submit',document=d);self.assertEqual(len(self.dispatched()),1)
        with self.assertRaises(RecoveryRequired):self.call('fetch',operation_id=d['operation_id'])
        (self.root/'one.release').touch()

    def test_corrupt_artifact_is_rejected_without_native_repeat(self):
        self.start();self.claim();d=self.doc();self.call('submit',document=d);p=self.finish(d)
        path=self.root/'state/results'/p['receipt']['artifact']['sha256'];path.write_bytes(b'corrupt')
        with self.assertRaises(RecoveryRequired):self.call('fetch',operation_id=d['operation_id'])
        self.assertEqual(len(self.dispatched()),1)

    def test_corrupt_receipt_is_rejected_without_native_repeat(self):
        self.start();self.claim();d=self.doc();self.call('submit',document=d);self.finish(d)
        with sqlite3.connect(self.root/'state/worker.sqlite') as db:db.execute("UPDATE lab_operations SET receipt_sha='bad'")
        with self.assertRaises(RecoveryRequired):self.call('fetch',operation_id=d['operation_id'])
        self.assertEqual(len(self.dispatched()),1)

    def test_configuration_drift_refuses_existing_executor(self):
        self.start();changed=dict(self.config,fixture='other');self.path.write_text(json.dumps(changed))
        with self.assertRaises(RecoveryRequired):self.new_host().ensure()

    def test_two_control_processes_cannot_bind_same_profile(self):
        self.start()
        p=subprocess.run([sys.executable,str(FIXTURE),'serve','--config',str(self.path)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
        self.assertNotEqual(p.returncode,0);self.assertEqual(self.host.probe()['runtime'],self.identity['runtime'])

    def test_native_completion_survives_executor_orderly_restart(self):
        self.start();self.claim();d=self.doc();self.call('submit',document=d);p=self.finish(d)
        self.host.stop_owned();self.host.ensure()
        self.assertEqual(self.call('fetch',operation_id=d['operation_id']),p);self.assertEqual(len(self.dispatched()),1)

    def test_lifecycle_signal_refuses_reused_process_identity(self):
        self.start();real=process_identity
        with patch('rea_lab_execution.process_identity',side_effect=lambda pid:dict(real(pid),start_ticks='wrong')):
            with self.assertRaises(RecoveryRequired):self.host.stop_owned()

    def test_old_execution_session_cannot_complete_after_executor_restart(self):
        self.start();self.claim();d=self.doc();self.call('submit',document=d);self.wait(self.dispatched)
        old=self.identity['runtime']['session'];pid=self.identity['runtime']['pid'];os.kill(pid,signal.SIGKILL)
        self.wait(lambda:Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()[0]=='Z')
        # The store is exclusively re-owned by a new executor, and running -> unknown.
        self.host.ensure()
        with sqlite3.connect(self.root/'state/worker.sqlite') as db:
            state,session=db.execute('SELECT state,session FROM lab_operations WHERE id=?',(d['operation_id'],)).fetchone()
        self.assertEqual((state,session),('unknown',old))
        self.assertNotEqual(self.host.probe()['runtime']['session'],old)
        with self.assertRaises(RecoveryRequired):self.call('fetch',operation_id=d['operation_id'])


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        self.processes = PosixProcesses()
        self.identity = self.processes.identity()
        self.host = Mock(child=None)
        self.host.probe.return_value = {'execution': {'process': self.identity}}

    def test_stop_owned_accepts_esrch_poll_only_after_authenticated_signal(self):
        read_text = Path.read_text
        stat_path = Path('/proc', str(self.identity['pid']), 'stat')

        def read_after_exit(path, *args, **kwargs):
            if path == stat_path:
                raise ProcessLookupError(errno.ESRCH, 'Owned process exited during poll')
            return read_text(path, *args, **kwargs)

        with patch('rea_lab_execution.process_identity', return_value=self.identity), \
                patch('rea_lab_execution.get_platform', return_value=Mock(processes=self.processes)), \
                patch.object(self.processes, 'signal_identity') as send_signal, \
                patch.object(Path, 'read_text', new=read_after_exit):
            PosixExecutionHost.stop_owned(self.host, timeout=0)
        send_signal.assert_called_once_with(self.identity)

    def test_stop_owned_keeps_timeout_for_live_process(self):
        with patch('rea_lab_execution.process_identity', return_value=self.identity), \
                patch('rea_lab_execution.get_platform', return_value=Mock(processes=self.processes)), \
                patch.object(self.processes, 'signal_identity') as send_signal, \
                patch('rea_lab_execution.time.monotonic', side_effect=(1.0, 2.0)):
            with self.assertRaisesRegex(TimeoutError, 'Executor draining'):
                PosixExecutionHost.stop_owned(self.host, timeout=0)
        send_signal.assert_called_once_with(self.identity)


if __name__=='__main__':unittest.main()
