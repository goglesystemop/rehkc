"""W2a real Linux contracts + explicitly simulated Windows-facing dependencies."""
from dataclasses import replace
import errno
import io
import json
import os
from pathlib import Path
import signal
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_platform import (get_platform,backend_for,using_backend,PlatformUnavailable,
    ProcessOwner,PrivateStorage,SecretProvider,LocalExecutorChannel,ServiceLifecycle,ExecutionHost)
from rea_lab_platform_posix import PosixProcesses, PosixStorage
from rea_orchestrator import EvidenceStore
from rea_task_store import TaskStore
from rea_trace import ArtifactStore
from rea_lab_store import LabStore
from rea_lab_worker import operation_id
from rea_operations import fingerprint
from rea_agent_tools import AgentTools
from rea_run_coordinator import RunCoordinator
from rea_operations import Operation,OperationRegistry,Authority,Invocation
from rea_model_adapter import object_schema
from rea_task_store import OwnershipLost

def fixture_discovery(master,invocation):return {'ready':True}
def fixture_read(ctx,parameters):return ctx.publish('fixture_observation',{'simulated':True})

class WindowsIdentityDouble:
    """Windows-shaped identity DATA only; no HANDLE/SID/SCM APIs are implemented."""
    def __init__(self):self.generation=0;self.alive=None
    def coordinator_identity(self):
        self.generation+=1
        return dict(schema='simulated.windows-owner/1',service_sid='S-1-5-fixture',boot_epoch='fixture-boot',
                    creation_filetime=123456,executor_generation=self.generation)
    def owner_alive(self,owner):return self.alive

class RecordingStorage(PosixStorage):
    """Test double delegates to Linux, NEVER a Windows ACL/durability implementation."""
    def __init__(self):self.calls=[]
    def open_file(self,*args,**kw):self.calls.append('open');return super().open_file(*args,**kw)
    def flush_file(self,*args):self.calls.append('flush-file');return super().flush_file(*args)
    def flush_directory(self,*args):self.calls.append('flush-directory');return super().flush_directory(*args)
    def publish_object(self,*args):self.calls.append('publish');return super().publish_object(*args)

class PlatformTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.backend=get_platform();self.storage=self.backend.storage
    def test_posix_contracts_structurally_implemented(self):
        for service,contract in [(self.storage,PrivateStorage),(self.backend.processes,ProcessOwner),(self.backend.secrets,SecretProvider),
                                 (self.backend.channel,LocalExecutorChannel),(self.backend.lifecycle,ServiceLifecycle)]:self.assertIsInstance(service,contract)
        from rea_lab_execution import PosixExecutionHost
        for method in ('ensure','forward','stop_owned'):self.assertTrue(callable(getattr(PosixExecutionHost,method)))
    def test_windows_backend_capabilities_honestly_unavailable(self):
        windows=backend_for('win32');self.assertFalse(any(windows.capabilities.values()))
        for feature in windows.capabilities:
            with self.assertRaises(PlatformUnavailable):windows.require(feature)
    def test_windows_operations_fail_closed_without_fs_mutation(self):
        windows=backend_for('win32');path=self.root/'must-not-be-created'/'e.sqlite'
        with self.assertRaises(PlatformUnavailable):EvidenceStore(path,platform=windows)
        self.assertFalse(path.parent.exists())
        for service,method,args in [(windows.storage,'private_directory',(self.root/'new',)),(windows.processes,'identity',()),
             (windows.processes,'spawn',(['arbitrary'],)),(windows.secrets,'hmac_key',('missing',)),
             (windows.channel,'request',('pipe:missing',b'',1,1)),(windows.lifecycle,'notify',('ready',))]:
            with self.assertRaises(PlatformUnavailable):getattr(service,method)(*args)
    def test_trusted_injection_restores_default_after_error(self):
        before=get_platform()
        try:
            with using_backend(backend_for('win32')):
                self.assertEqual(get_platform().name,'win32');raise ValueError('test')
        except ValueError:pass
        self.assertIs(get_platform(),before)
    def test_storage_rejects_world_readable_directory(self):
        p = self.root / 'shared'
        p.mkdir(mode=0o700)
        p.chmod(0o755)
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o755)
        with self.assertRaises(ValueError):self.storage.private_directory(p)
    def test_storage_accepts_private_directory(self):
        p = self.root / 'private'
        p.mkdir(mode=0o700)
        p.chmod(0o700)
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o700)
        self.assertEqual(self.storage.private_directory(p), p)
    def test_storage_rejects_directory_symlink(self):
        p=self.root/'link';p.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(ValueError):self.storage.private_directory(p)
    def test_storage_rejects_file_symlink_hardlink_and_shared_mode(self):
        p=self.root/'file';p.write_bytes(b'x');p.chmod(0o600)
        link=self.root/'link';link.symlink_to(p)
        with self.assertRaises(OSError):self.storage.open_file(link,os.O_RDONLY)
        hard=self.root/'hard';os.link(p,hard)
        with self.assertRaises(ValueError):self.storage.open_file(hard,os.O_RDONLY)
        hard.unlink();p.chmod(0o644)
        with self.assertRaises(ValueError):self.storage.open_file(p,os.O_RDONLY)
    def test_lock_exclusive_and_released_on_exception(self):
        lock=self.root/'lease'
        with self.assertRaises(RuntimeError):
            with self.storage.lock(lock,blocking=False):
                with self.assertRaises(BlockingIOError):self.storage.acquire_lock(lock,blocking=False)
                raise RuntimeError('cut')
        fd=self.storage.acquire_lock(lock,blocking=False);self.storage.release_lock(fd)
    def test_secret_provider_permissions_bounds_and_format(self):
        p=self.root/'secret';p.write_text('a'*64+'\n');p.chmod(0o600)
        self.assertEqual(self.backend.secrets.hmac_key(p),bytes.fromhex('a'*64))
        p.write_text('x'*300)
        with self.assertRaises(ValueError):self.backend.secrets.hmac_key(p)
        p.write_text('a'*64);p.chmod(0o644)
        with self.assertRaises(ValueError):self.backend.secrets.hmac_key(p)
    def test_artifact_publication_and_verification_through_injected_storage(self):
        storage=RecordingStorage();store=ArtifactStore(self.root/'objects',storage=storage)
        ref=store.put(io.BytesIO(b'known inert artifact'));self.assertTrue(store.verify(ref))
        self.assertLess(storage.calls.index('flush-file'),storage.calls.index('publish'))
        self.assertIn('flush-directory',storage.calls)
        (store.root/ref['sha256']).write_bytes(b'corrupt')
        with self.assertRaises(ValueError):store.verify(ref)
    def test_publish_failure_does_not_return_false_receipt_or_leak_temp(self):
        store=ArtifactStore(self.root/'objects')
        with patch.object(store.storage,'publish_object',side_effect=OSError('disk failure')):
            with self.assertRaises(OSError):store.put(io.BytesIO(b'known'))
        self.assertFalse(list(store.root.glob('incoming-*')))
    def test_labstore_receipt_after_flush_and_old_session_fenced(self):
        storage=RecordingStorage();backend=replace(self.backend,storage=storage)
        store=LabStore(self.root/'worker',platform=backend)
        try:
            run='a'*32;holder='b'*64;target='c'*64;params={};op='fixture.read';task='one'
            fence=store.claim_run(run,target,'realm',holder)
            doc=dict(operation_id=operation_id(store.worker_id,run,task,op,target,params),run_id=run,task_id=task,operation=op,
                     parameters=params,target_sha256=target,machine_id=store.machine_id,manifest_sha256='d'*64)
            store.submit(doc,'realm',holder,fence);store.start(doc['operation_id'],['resource'])
            store.complete(doc['operation_id'],{'ok':True});self.assertTrue(store.fetch(doc['operation_id']))
            self.assertIn('publish',storage.calls);self.assertIn('flush-directory',storage.calls)
            with self.assertRaises(OwnershipLost):store.complete(doc['operation_id'],{'late':True})
        finally:store.close()
    def test_evidence_and_taskstore_keep_same_connection_and_schema(self):
        storage=RecordingStorage();store=EvidenceStore(self.root/'evidence',platform=replace(self.backend,storage=storage))
        try:
            journal=TaskStore(store);self.assertIs(journal.db,store.db)
            self.assertEqual(store.db.execute('PRAGMA journal_mode').fetchone()[0],'delete')
            self.assertEqual(store.db.execute('PRAGMA synchronous').fetchone()[0],2)
            self.assertIn('open',storage.calls)
        finally:store.close()
    def test_coordinator_receipts_resume_with_non_posix_identity_double(self):
        owner=WindowsIdentityDouble();backend=replace(self.backend,name='SIMULATED identity / real Linux storage',processes=owner)
        path=self.root/'inert';path.write_bytes(b'known inert fixture')
        store=EvidenceStore(self.root/'identity.sqlite',platform=backend)
        registry=OperationRegistry();registry.register(Operation('fixture.read','1',object_schema({}),fixture_read,discover=fixture_discovery))
        authority=Authority('fixture',{'local':{'operations':['fixture.read'],'privileges':['user']}})
        try:
            with using_backend(backend):
                c=RunCoordinator(path,store,registry,authority);run=c.run_id
                self.assertIn('service_sid',c.owner);c.execute('read',Invocation('fixture.read'));c.close(completed=True)
                before=store.read(run,c.master.digest)
                resumed=RunCoordinator(path,store,registry,authority,run_id=run)
                resumed.execute('read',Invocation('fixture.read'));resumed.close(completed=True)
                self.assertEqual(before,store.read(run,resumed.master.digest))
        finally:store.close()
    def test_unverifiable_identity_double_cannot_steal_lease(self):
        owner=WindowsIdentityDouble();backend=replace(self.backend,processes=owner)
        store=EvidenceStore(self.root/'lease.sqlite',platform=backend)
        try:
            journal=TaskStore(store);run='e'*32;journal.create(run,'digest',{'wall_seconds':30},'config',{})
            with using_backend(backend):
                first=owner.coordinator_identity();second=owner.coordinator_identity();journal.acquire(run,first)
                with self.assertRaises(OwnershipLost):journal.acquire(run,second)
                owner.alive=False;new=journal.acquire(run,second);self.assertEqual(new,2)
        finally:store.close()
    def test_lazy_ghidra_not_loaded_or_started_for_agenttools_creation(self):
        tools=AgentTools('not-launched');self.assertIsNone(tools._pool);self.assertTrue(tools.close());self.assertIsNone(tools._pool)
    def test_process_identity_and_local_foreign_owner_liveness(self):
        proc=self.backend.processes;identity=proc.coordinator_identity();self.assertTrue(proc.owner_alive(identity))
        self.assertIsNone(proc.owner_alive(dict(identity,host='foreign-host')));self.assertFalse(proc.owner_alive(dict(identity,boot='previous-boot')))
    def test_pid_birth_mismatch_refuses_signal_actual_owned_child(self):
        proc=self.backend.processes;child=proc.spawn([sys.executable,'-c','import time;time.sleep(10)'])
        try:
            birth=proc.identity(child.pid)
            with self.assertRaises(ValueError):proc.signal_identity(dict(birth,start_ticks='wrong'))
            self.assertIsNone(child.poll());proc.signal_identity(birth);child.wait(timeout=3);self.assertTrue(proc.exited(birth))
        finally:
            if child.poll() is None:proc.signal_group(child.pid,force=True);child.wait()
    def test_lifecycle_stop_handler_restores_previous_handlers(self):
        event=threading.Event();previous=signal.getsignal(signal.SIGTERM)
        with self.backend.lifecycle.stop_handlers(event):signal.getsignal(signal.SIGTERM)(signal.SIGTERM,None)
        self.assertTrue(event.is_set());self.assertIs(signal.getsignal(signal.SIGTERM),previous)
        for state in ('ready','draining','stopped'):self.backend.lifecycle.notify(state)
        with self.assertRaises(ValueError):self.backend.lifecycle.notify('completed-native')
    def test_executor_stop_handler_stays_installed_during_receipt_drain(self):
        from rea_lab_execution import run_executor
        previous=signal.getsignal(signal.SIGTERM);calls=[]
        def request_stop():
            handler=signal.getsignal(signal.SIGTERM);self.assertIsNot(handler,previous)
            handler(signal.SIGTERM,None);calls.append('stop')
        store=Mock();service=Mock(identity={});service.start_dispatcher.side_effect=request_stop
        service.close.side_effect=request_stop;server=Mock();server.serve_forever.return_value=None
        config=self.root/'server.json';config.write_text(json.dumps(dict(root=str(self.root/'state'),clients={},targets={})))
        with patch('rea_lab_store.LabStore',return_value=store),patch('rea_lab_worker.LabService',return_value=service),\
             patch('rea_lab_worker.serve',return_value=(server,lambda:None)),patch('builtins.print'):
            run_executor(config,lambda config:(None,OperationRegistry()))
        self.assertEqual(calls,['stop','stop']);store.close.assert_called_once()
        self.assertIs(signal.getsignal(signal.SIGTERM),previous)
    def test_private_channel_real_unix_roundtrip(self):
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):self.wfile.write(self.rfile.readline(64))
        class Mixin:pass
        endpoint='unix:'+str(self.root/'rpc');server,cleanup=self.backend.channel.listen(endpoint,Handler,Mixin)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:self.assertEqual(self.backend.channel.request(endpoint,b'known',1,64),b'known\n')
        finally:server.shutdown();server.server_close();thread.join();cleanup()

class PosixProcessExitTests(unittest.TestCase):
    def setUp(self):
        self.processes = PosixProcesses()
        self.identity = self.processes.identity()
        self.stat_path = Path('/proc', str(self.identity['pid']), 'stat')
        self.stat_text = self.stat_path.read_text()

    def proc_stat(self, *reads):
        actual_read = Path.read_text
        probe = Mock(side_effect=reads)

        def read(path, *args, **kwargs):
            if path == self.stat_path:
                return probe()
            return actual_read(path, *args, **kwargs)

        return patch.object(Path, 'read_text', new=read)

    def test_exited_accepts_pid_absence_on_either_read(self):
        for code in (errno.ENOENT, errno.ESRCH):
            for first_reads in ((), (self.stat_text,)):
                with self.subTest(errno=code, read=len(first_reads)+1):
                    with self.proc_stat(*first_reads, OSError(code, os.strerror(code))):
                        self.assertTrue(self.processes.exited(self.identity))

    def test_exited_observes_normal_child_exit(self):
        with subprocess.Popen(
                [sys.executable, '-c', 'import sys; sys.stdin.buffer.read()'],
                stdin=subprocess.PIPE) as child:
            try:
                identity = self.processes.identity(child.pid)
                self.assertFalse(self.processes.exited(identity))
                child.stdin.close()
                self.assertEqual(child.wait(timeout=3), 0)
                self.assertTrue(self.processes.exited(identity))
            finally:
                if child.poll() is None:
                    child.kill()

    def test_exited_propagates_uncertain_proc_errors(self):
        for code in (errno.EACCES, errno.EPERM, errno.EIO):
            for first_reads in ((), (self.stat_text,)):
                with self.subTest(errno=code, read=len(first_reads)+1):
                    with self.proc_stat(*first_reads, OSError(code, os.strerror(code))):
                        with self.assertRaises(OSError) as error:
                            self.processes.exited(self.identity)
                    self.assertEqual(error.exception.errno, code)

    def test_exited_does_not_treat_missing_boot_id_as_pid_absence(self):
        boot_path = Path('/proc/sys/kernel/random/boot_id')
        actual_read = Path.read_text

        def read(path, *args, **kwargs):
            if path == boot_path:
                raise FileNotFoundError(errno.ENOENT, 'Missing boot identity', path)
            return actual_read(path, *args, **kwargs)

        with patch.object(Path, 'read_text', new=read):
            with self.assertRaises(FileNotFoundError):
                self.processes.exited(self.identity)

    def test_exited_distinguishes_live_pid_reuse_on_either_read(self):
        name, _, fields = self.stat_text.rpartition(')')
        status = fields.split()
        status[19] = str(int(status[19]) + 1)
        reused_stat = name + ') ' + ' '.join(status)

        for first_reads in ((), (self.stat_text,)):
            with self.subTest(read=len(first_reads)+1):
                with self.proc_stat(*first_reads, reused_stat), patch('rea_lab_platform_posix.os.kill') as kill:
                    self.assertTrue(self.processes.exited(self.identity))
                kill.assert_not_called()

    def test_signal_identity_refuses_changed_birth_or_owner(self):
        other_uid = self.identity['uid'] + 1
        for actual, requested in (
            (self.identity, dict(self.identity, start_ticks='different')),
            (dict(self.identity, uid=other_uid), dict(self.identity, uid=other_uid)),
        ):
            with self.subTest(requested=requested):
                with patch.object(self.processes, 'identity', return_value=actual):
                    with patch('rea_lab_platform_posix.os.kill') as kill:
                        with self.assertRaises(ValueError):
                            self.processes.signal_identity(requested)
                kill.assert_not_called()


if __name__=='__main__':unittest.main()
