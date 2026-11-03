"""Control-plane/executor ownership boundary. Only POSIX hosting is implemented.

The authenticated executor owns the EXISTING LabStore and native sessions. A gateway
may disappear at any point without taking its stdio/native transports with it.
Process presence is liveness only; completion always requires a validated receipt.
"""
from contextlib import contextmanager
from dataclasses import asdict,dataclass
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import time
from rea_lab_platform import get_platform,ExecutionHost

from rea_lab_protocol import MAX_MESSAGE,LabTransport,decode
from rea_operations import canonical,fingerprint
from rea_task_store import RecoveryRequired


@dataclass(frozen=True)
class RecoveryCapability:
    """Declarative native guarantees, not a licence to retry a 'read' operation."""
    transport_owner: str
    server_operation_status: bool = False
    server_completion_receipt: bool = False
    executor_receipt: bool = True
    recover_after_control_loss: str = 'follow same executor; validate durable receipt'
    recover_after_executor_loss: str = 'unknown; retain resource reservation; no automatic native replay'
    native_cancel_attested: bool = False


def native_recovery_profiles():
    return dict(version='rea.native-recovery/1',profiles={
        'ghidra':asdict(RecoveryCapability('executor-owned stdio/headless process tree')),
        'ida':asdict(RecoveryCapability('executor-owned HTTP MCP request; pinned database instance')),
        'other':asdict(RecoveryCapability('trusted registered handler; no external receipt contract assumed'))})


def private_directory(path):return get_platform().storage.private_directory(path)

@contextmanager
def private_lock(path,*,blocking=True):
    with get_platform().storage.lock(path,blocking=blocking) as handle:yield handle

def process_identity(pid=None):return get_platform().processes.identity(pid)

def execution_endpoint(config):
    return get_platform().channel.executor_endpoint(private_directory(config['root']))


def configuration_identity(config):
    # Include secret CONTENT fingerprints (never the keys) so a replaced credential
    # cannot silently reattach a gateway to an executor retaining the old authority.
    from rea_lab_protocol import private_secret
    return fingerprint(dict(config=config,keys={name:hashlib.sha256(private_secret(v['token_file'])).hexdigest()
                                               for name,v in config['clients'].items()}))


class PosixExecutionHost:
    def spawn_executor(self,*args,**kwargs):return get_platform().processes.spawn(*args,**kwargs)

    def __init__(self, config_path, *, command=None):
        self.path=Path(config_path).resolve(strict=True);self.config=json.loads(self.path.read_text())
        self.root=private_directory(self.config['root']);self.endpoint=execution_endpoint(self.config)
        self.configuration_sha256=configuration_identity(self.config)
        # Tests may inject a TRUSTED local fixture executable at construction time.
        # No command/handler path is accepted in RPC, model output or server.json.
        self.command=command or [sys.executable,str(Path(__file__).with_name('rea_lab_worker.py')),'executor','--config',str(self.path)]
        self.child=None;self.identity=None

    def probe(self):
        # Read-only identity lookup never opens LabStore or acquires its writer lock.
        import sqlite3
        conn=sqlite3.connect('file:'+str(self.root/'worker.sqlite')+'?mode=ro',uri=True)
        try:worker=conn.execute("SELECT value FROM lab_meta WHERE key='worker_id'").fetchone()[0]
        finally:conn.close()
        client,grant=next(iter(self.config['clients'].items()))
        profile=dict(endpoint=self.endpoint,client_id=client,token_file=grant['token_file'],expected_worker_id=worker)
        identity=LabTransport(**profile).call('capabilities',{},timeout=2)
        if identity.get('readiness',{}).get('ready') is False:raise TimeoutError('Executor startup not ready')
        execution=identity.get('execution',{})
        from rea_run_coordinator import code_identity
        if (execution.get('protocol')!='rea.executor/1' or execution.get('configuration_sha256')!=self.configuration_sha256
                or execution.get('code_identity')!=code_identity()):
            raise RecoveryRequired('Executor identity/configuration changed')
        expected=execution.get('process')
        if not expected or expected!=process_identity(expected['pid']) or not get_platform().processes.is_current_user(expected):
            raise RecoveryRequired('Executor process identity changed')
        self.identity=identity;return identity

    def ensure(self):
        with private_lock(self.root/'executor-bootstrap.lock'):
            try:return self.probe()
            except (ConnectionRefusedError,FileNotFoundError,ConnectionResetError,BrokenPipeError,TimeoutError):pass
            # Existing active/starting executor holds this lock. Never launch a second
            # executor just because its API is slow or temporarily unavailable.
            with private_lock(self.root/'worker.lock',blocking=False):pass
            log=self.root/'executor.log'
            fd=get_platform().storage.open_file(log,os.O_WRONLY|os.O_CREAT|os.O_APPEND)
            try:
                self.child=self.spawn_executor(self.command,stdin=subprocess.DEVNULL,stdout=fd,stderr=fd,
                    close_fds=True,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
            finally:os.close(fd)
            deadline=time.monotonic()+20
            while True:
                try:return self.probe()
                except (ConnectionRefusedError,FileNotFoundError,ConnectionResetError,BrokenPipeError,TimeoutError):
                    if self.child.poll() is not None or time.monotonic()>deadline:
                        raise RecoveryRequired('Executor did not become ready; inspect private executor.log')
                    time.sleep(.05)

    def forward(self, request):
        # Unmodified end-to-end HMAC envelope. Executor authorizes and journals every
        # request; the gateway cannot fabricate completion by changing a reply.
        raw=canonical(request).encode()
        if len(raw)>MAX_MESSAGE:raise ValueError('Executor wire budget exceeded')
        return decode(get_platform().channel.request(self.endpoint,raw,5,MAX_MESSAGE))

    def stop_owned(self, timeout=120):
        identity=self.probe()['execution']['process']
        # Both the private authenticated endpoint and kernel birth identity are
        # checked immediately before signalling. Never signal an arbitrary PID.
        if process_identity(identity['pid'])!=identity:raise RecoveryRequired('Executor PID ownership changed')
        get_platform().processes.signal_identity(identity);deadline=time.monotonic()+timeout
        while True:
            if self.child is not None and self.child.pid==identity['pid'] and self.child.poll() is not None:return
            if get_platform().processes.exited(identity):return
            if time.monotonic()>deadline:raise TimeoutError('Executor draining; native services were not force-killed')
            time.sleep(.05)


class ControlGateway:
    def __init__(self,host,*,ready=True):self.host=host;self.ready=ready
    def rpc(self,request):
        if not self.ready:raise RecoveryRequired('Control not ready')
        return self.host.forward(request)


class WindowsExecutionHost(PosixExecutionHost):
    """Same authenticated journal/reattach logic, Windows-owned launch mechanism.

    Foreground/test-owned background only. SSH logoff survival is measured by the
    live harness; permanent SCM identity/restart/reboot contracts are W2b-B.
    """
    def spawn_executor(self,*args,**kwargs):return get_platform().processes.spawn_executor(*args,**kwargs)


def execution_host(config_path,**kwargs):
    cls=WindowsExecutionHost if get_platform().name=='windows-native-foreground' else PosixExecutionHost
    return cls(config_path,**kwargs)


def run_gateway(config_path, *, command=None,host_factory=None):
    """Control lifetime is deliberately detached from executor/native lifetime."""
    import threading
    from rea_lab_worker import serve
    host=(host_factory or execution_host)(config_path,command=command)
    with private_lock(host.root/'control.lock',blocking=False):
        identity=host.ensure();gateway=ControlGateway(host,ready=False);server,cleanup=serve(gateway,host.config['endpoint'],
            cert=host.config.get('tls_cert'),key=host.config.get('tls_key'))
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        stop=threading.Event()
        lifecycle=get_platform().lifecycle
        with lifecycle.stop_handlers(stop):
            # Arm the gateway before the first request can reach its handler.
            gateway.ready=not stop.is_set()
            thread.start()
            try:
                lifecycle.notify('ready')
                print(json.dumps(dict(control=process_identity(),executor=identity)),flush=True)
                stop.wait()
            finally:
                gateway.ready=False
                lifecycle.notify('draining');server.shutdown();server.server_close();thread.join(timeout=2);cleanup();lifecycle.notify('stopped')


def run_executor(config_path, backend):
    """Portable execution logic; POSIX hosting/IPC are explicit replaceable seams."""
    import threading
    from rea_lab_store import LabStore
    from rea_lab_worker import LabService,serve
    from rea_durable_analysis import configuration_for
    from rea_run_coordinator import code_identity
    config=json.loads(Path(config_path).read_text());identity=configuration_identity(config)
    stop=threading.Event();lifecycle=get_platform().lifecycle
    with lifecycle.stop_handlers(stop):
        store=LabStore(config['root']);tools=None;service=None;server=None;cleanup=None;thread=None
        try:
            if hasattr(lifecycle,'bind_store'):lifecycle.bind_store(store)
            tools,registry=backend(config)
            execution=dict(protocol='rea.executor/1',configuration_sha256=identity,code_identity=code_identity(),process=process_identity(),
                recovery='durable executor receipt; process liveness is not completion',
                capabilities=native_recovery_profiles())
            if hasattr(store.storage,'durability'):execution['storage_durability']=store.storage.durability
            if hasattr(lifecycle,'execution_metadata'):execution['service']=lifecycle.execution_metadata()
            service=LabService(store,registry,config['targets'],config['clients'],backend_identity=dict(
                configuration_for(tools) if tools is not None else {},worker_code_identity=code_identity()),execution_identity=execution,
                start_dispatcher=False,ready=False)
            server,cleanup=serve(service,execution_endpoint(config))
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();service.start_dispatcher()
            lifecycle.notify('ready')
            if not stop.is_set():service.mark_ready()
            print(json.dumps(service.identity),flush=True);stop.wait()
        finally:
            # Keep stop handlers installed while native completion/receipts drain.
            # A repeated TERM is another stop request, never a forced executor kill.
            if service is not None:service.mark_unready()
            lifecycle.notify('draining')
            if server is not None:
                if thread is not None and thread.ident is not None:server.shutdown();thread.join(timeout=2)
                server.server_close()
            if service is not None:service.close()
            if tools is not None:tools.close()
            if cleanup is not None:cleanup()
            store.close();lifecycle.notify('stopped')
