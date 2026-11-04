"""Real own-process SCM service entry. Separate virtual accounts, no LocalSystem.

SCM handler only signals state/events; native work and drain run outside handler.
Only a sealed operator install manifest selects role and the fixed test registry.
"""
import argparse
from contextlib import contextmanager
from dataclasses import replace
import hashlib,json,os
from pathlib import Path
import sys,threading,time
from rea_win32 import *
from rea_lab_scm import STATUS,START_PENDING,STOP_PENDING,STOPPED,RUNNING

ServiceMain=c.WINFUNCTYPE(None,DWORD,c.POINTER(w.LPWSTR));Handler=c.WINFUNCTYPE(DWORD,DWORD,DWORD,P,P)
class TABLE(c.Structure):_fields_=[('name',w.LPWSTR),('main',ServiceMain)]
Dispatcher=api(A,'StartServiceCtrlDispatcherW',w.BOOL,[c.POINTER(TABLE)])
RegisterHandler=api(A,'RegisterServiceCtrlHandlerExW',HANDLE,[w.LPCWSTR,Handler,P])
SetStatus=api(A,'SetServiceStatus',w.BOOL,[HANDLE,P])
RegisterEvent=api(A,'RegisterEventSourceW',HANDLE,[w.LPCWSTR,w.LPCWSTR]);DeregisterEvent=api(A,'DeregisterEventSource',w.BOOL,[HANDLE])
ReportEvent=api(A,'ReportEventW',w.BOOL,[HANDLE,w.WORD,w.WORD,DWORD,P,w.WORD,DWORD,c.POINTER(w.LPCWSTR),P])
TerminateSelf=api(K,'TerminateProcess',w.BOOL,[HANDLE,w.UINT])

class ServiceRuntime:
    def __init__(self,name,role,drain_seconds=30):
        self.name,self.role,self.drain_seconds=name,role,drain_seconds;self.status_handle=None
        self.requested=threading.Event();self.done=threading.Event();self.stop_event=None;self.store=None
        self.state=START_PENDING;self.checkpoint=0;self.stop_started=None;self.lock=threading.RLock();self.log_lock=threading.RLock();self.log=None
        self.event_handle=handle(RegisterEvent(None,name));self.exit_code=0;self.audit=None;self.manifest_sha256=None
        self.handler_callback=Handler(self.handler)
        self.account='NT SERVICE\\'+name;self.service_sid=None;self.activation_seconds=None
    def event(self,phase,**data):
        value=dict(schema='rea.scm-event/1',service=self.name,role=self.role,event=phase,utc=time.time(),pid=os.getpid(),**data)
        text=json.dumps(value,ensure_ascii=True,sort_keys=True)[:30000];strings=(w.LPCWSTR*1)(text)
        checked(ReportEvent(self.event_handle,1 if phase.endswith('failed') else 4,0,1000,None,1,0,strings,None))
        if self.log is not None:
            with self.log_lock:
                if self.log.tell()<8*1024**2:self.log.write(text+'\n');self.log.flush();os.fsync(self.log.fileno())
    def report(self,state,exit_code=0):
        with self.lock:
            self.state=state;self.checkpoint=self.checkpoint+1 if state in (START_PENDING,STOP_PENDING) else 0
            status=STATUS(0x10,state,5 if state==RUNNING else 0,1066 if exit_code else 0,exit_code,self.checkpoint,2000,0,0)
            checked(SetStatus(self.status_handle,c.byref(status)))
    def handler(self,control,event_type,event_data,context):
        # No file, SQL, native, network, drain or join in SCM callback.
        if control in (1,5):
            self.stop_started=self.stop_started or time.monotonic();self.requested.set()
            self.report(STOP_PENDING)
            if self.stop_event is not None:self.stop_event.set()
        elif control==4:self.report(self.state)
        return 0
    def watch(self):
        while not self.done.wait(.5):
            if self.state in (START_PENDING,STOP_PENDING):self.report(self.state)
            if self.stop_started and time.monotonic()-self.stop_started>self.drain_seconds:
                # Only our own service. Kernel closes owned kill-on-close Jobs.
                # No completion is fabricated: running operations recover unknown.
                self.event('drain_deadline_failed',budget_seconds=self.drain_seconds)
                TerminateSelf(CurrentProcess(),1460);return
    def bind_store(self,store):self.store=store
    @contextmanager
    def stop_handlers(self,event):
        self.stop_event=event
        if self.requested.is_set():event.set()
        try:yield
        finally:self.stop_event=None
    def execution_metadata(self):
        from rea_lab_platform import get_platform
        from rea_lab_windows_security import token_privileges
        identity=get_platform().processes.identity()
        return dict(name=self.name,role=self.role,sid=identity['sid'],session_id=identity['session_id'],
            account=self.account,**({'service_sid':self.service_sid} if self.service_sid else {}),privileges=token_privileges(),hosting='SCM own-process',
            runtime_prefix=sys.prefix,python_version=sys.version.split()[0],isolated=bool(sys.flags.isolated),site_loaded='site' in sys.modules,
            installation_manifest_sha256=self.manifest_sha256)
    def notify(self,state):
        if state not in ('ready','draining','stopped'):raise ValueError('Invalid SCM lifecycle state')
        if state=='ready':
            if self.requested.is_set():return
            if self.activation_seconds is not None:
                def expire_activation():
                    if not self.done.wait(self.activation_seconds) and not self.requested.is_set():
                        self.handler(1,0,None,None)
                threading.Thread(target=expire_activation,daemon=True).start()
            if self.store is not None:self.store.event(None,'service_ready',dict(self.execution_metadata(),worker_session=self.store.session))
            self.event('ready',identity=self.execution_metadata());self.report(RUNNING)
        elif state=='draining':
            self.stop_started=self.stop_started or time.monotonic();self.report(STOP_PENDING)
            if self.store is not None:self.store.event(None,'service_draining',dict(service=self.name,drain_seconds=self.drain_seconds,worker_session=self.store.session))
            self.event('draining',budget_seconds=self.drain_seconds)
        else:self.event('core_stopped')
        if self.audit is not None:
            try:self.audit(state)
            except Exception as exc:self.event('control_audit_unavailable',error=type(exc).__name__)

def verified_configuration(manifest_path,expected,role):
    from rea_lab_service_policy import validate_manifest
    from rea_lab_windows_security import read_verified
    raw=Path(manifest_path).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('SCM manifest hash mismatch')
    manifest=validate_manifest(json.loads(raw));root=Path(manifest['root'])
    if Path(manifest_path)!=root/'manifest.json':raise ValueError('Manifest location outside owned install')
    from rea_lab_management_policy import PROFILES, PROVISIONER
    readers=[r['sid'] for r in manifest['roles'].values()];owner=manifest['installer_sid']
    if 'fixture_sid' in manifest:readers.append(manifest['fixture_sid'])
    if manifest.get('analysis_profile') == PROVISIONER:readers.append(manifest['delegate_sid'])
    checked_raw=read_verified(manifest_path,owner,readers,max_bytes=1024*1024)
    if checked_raw!=raw:raise ValueError('SCM manifest changed during verification')
    for name,sha in manifest['files'].items():
        data=read_verified(root/name,owner,readers, max_bytes=120*1024**2) if (
            manifest.get('analysis_profile') in ('frida-owned-v1','frida-semantic-v1','x64dbg-owned-v1') and Path(name).parts==
            ('runtime','frida-site','frida','_frida.pyd')) else read_verified(root/name,owner,readers)
        if hashlib.sha256(data).hexdigest()!=sha:raise ValueError('Runtime/source hash mismatch: '+name)
    own=manifest['roles'][role]
    if process_sid()!=own['sid']:raise PermissionError('Service token does not match enrolled virtual account SID')
    raw_config=read_verified(own['config'],own['sid'],max_bytes=1024*1024)
    if hashlib.sha256(raw_config).hexdigest()!=own['config_sha256']:raise ValueError('Role configuration hash mismatch')
    config=json.loads(raw_config)
    if role=='executor':
        from rea_lab_service_broker_policy import PROFILE as BROKER_PROFILE
        from rea_lab_windows_admin import PROFILE as PACKAGE_PROFILE
        from rea_lab_portable_policy import PROFILE as PORTABLE_PROFILE
        from rea_x64dbg import PROFILE as DEBUG_PROFILE
        from rea_procmon import PROBE_PROFILE
        if (manifest.get('analysis_profile')==PROBE_PROFILE) != ('procmon_probe' in config):
            raise ValueError('Procmon compatibility profile/configuration mismatch')
        if (manifest.get('analysis_profile')==DEBUG_PROFILE) != ('debugger' in config):
            raise ValueError('Debugger profile/configuration mismatch')
        if (manifest.get('analysis_profile')==PORTABLE_PROFILE) != ('portable' in config):
            raise ValueError('Portable profile/configuration mismatch')
        if (manifest.get('analysis_profile')==PACKAGE_PROFILE) != ('package' in config):
            raise ValueError('Management profile/configuration mismatch')
        if (manifest.get('analysis_profile')==BROKER_PROFILE) != ('broker' in config):
            raise ValueError('Broker profile/configuration mismatch')
        if (manifest.get('analysis_profile') in PROFILES) != ('management' in config):
            raise ValueError('Management profile/configuration mismatch')
        if 'management' in config and config['management']['profile'] != manifest['analysis_profile']:
            raise ValueError('Management role profile mismatch')
        if manifest.get('analysis_profile') in (BROKER_PROFILE, PROVISIONER, PROBE_PROFILE):
            from rea_lab_windows_security import token_has_sid
            if not token_has_sid(own['service_sid']):
                raise PermissionError('Broker token lacks its pinned service SID')
        from rea_lab_execution import configuration_identity
        if configuration_identity(config)!=own.get('configuration_sha256'):raise ValueError('Executor configuration/secret content pin mismatch')
    return manifest,config

def run_role(runtime,manifest,config):
    from rea_lab_platform import get_platform,configure_process_backend
    from rea_lab_windows_ipc import WindowsChannel
    from rea_lab_execution import run_executor,run_gateway
    from rea_lab_worker import native_backend
    from rea_lab_windows_service_host import ServiceExecutionHost
    base=get_platform();roles=manifest['roles'];role=runtime.role
    peer=[roles['control']['sid']] if role=='executor' else [manifest['client_sid']]
    channel=WindowsChannel(base.processes,peer_sids=peer,expected_servers={config['probe']['endpoint']:roles['executor']['sid']} if role=='control' else {})
    configure_process_backend(replace(base,name='windows-native-service',capabilities=dict(base.capabilities,scm_service=True),channel=channel,lifecycle=runtime))
    runtime.drain_seconds=manifest['drain_seconds']
    from rea_lab_management_policy import PROVISIONER
    if role=='executor' and manifest.get('analysis_profile')==PROVISIONER:
        runtime.activation_seconds=config['management']['request']['grant']['budget']['max_seconds']
    if role=='control':
        if manifest.get('analysis_profile')=='service-broker-test-v1':
            from rea_lab_service_broker import scm_rights
            runtime.event('broker_peer_rights',rights=scm_rights(),identity=runtime.execution_metadata())
        from rea_lab_protocol import LabTransport
        runtime.audit=lambda phase:LabTransport(**config['probe']).call('control_audit',dict(phase=phase),timeout=1)
    if role=='executor' and manifest['test_profile'] and manifest.get('analysis_profile') is None:
        sys.path.insert(0,str(Path(manifest['root'])/'runtime/tests'))
        from windows_service_fixture import fixture_backend
        backend=fixture_backend
    else:backend=native_backend
    if manifest.get('startup_delay_seconds',0):runtime.requested.wait(manifest['startup_delay_seconds'])
    if role=='executor':run_executor(roles[role]['config'],backend)
    else:run_gateway(roles[role]['config'],host_factory=ServiceExecutionHost)

def main():
    p=argparse.ArgumentParser();p.add_argument('--name',required=True);p.add_argument('--role',choices=['executor','control'],required=True)
    p.add_argument('--manifest',type=Path,required=True);p.add_argument('--manifest-sha256',required=True);a=p.parse_args()
    from rea_lab_service_policy import service_names
    broker=a.role=='executor' and a.name.endswith('-Broker')
    suffix='-Broker' if broker else '-'+a.role.title()
    if service_names(a.name.removesuffix(suffix),broker=broker)[a.role]!=a.name:raise ValueError('Only an owned REA service role may enter SCM')
    runtime=ServiceRuntime(a.name,a.role)
    @ServiceMain
    def service_main(count,argv):
        runtime.status_handle=handle(RegisterHandler(a.name,runtime.handler_callback,None));runtime.report(START_PENDING)
        watch=threading.Thread(target=runtime.watch,daemon=True);watch.start()
        try:
            manifest,config=verified_configuration(a.manifest,a.manifest_sha256,a.role)
            runtime.manifest_sha256=a.manifest_sha256
            runtime.account=manifest['roles'][a.role]['account']
            runtime.service_sid=manifest['roles'][a.role].get('service_sid')
            if manifest['roles'][a.role]['name']!=a.name:raise ValueError('SCM role/name mismatch')
            from rea_lab_windows_storage import WindowsStorage
            storage=WindowsStorage();fd=storage.open_file(Path(config['root'])/'service.log',os.O_CREAT|os.O_APPEND|os.O_WRONLY)
            runtime.log=os.fdopen(fd,'a',encoding='utf-8');sys.stdout=runtime.log;sys.stderr=runtime.log
            runtime.event('starting');run_role(runtime,manifest,config)
        except BaseException as exc:
            runtime.exit_code=1
            try:runtime.event('service_failed',error=type(exc).__name__+': '+str(exc)[:1500])
            except OSError:pass
        finally:
            runtime.done.set();watch.join(timeout=2)
            try:runtime.event('stopped',exit_code=runtime.exit_code)
            finally:runtime.report(STOPPED,runtime.exit_code)
    table=(TABLE*2)(TABLE(a.name,service_main),TABLE(None,ServiceMain()))
    checked(Dispatcher(table));DeregisterEvent(runtime.event_handle)
    return runtime.exit_code
if __name__=='__main__':raise SystemExit(main())
