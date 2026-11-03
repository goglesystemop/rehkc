"""Windows W4-B broker. Only the one sealed, source-known SCM fixture is managed."""
import hashlib
import json
from pathlib import Path
import time
import traceback

from rea_lab_scm import SCM, RUNNING, STOPPED, OpenManager, OpenService, CloseService, service_sid
from rea_lab_service_broker_policy import (
    BUDGET, CREATE, DELETE, FIXTURE_EXE, INSPECT, KIND, OPERATIONS, PRIVILEGE, PRIVILEGES,
    SCOPE, START, STOP, SYSTEM, admit, delete_pending, request_for, schema,
)
from rea_lab_windows_process import birth
from rea_lab_windows_security import acl_snapshot, read_verified
from rea_operations import Operation, fingerprint
from rea_task_store import RecoveryRequired
from rea_win32 import A, P, DWORD, SDDL, LocalFree, Close, OpenProcess, Wait, api, checked, handle, process_sid, c, w

SET_SERVICE_SECURITY = api(A, 'SetServiceObjectSecurity', w.BOOL, [w.HANDLE, DWORD, P])
SERVICE_DACL = 'D:P(A;;0xf01ff;;;SY)(A;;0x20005;;;BA)'
EXPECTED_ACES = {(SYSTEM,0xf01ff),('S-1-5-32-544',0x20005)}


def scm_rights():
    """Access probes only. None of these handles writes to an existing service."""
    def probe(function, *args):
        handle=function(*args)
        if not handle:
            return dict(granted=False,winerror=c.get_last_error())
        CloseService(handle)
        return dict(granted=True,winerror=0)
    with SCM() as scm:
        return dict(create_service=probe(OpenManager,None,None,2),
                    global_write_dacl=probe(OpenManager,None,None,0x40000),
                    existing_query=probe(OpenService,scm.handle,'REA-Lab-Executor',4),
                    existing_change_config=probe(OpenService,scm.handle,'REA-Lab-Executor',2),
                    existing_delete=probe(OpenService,scm.handle,'REA-Lab-Executor',0x10000))


class ServiceBroker:
    ida = sandbox = None

    def __init__(self, config, platform):
        profile=config['broker']
        self.request=profile['request']
        self.catalog=self.request['catalog']
        self.platform=platform
        self.storage=platform.storage
        self.store=platform.lifecycle.store
        self.root=Path(self.request['root'])
        self.active=self.root/'active'
        self.quarantine=self.root/'quarantine'
        self.state_pin=profile['active_identity']
        self.owner=profile['owner']
        self.readers=profile['runtime_readers']
        self.test=profile['test']
        self.name=self.catalog['service_name']
        self.metadata=platform.lifecycle.execution_metadata()
        self.target=fingerprint(self.request)
        if (platform.name!='windows-native-service' or self.metadata['sid']!=SYSTEM
                or self.metadata['account']!='LocalSystem' or not self.metadata['name'].endswith('-Broker')
                or self.metadata['session_id']!=0 or self.test not in ('normal','cut_create')
                or Path(config['root'])!=self.root/'executor/state'
                or set(config['targets'])!={self.target}
                or self.request!=request_for(self.store.machine_id,self.request['pair'],self.root,
                    self.catalog['files'],self.request['grant']['expires_utc'])):
            raise PermissionError('Sealed broker service/enrollment mismatch')
        rights=scm_rights()
        if not rights['create_service']['granted']:
            raise PermissionError('Broker token cannot open SCM CREATE_SERVICE')
        self.native_identity=dict(provider='windows-management-broker',input_scope=SCOPE,request=self.request,
                                  request_sha256=self.target,rights=rights)

    def close(self):
        pass

    def register(self, registry):
        for operation in OPERATIONS:
            def handler(ctx, params, name=operation):
                return self.execute(ctx,name,params)
            registry.register(Operation(operation,'1',schema(self.request),handler,privilege=PRIVILEGE,
                effect='read' if operation==INSPECT else 'temporary',
                resource='service-reconciliation' if operation==INSPECT else operation,
                max_attempts=1, discover=lambda master,inv:dict(ready=master.digest==self.target),
                verification='SCM object ownership, configuration and Session 0 readiness',
                rollback='stop and delete only the sealed owned fixture and retain its private state'))

    def publish(self, ctx, state, **details):
        record=dict(schema='rea.windows-service-state/1',state=state,input_scope=SCOPE,
            service_name=self.name,service_sid=self.catalog['sid'],generation=self.catalog['generation'],
            package_sha256=fingerprint(self.catalog['files']),file_pins=self.catalog['files'],
            broker=self.metadata,provenance=dict(target_sha256=self.target,
                operation_identity=ctx.operation_identity,machine_id=self.store.machine_id,
                worker_id=self.store.worker_id,grant_sha256=fingerprint(self.request['grant'])),**details)
        return dict(record,evidence_ref=ctx.publish(KIND,record))

    def package(self):
        """W4-A-style bounded private handle verification of the reviewed fixture package."""
        result={}
        for relative,digest in self.catalog['files'].items():
            data=read_verified(self.root/relative,self.owner,self.readers,max_bytes=1024*1024)
            if hashlib.sha256(data).hexdigest()!=digest:
                raise PermissionError('Pinned fixture package SHA256 changed')
            result[relative]=dict(bytes=len(data),sha256=digest,acl_verified=True)
        return result

    def state_identity(self, path):
        identity=self.storage.package_directory(path,owner=self.catalog['sid'])
        if {k:v for k,v in identity.items() if k!='acl'}!=self.state_pin:
            raise PermissionError('Fixture state directory identity changed')
        return identity

    def probe(self, scm):
        try:
            return dict(state='present',config=scm.configuration(self.name,extended=True),status=scm.status(self.name))
        except FileNotFoundError:
            return dict(state='absent',winerror=1060)
        except OSError as exc:
            if getattr(exc,'winerror',None)==1072:
                return dict(state='marked_for_delete',winerror=1072)
            raise

    def service_aces(self):
        return EXPECTED_ACES

    def service_dacl(self):
        return SERVICE_DACL

    def dacl(self, scm):
        with scm.service(self.name,0x20000) as handle:
            value=acl_snapshot(handle,object_type=2)
        if ({(x['sid'],x['mask']) for x in value['entries']}!=self.service_aces()
                or len(value['entries'])!=len(self.service_aces()) or any(x['flags'] for x in value['entries'])):
            raise PermissionError('Fixture service DACL changed')
        return value

    def seal_dacl(self, scm):
        sd=P()
        checked(SDDL(self.service_dacl(),1,c.byref(sd),None))
        try:
            with scm.service(self.name,0x40000) as handle:
                checked(SET_SERVICE_SECURITY(handle,4,sd))
        finally:
            LocalFree(sd)

    def observed(self, scm):
        snapshot=self.probe(scm)
        if snapshot['state']!='present':
            return snapshot
        cfg=snapshot['config']
        if (cfg['account']!=self.catalog['account'] or cfg['binary']!=self.catalog['image_path']
                or cfg['start']!=3 or cfg['type']!=16 or cfg['error']!=1 or cfg['dependencies'] or cfg['group']
                or cfg['required_privileges']!=PRIVILEGES or cfg['sid_type']!=1 or cfg['display']!=self.name
                or cfg['recovery']['actions'] or cfg['recovery']['command'] or cfg['recovery']['reboot'] or cfg['noncrash_recovery'] or service_sid(self.name)!=self.catalog['sid']):
            raise PermissionError('Fixture configuration or service SID changed')
        snapshot['dacl']=self.dacl(scm)
        snapshot['fingerprint']=fingerprint(dict(config=cfg,dacl=snapshot['dacl'],sid=self.catalog['sid']))
        return snapshot

    def ownership(self, ctx):
        run=ctx.operation_identity['run']
        with self.store.lock:
            row=self.store.db.execute('SELECT id,run FROM lab_operations WHERE task=? ORDER BY rowid LIMIT 1',(CREATE,)).fetchone()
            if not row or row[1]!=run:
                raise RecoveryRequired('No same-run journal-owned create')
            events=[json.loads(r[0])['payload'] for r in self.store.db.execute(
                'SELECT event FROM lab_observations WHERE operation=? ORDER BY id',(row[0],))]
        pinned=[p for p in events if p['state']=='ownership_established']
        if len(pinned)!=1:
            raise RecoveryRequired('No complete SCM ownership witness; manual reconciliation required')
        return pinned[0]['scm']['fingerprint']

    def health(self):
        value=json.loads(read_verified(self.active/'health.json',self.catalog['sid'],max_bytes=BUDGET['readiness_bytes']))
        if value.get('schema')!='rea.service-fixture-health/1' or value.get('generation')!=self.catalog['generation']:
            raise PermissionError('Fixture readiness generation mismatch')
        return value

    def process_query_attestation(self, health):
        return health.get('broker_process_acl'), self.metadata['service_sid']

    def process(self, snapshot):
        # The fixture first checks its own SID, then writes its full birth
        # identity to a handle-verified owner/SYSTEM-only readiness file.
        health=self.health()
        expected=health['process']
        pid=snapshot['status']['pid']
        process_acl, query_sid = self.process_query_attestation(health)
        if process_acl!=dict(sid=query_sid,mask=0x101000):
            raise PermissionError('Fixture process-query DACL attestation mismatch')
        if health['phase']!='ready' or expected['pid']!=pid:
            raise FileNotFoundError('Current fixture readiness record not published')
        image=hashlib.sha256(str(self.root/'runtime'/FIXTURE_EXE).casefold().encode()).hexdigest()
        if expected['sid']!=self.catalog['sid'] or expected['session_id']!=0 or expected['image_path_sha256']!=image:
            raise PermissionError('Fixture process identity mismatch')
        h=handle(OpenProcess(0x101000,False,pid))
        try:
            if Wait(h,0)!=258 or birth(h,pid,include_sid=False)!=dict(expected,sid=None):
                raise PermissionError('Fixture readiness does not match live kernel birth identity')
            try:
                token_sid=process_sid(h)
            except OSError as exc:
                if getattr(exc,'winerror',None)!=5:
                    raise
                # The SCM account pin and protected file give independent
                # evidence without enabling SeDebug on the broker.
                sid_source='protected fixture self-check and SCM account pin'
            else:
                if token_sid!=expected['sid']:
                    raise PermissionError('Live fixture token SID differs')
                sid_source='live token query and protected fixture self-check'
        finally:
            Close(h)
        return expected,sid_source

    def exited(self, identity):
        h=OpenProcess(0x101000,False,identity['pid'])
        if not h:
            if c.get_last_error()==87:
                return True
            raise c.WinError(c.get_last_error())
        try:
            return Wait(h,0)==0 or birth(h,identity['pid'],include_sid=False)!=dict(identity,sid=None)
        finally:
            Close(h)

    def await_status(self, ctx, scm, state, pin):
        deadline=time.monotonic()+BUDGET['wait_seconds']
        while time.monotonic()<deadline:
            ctx.check()
            snapshot=self.observed(scm)
            if snapshot.get('fingerprint')!=pin:
                raise PermissionError('Service identity changed while waiting')
            if snapshot['status']['state']==state:
                if state==STOPPED:
                    return snapshot,None
                try:
                    identity=self.process(snapshot)
                    return snapshot,identity
                except FileNotFoundError:
                    pass
            time.sleep(.05)
        raise TimeoutError('Bounded SCM fixture postcondition expired')

    def operation_lock(self):
        return self.storage.lock(Path(self.store.root)/'broker-operation.lock')

    def authorize(self, operation, task, params):
        admit(self.request,operation,task,params)

    def execute(self, ctx, operation, params):
        self.authorize(operation,ctx.operation_identity['task'],params)
        # Different registry resources allow inspect/rollback after an unknown
        # mutation, but the private lock prevents concurrent native effects.
        with self.operation_lock():
            ctx.check()
            try:
                return self.apply(ctx,operation)
            except (OSError, ValueError, RecoveryRequired) as exc:
                return self.publish(ctx,'reconciliation_required',scm_call=operation,
                    winerror=getattr(exc,'winerror',None),
                    failure_site=[frame.name for frame in traceback.extract_tb(exc.__traceback__)[-5:]],reason=type(exc).__name__+': '+str(exc)[:500])

    def registration_created(self, ctx, scm):
        pass

    def publish_ownership(self, ctx, snapshot):
        self.publish(ctx,'ownership_established',scm=snapshot,scm_call='CreateServiceW',winerror=0)

    def quarantine_state(self, identity):
        self.storage.quarantine_package_directory(self.active,self.quarantine,identity,owner=self.catalog['sid'])

    def after_start(self, ctx):
        if self.test == 'normal':
            deadline = time.monotonic()+6
            while time.monotonic() < deadline:
                ctx.check()
                time.sleep(.05)

    def apply(self, ctx, operation):
        with SCM(install=operation==CREATE) as scm:
            if operation==CREATE:
                with self.store.lock:
                    first=self.store.db.execute('SELECT id FROM lab_operations WHERE task=? ORDER BY rowid LIMIT 1',(CREATE,)).fetchone()
                if first!=(ctx.operation_identity['operation_id'],):
                    raise RecoveryRequired('Single service generation already consumed')
                package=self.package()
                self.state_identity(self.active)
                if self.probe(scm)['state']!='absent':
                    raise RecoveryRequired('Service name already exists or is pending deletion; no takeover')
                self.publish(ctx,'create_intent',scm_call='OpenServiceW',winerror=1060,package=package)
                scm.create(self.name,self.catalog['image_path'])
                self.registration_created(ctx,scm)
                scm.configure(self.name,self.catalog['image_path'],recovery=False)
                self.seal_dacl(scm)
                snapshot=self.observed(scm)
                if snapshot['status']['state']!=STOPPED:
                    raise RecoveryRequired('Unexpected service state after create')
                self.publish_ownership(ctx,snapshot)
                if self.test=='cut_create':
                    deadline=time.monotonic()+7
                    while time.monotonic()<deadline:
                        ctx.check()
                        time.sleep(.05)
                return self.publish(ctx,'created',scm=snapshot,scm_call='CreateServiceW',winerror=0,package=package)
            pin=self.ownership(ctx)
            snapshot=self.observed(scm)
            if snapshot['state']!='present':
                if operation==INSPECT and snapshot['state']=='absent' and self.quarantine.exists() and not self.active.exists():
                    return self.publish(ctx,'deleted',scm=snapshot,scm_call='OpenServiceW',winerror=1060,
                                        quarantined_state=self.state_identity(self.quarantine))
                return self.publish(ctx,'reconciliation_required',scm=snapshot,scm_call='OpenServiceW',
                                    winerror=snapshot.get('winerror'))
            if snapshot['fingerprint']!=pin:
                raise PermissionError('SCM object differs from the journal ownership witness')
            status=snapshot['status']['state']
            if operation==INSPECT:
                self.package()
                identity,sid_source=self.process(snapshot) if status==RUNNING else (None,None)
                return self.publish(ctx,'inspected',scm=snapshot,scm_call='QueryServiceStatusEx',
                                    winerror=0,process=identity,ready=identity is not None,sid_source=sid_source)
            if operation==START:
                if status!=STOPPED:
                    raise RecoveryRequired('Start requires the owned service to be stopped')
                package=self.package()
                self.state_identity(self.active)
                scm.start(self.name)
                self.publish(ctx,'start_applied',scm_call='StartServiceW',winerror=0)
                self.after_start(ctx)
                snapshot,(identity,sid_source)=self.await_status(ctx,scm,RUNNING,pin)
                return self.publish(ctx,'ready',scm=snapshot,scm_call='StartServiceW',winerror=0,
                                    process=identity,ready=True,sid_source=sid_source,package=package,
                                    process_query_mask=0x101000)
            if operation==STOP:
                if status!=RUNNING:
                    raise RecoveryRequired('Stop requires the owned service to be running')
                identity,sid_source=self.process(snapshot)
                scm.stop(self.name)
                snapshot,_=self.await_status(ctx,scm,STOPPED,pin)
                health=self.health()
                if health['phase']!='stopped' or health['process']!=identity or snapshot['status']['exit']!=0:
                    raise RecoveryRequired('Clean fixture drain not attested')
                deadline=time.monotonic()+3
                while not self.exited(identity):
                    ctx.check()
                    if time.monotonic()>=deadline:
                        raise RecoveryRequired('Fixture process exit not attested')
                    time.sleep(.05)
                return self.publish(ctx,'stopped',scm=snapshot,scm_call='ControlService',winerror=0,
                                    process=identity,sid_source=sid_source,process_exit_verified=True)
            if status!=STOPPED:
                raise RecoveryRequired('Delete requires stopped service and verified ownership')
            if self.active.exists():
                if self.quarantine.exists():
                    raise RecoveryRequired('Conflicting fixture state directories')
                identity=self.state_identity(self.active)
                if {p.name for p in self.active.iterdir()}-{'health.json'}:
                    raise RecoveryRequired('Foreign fixture state refused')
                self.quarantine_state(identity)
            identity=self.state_identity(self.quarantine)
            if self.active.exists():
                raise RecoveryRequired('Private state quarantine postcondition failed')
            self.publish(ctx,'delete_intent',scm=snapshot,scm_call='DeleteService',quarantined_state=identity)
            scm.delete(self.name)
            deadline=time.monotonic()+BUDGET['delete_seconds']
            while True:
                ctx.check()
                result=self.probe(scm)
                if result['state']=='absent':
                    return self.publish(ctx,'deleted',scm=result,scm_call='DeleteService',winerror=0,quarantined_state=identity)
                if time.monotonic()>=deadline:
                    break
                time.sleep(.05)
            return self.publish(ctx,'marked_for_delete' if delete_pending(snapshot,result) else 'reconciliation_required',
                scm=result,scm_call='DeleteService',winerror=0,quarantined_state=identity)
