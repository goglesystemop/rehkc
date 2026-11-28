"""Real SCM test on an isolated REA pair. No existing service is controlled."""
import argparse,hashlib,json,os
from pathlib import Path
import sys,time,traceback,uuid
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from rea_lab_platform import get_platform
from rea_lab_windows_service_install import install,OwnedServices,PartialInstallError
from rea_lab_protocol import LabTransport,sign,MAX_MESSAGE
from rea_task_store import RecoveryRequired
from rea_lab_worker import operation_id
from rea_operations import canonical,fingerprint
from rea_lab_scm import SCM,RUNNING,STOPPED
from rea_lab_windows_security import privilege,read_verified
from rea_win32 import *

def write(path,raw):
    storage=get_platform().storage
    with os.fdopen(storage.open_file(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL),'wb') as f:f.write(raw);storage.flush_file(f)
def wait(fn,timeout=45):
    deadline=time.monotonic()+timeout
    while True:
        result=fn()
        if result:return result
        if time.monotonic()>deadline:raise TimeoutError('SCM proof condition deadline')
        time.sleep(.1)

def client_logon_context():
    token=HANDLE();checked(OpenToken(CurrentProcess(),8,c.byref(token)))
    try:
        size=DWORD();GetToken(token,10,None,0,c.byref(size));raw=c.create_string_buffer(size.value);checked(GetToken(token,10,raw,len(raw),c.byref(size)))
        return dict(authentication_id=raw.raw[8:16].hex(),terminal_session_id=get_platform().processes.identity()['session_id'],sid_sha256=hashlib.sha256(get_platform().processes.sid.encode()).hexdigest())
    finally:Close(token)

def event_records(names):
    open_log=api(A,'OpenEventLogW',HANDLE,[w.LPCWSTR,w.LPCWSTR]);close_log=api(A,'CloseEventLog',w.BOOL,[HANDLE])
    read_log=api(A,'ReadEventLogW',w.BOOL,[HANDLE,DWORD,DWORD,P,DWORD,c.POINTER(DWORD),c.POINTER(DWORD)])
    h=handle(open_log(None,'Application'));result=[]
    try:
        for _ in range(32):
            raw=c.create_string_buffer(65536);count=DWORD();needed=DWORD()
            if not read_log(h,9,0,raw,len(raw),c.byref(count),c.byref(needed)):
                if c.get_last_error()==38:break
                raise c.WinError(c.get_last_error())
            offset=0
            while offset<count.value:
                length=DWORD.from_buffer(raw,offset).value
                if length<56 or offset+length>count.value:raise ValueError('Malformed Windows Event Log record')
                source=c.wstring_at(c.addressof(raw)+offset+56)
                if source in names:
                    string_offset=DWORD.from_buffer(raw,offset+36).value;text=c.wstring_at(c.addressof(raw)+offset+string_offset)
                    result.append(dict(source=source,record=DWORD.from_buffer(raw,offset+8).value,payload=json.loads(text)))
                offset+=length
            if len(result)>=100:break
        return result
    finally:close_log(h)

class Client:
    def __init__(self,installed):
        self.profile=json.loads(Path(installed['client_profile']).read_text());self.transport=LabTransport(**self.profile)
        self.sha=hashlib.sha256(Path(installed['target']).read_bytes()).hexdigest();self.run=uuid.uuid4().hex;self.holder=uuid.uuid4().hex*2
        self.identity=None;self.fence=None
    def ready(self):
        try:
            identity=self.transport.call('capabilities',{},timeout=1)
            if not identity.get('readiness',{}).get('ready'):return False
            self.identity=identity;return identity
        except (OSError,EOFError,TimeoutError):return False
    def claim(self):self.fence=self.transport.call('claim',dict(run=self.run,target=self.sha,holder=self.holder))['fence']
    def call(self,method,**args):return self.transport.call(method,dict(run=self.run,holder=self.holder,fence=self.fence,**args))
    def submit(self,task,op='lab.file.sha256',parameters=None):
        parameters=parameters or {};i=self.identity
        doc=dict(operation_id=operation_id(i['worker_id'],self.run,task,op,self.sha,parameters),run_id=self.run,task_id=task,operation=op,parameters=parameters,
            target_sha256=self.sha,machine_id=i['machine_id'],manifest_sha256=i['manifest_sha256'])
        self.call('submit',document=doc);return doc
    def finish(self,doc):
        row=wait(lambda:(lambda row:row if row['state'] in ('completed','failed','unknown') else None)(self.call('status',operation_id=doc['operation_id'])))
        if row['state']!='completed':raise AssertionError('No final successful receipt: '+str(row))
        packet=self.call('fetch',operation_id=doc['operation_id'])
        assert fingerprint(packet['body'])==packet['receipt']['artifact']['sha256'] and fingerprint(packet['receipt'])==packet['receipt_sha256']
        assert packet['receipt']['input_sha256']==fingerprint(doc)
        return packet
    def diagnostics(self,doc):
        for entry in self.call('diagnostics')['operations']:
            if entry['status']['id']==doc['operation_id']:return entry
        raise KeyError('Expected owned operation absent')
    def started(self,doc):
        def check():
            entry=self.diagnostics(doc)
            if entry['status']['state'] not in ('accepted','running'):raise AssertionError('Fixture ended before observation')
            observations=[x['payload'] for x in entry['observations'] if x['kind']=='native_fixture_started']
            return observations[0] if observations else None
        return wait(check)
    def release_wait(self,doc,task):
        release=self.submit(task,'lab.fixture.release',{'operation_id':doc['operation_id']});self.finish(release)
        return self.finish(doc)

def assert_raises(types,fn):
    try:fn()
    except types as exc:return type(exc).__name__
    raise AssertionError('Expected rejection was not observed')

def scenarios(owned,installed,report):
    cases=[];report['cases']=cases
    def passed(name,**data):cases.append(dict(case=name,status='passed',**data))
    def start(role):
        owned.verify(role)
        with SCM() as scm:scm.start(owned.names[role]);return scm.wait(owned.names[role],RUNNING,timeout=60)
    def status(role):
        with SCM() as scm:return scm.status(owned.names[role])
    def recovered(role,old_pid):
        def check():
            value=status(role)
            return value if value['state']==RUNNING and value['pid']!=old_pid else None
        return wait(check,timeout=75)
    client=Client(installed)
    for role in ('executor','control'):
        owned.verify(role)
        with SCM() as scm:
            scm.start(owned.names[role]);pending=scm.status(owned.names[role])
            rejected=assert_raises((OSError,EOFError,TimeoutError),lambda:client.transport.call('claim',dict(run=client.run,target=client.sha,holder=client.holder),timeout=1))
            assert pending['state']!=RUNNING
            running=scm.wait(owned.names[role],RUNNING,timeout=60)
            passed('scm_start_ready_'+role,pending=pending,running=running,early_admission_rejected=rejected)
    wait(client.ready);client.claim();report['identity']=client.identity;report['run_id']=client.run
    meta=client.identity['execution']['service'];assert meta['sid']==installed['roles']['executor']['sid'] and meta['session_id']==0
    assert meta['isolated'] and not meta['site_loaded'] and Path(meta['runtime_prefix'])==Path(installed['root'])/'runtime'
    assert [x['name'] for x in meta['privileges']]==['SeChangeNotifyPrivilege']
    doc=client.submit('hash');packet=client.finish(doc);assert packet['body']['result']['result']['sha256']==client.sha
    client.call('submit',document=doc);assert client.call('fetch',operation_id=doc['operation_id'])==packet
    assert sum(e['event']=='native_dispatch' for e in client.diagnostics(doc)['events'])==1
    passed('hash_receipt_duplicate',document=doc,packet=packet,diagnostics=client.diagnostics(doc))
    acl=client.finish(client.submit('acl','lab.fixture.acl_probe'))
    assert acl['body']['result']['runtime_write_denied'] and acl['body']['result']['other_role_private_read_denied']
    peer=client.finish(client.submit('wrong-peer','lab.fixture.peer_denied'));assert peer['body']['result']['denied']
    own_sids={r['sid'] for r in installed['roles'].values()};assert set(x['sid'] for x in acl['body']['result']['journal_acl']['entries'])=={meta['sid'],'S-1-5-18'}
    assert_raises(PermissionError,lambda:Path(installed['root'],'executor/state/worker.sqlite').open('rb'))
    passed('distinct_service_acl_and_peer_identity',acl_packet=acl,wrong_service_packet=peer)
    negative={};bad=Path(installed['client_profile']).parent/'bad.key';write(bad,b'f'*64)
    wrong=LabTransport(**dict(client.profile,token_file=str(bad)))
    negative['bad_secret']=assert_raises((OSError,EOFError,TimeoutError),lambda:wrong.call('capabilities',{},timeout=1))
    wrong=LabTransport(**dict(client.profile,expected_server_sid=installed['roles']['executor']['sid']))
    negative['wrong_server_sid']=assert_raises(PermissionError,lambda:wrong.call('capabilities',{},timeout=1))
    from rea_lab_windows_ipc import Revert
    anonymous=api(A,'ImpersonateAnonymousToken',w.BOOL,[HANDLE]);checked(anonymous(CurrentThread()))
    try:negative['anonymous_client']=assert_raises(PermissionError,lambda:client.transport.call('capabilities',{},timeout=1))
    finally:checked(Revert())
    # Correct HMAC key is insufficient for a caller SID outside executor's pipe grant.
    endpoint=get_platform().channel.executor_endpoint(Path(installed['root'])/'executor/state')
    direct=LabTransport(**dict(client.profile,endpoint=endpoint,expected_server_sid=installed['roles']['executor']['sid']))
    negative['operator_direct_executor']=assert_raises(PermissionError,lambda:direct.call('capabilities',{},timeout=1))
    old=client.fence;client.call('release');client.claim();assert client.fence>old
    negative['stale_fence']=assert_raises(RecoveryRequired,lambda:client.transport.call('status',dict(run=client.run,holder=client.holder,fence=old,operation_id=doc['operation_id'])))
    assert client.ready();passed('authentication_and_fencing',rejections=negative)
    waiting=client.submit('wait-control-stop','lab.fixture.wait1');child=client.started(waiting);before=status('executor')
    stopped=owned.stop('control');assert status('executor')['pid']==before['pid'];started=start('control');wait(client.ready);client.claim()
    result=client.release_wait(waiting,'release-control-stop')
    assert result['body']['result']['process']['process_identity']==child['process']
    assert sum(e['event']=='native_dispatch' for e in client.diagnostics(waiting)['events'])==1
    passed('control_stop_native_survival',document=waiting,packet=result,executor_before=before,executor_after=status('executor'),stopped=stopped,started=started)
    delayed=client.submit('delay-control-crash','lab.fixture.delay');child=client.started(delayed);executor_before=status('executor');cut_utc=time.time()
    cut=owned.crash_for_test('control');new_control=recovered('control',cut['pid']);wait(client.ready);client.claim();result=client.finish(delayed)
    assert status('executor')['pid']==executor_before['pid']
    events=event_records(owned.names.values());ready_event=next(x for x in events if x['source']==owned.names['control'] and x['payload']['pid']==new_control['pid'] and x['payload']['event']=='ready')
    assert cut_utc<result['receipt']['completed_utc']<ready_event['payload']['utc']
    passed('control_crash_result_completed_while_down',document=delayed,packet=result,cut=cut,cut_utc=cut_utc,new_control=new_control,ready_event=ready_event,executor=status('executor'))
    # A valid, still-fresh signed nonce must stay rejected after executor restart.
    content=dict(protocol='rea.lab/1',client='operator',nonce=uuid.uuid4().hex,utc=time.time()+25,method='capabilities',arguments={},worker_id=client.identity['worker_id'])
    raw=canonical(dict(content=content,mac=sign(client.transport.key,content))).encode()
    channel=get_platform().channel;channel.request(client.profile['endpoint'],raw,2,MAX_MESSAGE,expected_server_sid=client.profile['expected_server_sid'])
    draining=client.submit('normal-drain','lab.fixture.delay');client.started(draining);control_before=status('control');started_at=time.monotonic()
    with SCM() as scm:scm.stop(owned.names['executor']);callback_elapsed=time.monotonic()-started_at;pending=scm.status(owned.names['executor']);stop_trace=scm.wait(owned.names['executor'],STOPPED,timeout=15)
    assert callback_elapsed<1 and pending['state']==3 and status('control')['pid']==control_before['pid']
    start('executor');wait(client.ready);client.claim();result=client.finish(draining)
    assert abs(time.time()-content['utc'])<30
    assert_raises((OSError,EOFError,TimeoutError),lambda:channel.request(client.profile['endpoint'],raw,2,MAX_MESSAGE,expected_server_sid=client.profile['expected_server_sid']))
    assert client.call('fetch',operation_id=doc['operation_id'])==packet
    passed('executor_normal_stop_pending_drain_restart_and_replay',document=draining,packet=result,handler_seconds=callback_elapsed,pending=pending,trace=stop_trace,control_unchanged=status('control')['pid']==control_before['pid'],persistent_nonce_rejected_while_fresh=True)
    uncertain=client.submit('executor-crash','lab.fixture.wait2');child=client.started(uncertain);old_identity=client.identity;cut=owned.crash_for_test('executor')
    recovered('executor',cut['pid']);wait(client.ready);client.claim();entry=client.diagnostics(uncertain)
    assert entry['status']['state']=='unknown';client.call('submit',document=uncertain)
    assert sum(e['event']=='native_dispatch' for e in client.diagnostics(uncertain)['events'])==1
    assert_raises(RecoveryRequired,lambda:client.call('fetch',operation_id=uncertain['operation_id']))
    passed('executor_crash_unknown_no_replay',document=uncertain,cut=cut,started_child=child,old_identity=old_identity,new_identity=client.identity,diagnostics=entry)
    bounded=client.submit('bounded-drain','lab.fixture.wait3');child=client.started(bounded);old=status('executor');started_at=time.monotonic()
    with SCM() as scm:scm.stop(owned.names['executor']);callback_elapsed=time.monotonic()-started_at;trace=scm.wait(owned.names['executor'],STOPPED,timeout=15)
    assert callback_elapsed<1 and 4<=time.monotonic()-started_at<13
    recovered('executor',old['pid']);wait(client.ready);client.claim();entry=client.diagnostics(bounded);assert entry['status']['state']=='unknown'
    assert sum(e['event']=='native_dispatch' for e in entry['events'])==1
    passed('bounded_drain_deadline_unknown_recovery',document=bounded,started_child=child,handler_seconds=callback_elapsed,trace=trace,diagnostics=entry)
    owned.stop('control');license=Path(installed['root'])/'runtime/LICENSE.txt';original=license.read_bytes()
    try:
        license.write_bytes(b'Controlled private-runtime integrity test\n')
        assert_raises(ValueError,owned.verify_runtime)
        with SCM() as scm:scm.start(owned.names['control']);failure=scm.wait(owned.names['control'],STOPPED,timeout=25)
        assert failure['status']['exit']!=0
    finally:license.write_bytes(original)
    start('control');wait(client.ready);client.claim();assert client.call('fetch',operation_id=doc['operation_id'])==packet
    passed('runtime_integrity_fail_closed_receipt_preserved',failure=failure,restored=True)
    try:install(ROOT,Path(sys.executable).parent,Path(installed['target']),pair='REA-Test-'+uuid.uuid4().hex[:16],fail_after='services')
    except PartialInstallError as exc:
        partial=OwnedServices(exc.root);rollback=partial.uninstall();assert len(rollback['removed'])==2 and Path(exc.root).exists()
        passed('partial_install_rollback_evidence_retained',root=exc.root,rollback=rollback)
    else:raise AssertionError('Expected isolated partial install failure')
    # Passive install/rollback can exceed the 8-second control lease. Reclaim
    # explicitly; never lengthen/bypass fencing or replay admitted native work.
    client.claim();report['final_diagnostics']=client.call('diagnostics');report['final_status']=owned.status()
    return dict(installed=installed,run=client.run,holder=client.holder,hash_document=doc,packet=packet,statuses=owned.status(),client_logon=client_logon_context())

def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);a=p.parse_args();get_platform().storage.private_directory(a.work)
    target=a.work/'input.dat';write(target,b'Known inert SCM lifecycle input\n')
    report=dict(schema='rea.windows-services-live/1',classification='real_SCM_virtual_accounts_no_mocks');owned=None;installed=None
    try:
        installed=install(ROOT,Path(sys.executable).parent,target,pair='REA-Test-'+uuid.uuid4().hex[:16],drain_seconds=5)
        owned=OwnedServices(installed['root']);report['installed']=installed;report['initial_status']=owned.status()
        persistence=scenarios(owned,installed,report);write(a.work/'persistence.json',canonical(persistence).encode());report.update(status='passed',left_for_second_ssh=True)
    except BaseException as exc:
        report.update(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
        if isinstance(exc,PartialInstallError):owned=OwnedServices(exc.root)
    finally:
        if installed:
            logs={}
            try:
                with privilege('SeBackupPrivilege'):
                    for role,value in installed['roles'].items():
                        path=Path(installed['root'])/role/'state/service.log'
                        try:logs[role]=read_verified(path,value['sid'],max_bytes=512*1024,backup=True).decode('utf-8',errors='replace')
                        except FileNotFoundError:pass
                report['service_logs']=logs;report['event_log']=event_records([r['name'] for r in installed['roles'].values()])
            except BaseException as exc:report['collection_error']=str(exc)
        if owned and report.get('status')!='passed':
            try:report['uninstall']=owned.uninstall()
            except BaseException as exc:report.update(status='blocked',cleanup_error=str(exc))
        write(a.work/'report.json',json.dumps(report,ensure_ascii=False,indent=2).encode())
    print(json.dumps(dict(status=report['status'],error=report.get('error'))));return 0 if report['status']=='passed' else 2
if __name__=='__main__':raise SystemExit(main())
