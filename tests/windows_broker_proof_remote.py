"""Fixed W4-B operator proof. All SCM mutations target the sealed test generation."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import traceback

args=json.loads(sys.stdin.buffer.readline(4*1024**2))
root=Path(args['root'])
assert root.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W4B-[a-f0-9]{32}',root.name)
for name,digest in args['sources'].items():
    path=root/name
    assert path.is_relative_to(root) and '..' not in Path(name).parts
    assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
sys.path[:0]=[str(root/'app'),str(root/'tests')]
from rea_lab_client import LabTools
from rea_lab_platform import get_platform
from rea_lab_protocol import LabTransport, MAX_MESSAGE, decode, sign
from rea_lab_scm import SCM, RUNNING, STOPPED
from rea_lab_service_broker_policy import CREATE, DELETE, INSPECT, START, STOP, PROFILE, SYSTEM, parameters
from rea_lab_windows_security import privilege, read_verified
from rea_lab_windows_service_install import OwnedServices
from rea_lab_worker import operation_id
from rea_operations import canonical
from rea_task_store import RecoveryRequired
from windows_ida_service_live import permanent_status
from windows_services_live import Client, wait

FIXTURE_EXE='fixture-python.exe'

state=json.loads((root/'proof/state.json').read_text())
installed=state['installed']
owned=OwnedServices(installed['root'])
assert owned.manifest['analysis_profile']==PROFILE and owned.manifest['test_profile']
assert owned.state['manifest_sha256']==args['manifest_sha256']


def denied(call, match=None):
    try:
        call()
    except (OSError, ValueError, EOFError, RecoveryRequired) as exc:
        detail=type(exc).__name__+': '+str(exc)
        if match:
            assert match.casefold() in detail.casefold(),detail
        return detail
    raise AssertionError('Expected rejection was not observed')


def submit(client, operation, task=None):
    return client.submit(task or operation,operation,parameters(client.identity['providers']['request']))


def finish(client, document, expected):
    packet=client.finish(document)
    validator=LabTools.__new__(LabTools)
    validator.capabilities=client.identity
    validator.validate_packet(document,packet)
    result=packet['body']['result']
    assert result['state']==expected,result
    return packet


def step(client, operation, expected, task=None):
    return finish(client,submit(client,operation,task),expected)


def scope_negative(client):
    request=client.identity['providers']['request']
    params=parameters(request)
    def document(parameters_,**overrides):
        base=dict(operation_id=operation_id(client.identity['worker_id'],client.run,CREATE,CREATE,client.sha,parameters_),
                  run_id=client.run,task_id=CREATE,target_sha256=client.sha,operation=CREATE,parameters=parameters_,
                  manifest_sha256=client.identity['manifest_sha256'],machine_id=client.identity['machine_id'])
        return dict(base,**overrides)
    outcome={}
    for name,doc in (
        ('wrong_machine',document(params,machine_id='0'*32)),
        ('expired_grant',document(parameters(request,expired=True))),
        ('wrong_generation',document(dict(params,generation='0'*32))),
        ('free_command',document(dict(params,command='ver'))),
        ('wrong_image',document(dict(params,image_path='C:\\Windows\\System32\\svchost.exe'))),
        ('wrong_account',document(dict(params,account='LocalSystem'))),
        *((name,document(dict(params,service_name=name))) for name in
          ('REA-Lab-Executor','REA-Lab-Control','sshd','REA-IDA-MCP','ForbiddenService'))):
        outcome[name]=denied(lambda:client.call('submit',document=doc),'expired' if name=='expired_grant' else None)
    outcome['stale_fence']=denied(lambda:client.transport.call('submit',dict(
        run=client.run,holder=client.holder,fence=client.fence-1,document=document(params))),'fence')
    wrong_sid=LabTransport(**dict(client.profile,expected_server_sid=SYSTEM))
    outcome['wrong_broker_pin']=denied(lambda:wrong_sid.call('capabilities',{}),'SID')
    broker_endpoint=get_platform().channel.executor_endpoint(owned.root/'executor/state')
    wrong_peer=LabTransport(**dict(client.profile,endpoint=broker_endpoint,expected_server_sid=SYSTEM))
    outcome['direct_operator_peer']=denied(lambda:wrong_peer.call('capabilities',{}))
    transport=client.transport
    content=dict(protocol='rea.lab/1',client=transport.client_id,nonce=os.urandom(16).hex(),
                 utc=time.time(),method='capabilities',arguments={},worker_id=transport.expected_worker_id)
    wire=canonical(dict(content=content,mac=sign(transport.key,content))).encode()
    def frame():
        return decode(get_platform().channel.request(transport.endpoint,wire,3,MAX_MESSAGE,
            expected_server_sid=transport.expected_server_sid))
    assert frame()['content']['ok'] is True
    outcome['nonce_replay']=denied(frame)
    assert client.call('diagnostics')['operations']==[]
    return outcome


def dispatches(client, doc):
    return sum(e['event']=='native_dispatch' for e in client.diagnostics(doc)['events'])


def wait_observation(client, doc, expected):
    def condition():
        row=client.diagnostics(doc)
        if row['status']['state'] not in ('accepted','running'):
            raise RuntimeError('Expected in-flight '+expected+', got '+str(row))
        return row if any(e['payload']['state']==expected for e in row['observations']) else None
    return wait(condition,timeout=8)


def recover(client, role):
    if role=='executor':
        # Already-held operator privilege, enabled only to cut the pinned test Broker PID.
        with privilege('SeDebugPrivilege'):
            killed=owned.crash_for_test(role)
    else:
        killed=owned.crash_for_test(role)
    exited_utc=time.time()
    disconnected=denied(lambda:client.call('diagnostics'))
    owned.start(role)
    wait(client.ready,timeout=60)
    client.claim()
    return dict(killed=killed,exited_utc=exited_utc,disconnected=disconnected)


def marked_then_absent(client, service_name):
    with SCM() as scm:
        with scm.service(service_name,4):
            packet=step(client,DELETE,'marked_for_delete')
        absent=step(client,INSPECT,'deleted',INSPECT+'/3')
    assert absent['body']['result']['scm']['winerror']==1060
    return packet,absent


def normal(client):
    negatives=scope_negative(client)
    create=submit(client,CREATE)
    created=finish(client,create,'created')
    client.call('submit',document=create)
    assert finish(client,create,'created')==created and dispatches(client,create)==1
    inspected=step(client,INSPECT,'inspected')
    name=created['body']['result']['service_name']
    with SCM() as scm:
        def open_change():
            with scm.service(name,2):
                pass
        negatives['config_change_access']=denied(open_change)
    pins=client.identity['providers']['request']['catalog']['files']
    package=(owned.root/'runtime'/FIXTURE_EXE if 'runtime\\'+FIXTURE_EXE in pins
             else owned.root/'runtime/app/rea_lab_service_fixture_native.py')
    raw=package.read_bytes()
    try:
        package.write_bytes(raw+b'\n')
        changed=step(client,INSPECT,'reconciliation_required',INSPECT+'/1')
        assert 'SHA256' in changed['body']['result']['reason']
    finally:
        package.write_bytes(raw)
    valid=step(client,INSPECT,'inspected',INSPECT+'/2')
    assert valid['body']['result']['scm']['fingerprint']==inspected['body']['result']['scm']['fingerprint']
    validator=LabTools.__new__(LabTools)
    validator.capabilities=client.identity
    tampered=dict(created,receipt_sha256='0'*64)
    negatives['modified_receipt']=denied(lambda:validator.validate_packet(create,tampered),'integrity')
    broker=client.identity['execution']['process']
    start=submit(client,START)
    at_cut=wait_observation(client,start,'start_applied')
    cut=recover(client,'control')
    ready=finish(client,start,'ready')
    assert broker==client.identity['execution']['process'] and dispatches(client,start)==1
    assert ready['receipt']['completed_utc']>=cut['exited_utc']
    assert ready['body']['result']['process']['session_id']==0
    stopped=step(client,STOP,'stopped')
    marked,absent=marked_then_absent(client,name)
    return dict(status='passed',run=client.run,negative=negatives,created=created,inspect=inspected,
                tamper=changed,control_cut=dict(cut,at_cut=at_cut,same_broker=True,dispatches=1),
                ready=ready,stopped=stopped,marked=marked,deleted=absent,duplicate_create_dispatches=1)


def crash_create(client):
    previous=client.identity['execution']['process']
    create=submit(client,CREATE)
    at_cut=wait_observation(client,create,'ownership_established')
    cut=recover(client,'executor')
    assert client.identity['execution']['process']!=previous
    duplicate=client.call('submit',document=create)
    assert duplicate['state']=='unknown' and duplicate['receipt_sha'] is None and dispatches(client,create)==1
    no_receipt=denied(lambda:client.call('fetch',operation_id=create['operation_id']),'receipt')
    inspected=step(client,INSPECT,'inspected')
    witness=[e for e in at_cut['observations'] if e['payload']['state']=='ownership_established'][0]
    assert inspected['body']['result']['scm']['fingerprint']==witness['payload']['scm']['fingerprint']
    rolled=step(client,DELETE,'deleted')
    return dict(status='passed',run=client.run,operation_id=create['operation_id'],cut=cut,at_cut=at_cut,
                duplicate_state=duplicate['state'],native_dispatches=1,no_receipt=no_receipt,
                inspected=inspected,rolled_back=rolled)


active_run=None


def main():
    global active_run
    if args['action']=='cleanup':
        with SCM() as scm:
            try:
                scm.status(owned.manifest['pair']+'-Fixture')
            except FileNotFoundError:
                pass
            else:
                raise RuntimeError('Fixture still registered; reconcile before broker teardown')
        removed=owned.uninstall()['removed']
        assert len(removed)==2 and permanent_status()==state['permanent_before']
        with SCM() as scm:
            for name in removed:
                denied(lambda:scm.status(name),'not registered')
        return dict(status='passed',removed=removed,permanent_unchanged=True,state_retained=True)
    client=Client(installed)
    wait(client.ready)
    client.claim()
    active_run=client.run
    try:
        result=crash_create(client) if state['mode']=='cut_create' else normal(client)
        control=owned.manifest['roles']['control']
        with privilege('SeBackupPrivilege'):
            log=read_verified(owned.root/'control/state/service.log',control['sid'],backup=True,max_bytes=8*1024**2)
        events=[json.loads(line) for line in log.splitlines() if line.startswith(b'{')]
        peers=[row for row in events if row.get('event')=='broker_peer_rights']
        assert peers and peers[0]['rights']['create_service']['granted'] is False
        assert peers[0]['identity']['sid']==control['sid']
        result['peer']=peers[-1]
        result['broker']=client.identity['execution']['service']
        result['broker_rights']=client.identity['providers']['rights']
        return result
    finally:
        try:
            client.call('release')
        except (OSError,RecoveryRequired):
            pass


try:
    output=main()
except Exception as exc:
    output=dict(status='blocked',run=active_run,error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
print(json.dumps(output,ensure_ascii=True))
