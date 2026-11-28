"""Cut only an enrolled test broker after its native SCM ownership observation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_client import LabTools
from rea_lab_registry import load_json
from rea_lab_remote_management import RemoteProvisioner, document
from rea_lab_service_broker_policy import CREATE, INSPECT, DELETE, parameters
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired
from windows_worker_live import ssh

WATCHER=r'''
import hashlib,json,os,re,sys,time
from pathlib import Path
p=json.loads(sys.stdin.buffer.readline());root=Path(p['root'])
assert root.parent==Path(os.environ['ProgramData']) and re.fullmatch('REA-Lab-[a-f0-9]{32}',root.name)
assert hashlib.sha256((root/'manifest.json').read_bytes()).hexdigest()==p['manifest_sha256']
sys.path.insert(0,str(root/'runtime/app'))
from rea_lab_windows_service_install import OwnedServices
from rea_lab_registry import load_json
from rea_lab_protocol import LabTransport
from rea_lab_windows_security import privilege
owned=OwnedServices(root)
assert owned.manifest['analysis_profile']=='service-provisioner-v1' and owned.manifest['test_profile']
profile=load_json(root/'client/client.json',private=True);client=LabTransport(**profile)
scope=p['scope'];deadline=time.monotonic()+45
while time.monotonic()<deadline:
 for row in client.call('diagnostics',scope)['operations']:
  if row['status']['id']!=p['operation_id']:continue
  if row['status']['state']!='running':raise RuntimeError('Create not in-flight')
  if any(e['payload']['state']=='ownership_established' for e in row['observations']):
   with privilege('SeDebugPrivilege'):identity=owned.crash_for_test('executor')
   print(json.dumps(dict(killed=identity,at_cut=row)));raise SystemExit()
 client.call('renew',scope);time.sleep(.15)
raise TimeoutError('No ownership observation')
'''


def prove(high, low, python):
    provisioner=RemoteProvisioner(high)
    client=provisioner.transport
    delegate=LabTools(low)
    try:
        request=delegate.capabilities['providers']['request']
    finally:
        delegate.close()
    target=fingerprint(request)
    params=parameters(request)
    run=uuid.uuid4().hex
    holder=uuid.uuid4().hex+uuid.uuid4().hex
    def claim():
        fence=client.call('claim',dict(run=run,target=target,holder=holder))['fence']
        return dict(run=run,holder=holder,fence=fence)
    def native(doc):
        return dict({k:doc[k] for k in ('operation_id','run_id','task_id','operation','target_sha256','machine_id','parameters')},
                    manifest_sha256=doc['worker_manifest'])
    def deny(fn):
        try:
            fn()
        except (RecoveryRequired,OSError,TimeoutError) as exc:
            return str(exc)
        raise AssertionError('Expected scoped rejection')
    def scoped(operation, state):
        doc=document(high,run,operation,operation,target,params)
        opened=client.activation('activate',doc)
        try:
            tools=LabTools(high)
            request_doc=native(doc)
            client.call('submit',dict(claim(),document=request_doc))
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                row=client.call('status',dict(claim(),operation_id=doc['operation_id']))
                if row['state']=='completed':
                    packet=client.call('fetch',dict(claim(),operation_id=doc['operation_id']))
                    tools.validate_packet(request_doc,packet)
                    assert packet['body']['result']['state']==state,packet
                    client.call('release',claim())
                    return dict(opened=opened,packet=packet)
                if row['state'] not in ('accepted','running'):
                    raise RecoveryRequired(str(row))
            raise TimeoutError('Scoped operation did not finish')
        finally:
            assert provisioner.reconcile(doc)['stopped']
    create=document(high,run,CREATE,CREATE,target,params)
    negative=deny(lambda:client.activation('activate',dict(create,machine_id='0'*32)))
    opened=client.activation('activate',create)
    try:
        scope=claim()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(ssh,client.registry,python,WATCHER,dict(root=high['root'],
                manifest_sha256=high['manifest_sha256'],scope=scope,operation_id=create['operation_id']),60)
            client.call('submit',dict(scope,document=native(create)))
            rc,stdout,stderr=future.result()
            if rc:
                raise RecoveryRequired(stderr.decode(errors='replace'))
        cut=json.loads(stdout)
        assert cut['at_cut']['status']['state']=='running'
        uncertain=client.activation('inspect',create)
        assert uncertain['stopped'] is False
        interrupted=deny(lambda:client.call('status',dict(scope,operation_id=create['operation_id'])))
    finally:
        closed=provisioner.reconcile(create)
    recovery=dict(create,mode='recover')
    client.activation('activate',recovery)
    try:
        status=client.call('status',dict(claim(),operation_id=create['operation_id']))
        assert status['state']=='unknown' and status['receipt_sha'] is None
        repeat=deny(lambda:client.call('submit',dict(claim(),document=native(create))))
        read=client.call('diagnostics',claim())
        assert sum(e['event']=='native_dispatch' for row in read['operations'] for e in row['events'])==1
        client.call('release',claim())
    finally:
        recovered_closed=provisioner.reconcile(recovery)
    inspected=scoped(INSPECT,'inspected')
    deleted=scoped(DELETE,'deleted')
    return dict(status='passed',run=run,operation_id=create['operation_id'],opened=opened,cut=cut,uncertain=uncertain,
                interrupted=interrupted,closed=closed,recovered_closed=recovered_closed,
                recovered=status,repeat_denied=repeat,wrong_machine=negative,
                inspected=inspected,deleted=deleted,dispatches=1)


def prove_timeout(high, low):
    provisioner=RemoteProvisioner(high)
    delegate=LabTools(low)
    try:
        request=delegate.capabilities['providers']['request']
    finally:
        delegate.close()
    run=uuid.uuid4().hex
    doc=document(high,run,INSPECT+'/8',INSPECT,fingerprint(request),parameters(request))
    before=provisioner.transport.activation('inspect',doc)
    assert before['stopped']
    started=time.monotonic()
    opened=provisioner.transport.activation('activate',doc)
    try:
        deadline=started+240+request['grant']['budget']['max_seconds']
        while time.monotonic()<deadline:
            status=provisioner.transport.activation('inspect',doc)
            if status['scm']['executor']['state']==1 and status['scm']['executor']['pid']==0:
                assert not status['stopped'] and status['scm']['control']['state']==4
                break
            time.sleep(4)
        else:
            raise TimeoutError('Bounded LocalSystem lifetime was not confirmed')
        try:
            provisioner.transport.activation('activate',doc)
        except RecoveryRequired as exc:
            repeat=str(exc)
        else:
            raise AssertionError('Expired activation restarted')
    finally:
        closed=provisioner.reconcile(doc)
    return dict(status='passed',run=run,opened=opened,uncertain=status,closed=closed,
                elapsed_seconds=round(time.monotonic()-started,2),repeat_denied=repeat,native_submissions=0)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--provisioner',type=Path,required=True)
    p.add_argument('--delegate',type=Path,required=True)
    p.add_argument('--python',required=True)
    p.add_argument('--idle-timeout',action='store_true')
    a=p.parse_args()
    high,low=load_json(a.provisioner,True),load_json(a.delegate,True)
    result=prove_timeout(high,low) if a.idle_timeout else prove(high,low,a.python)
    print(json.dumps(result,indent=2))
