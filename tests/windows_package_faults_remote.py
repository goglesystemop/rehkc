"""Fixed operator-only proof. This is not an enrolled Lab RPC."""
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
assert root.parent==Path(os.environ['LOCALAPPDATA']) and re.fullmatch('REA-W4A-[a-f0-9]{32}',root.name)
for name,digest in args['sources'].items():
    path=root/name
    assert path.is_relative_to(root) and '..' not in Path(name).parts
    assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
sys.path[:0]=[str(root/'app'),str(root/'tests')]
from rea_lab_scm import SCM
from rea_lab_windows_admin import ARTIFACT, CATALOG, OPERATIONS, parameters, request_for
from rea_lab_windows_process import birth
from rea_lab_windows_service_install import OwnedServices
from rea_lab_worker import operation_id
from rea_task_store import RecoveryRequired
from rea_win32 import Close, HANDLE, K, OpenProcess, Wait, api, checked, handle, w
from windows_ida_service_live import permanent_status
from windows_services_live import Client, assert_raises, wait

state=json.loads((root/'proof/state.json').read_text())
installed=state['installed']
owned=OwnedServices(installed['root'])
assert owned.manifest['analysis_profile']=='package-private-v1' and owned.manifest['test_profile']
assert owned.state['manifest_sha256']==args['manifest_sha256']


def cut(role):
    owned.verify(role)
    with SCM() as scm:
        service=scm.status(owned.names[role])
    assert service['state']==4
    process=handle(OpenProcess(0x101001,False,service['pid']))
    try:
        identity=birth(process,service['pid'])
        assert identity['sid']==owned.manifest['roles'][role]['sid']
        expected=hashlib.sha256(str(owned.root/'runtime/python.exe').casefold().encode()).hexdigest()
        assert identity['image_path_sha256']==expected
        terminate=api(K,'TerminateProcess',w.BOOL,[HANDLE,w.UINT])
        checked(terminate(process,1067))
        checked(Wait(process,10000)==0)
        return dict(process=identity,exited_utc=time.time())
    finally:
        Close(process)


def run_client(run):
    client=Client(installed)
    if run:
        client.run=run
    wait(client.ready)
    client.claim()
    return client


def submit(client,index,artifact=None):
    operation=OPERATIONS[index]
    return client.submit(operation,operation,parameters(request_for(client.identity['machine_id']),artifact))


def finish(client,doc,state):
    packet=client.finish(doc)
    assert packet['body']['result']['state']==state,packet['body']['result']
    assert packet['receipt']['operation_id']==doc['operation_id']
    return packet


def result(client,index,state):
    return finish(client,submit(client,index),state)


def prepare(client):
    stage=submit(client,0,ARTIFACT)
    staged=finish(client,stage,'prepared')
    verified=result(client,1,'verified')
    assert staged['body']['result']['staged']==verified['body']['result']['staged']
    assert staged['body']['result']['staged']['sha256']==CATALOG['artifact_sha256']
    return stage,staged


def reject(client,stage,staged):
    checks={}
    for label,field in [('wrong_machine','machine_id'),('unauthorized_target','target_sha256')]:
        doc=dict(stage,**{field:'0'*len(stage[field])})
        checks[label]=assert_raises((RecoveryRequired,),lambda:client.call('submit',document=doc))
    for label,params in [('wrong_hash',parameters(request_for(client.identity['machine_id']),b'bad')),
                         ('partial_transfer',parameters(request_for(client.identity['machine_id']),ARTIFACT[:-1])),
                         ('stale_grant',dict(stage['parameters'],grant_sha256='0'*64)),
                         ('unapproved_path',dict(stage['parameters'],directory='C:\\Windows'))]:
        doc=dict(stage,parameters=params)
        doc['operation_id']=operation_id(client.identity['worker_id'],client.run,doc['task_id'],
                                          doc['operation'],client.sha,params)
        checks[label]=assert_raises((RecoveryRequired,),lambda:client.call('submit',document=doc))
    stale=dict(run=client.run,holder=client.holder,fence=client.fence-1,document=stage)
    checks['stale_fence']=assert_raises((RecoveryRequired,),lambda:client.transport.call('submit',stale))
    client.call('submit',document=stage)
    assert client.call('fetch',operation_id=stage['operation_id'])==staged
    assert sum(e['event']=='native_dispatch' for e in client.diagnostics(stage)['events'])==1
    return checks


def main():
    if args['action']=='cleanup':
        removed=owned.uninstall()['removed']
        assert len(removed)==2 and owned.root.exists()
        assert permanent_status()==state['permanent_before']
        return dict(status='passed',removed=removed,state_retained=True,permanent_unchanged=True)
    name=args['action']
    client=run_client(args.get('run'))
    try:
        if name=='repeat':
            assert client.run==args['run']
            before=client.call('diagnostics')['operations']
            assert len(before) in (4,5)
            install=next(x for x in before if x['status']['task']==OPERATIONS[2])
            op=submit(client,2)
            assert install['status']['id']==op['operation_id']
            packet=finish(client,op,'verified')
            assert client.call('diagnostics')['operations']==before
            return dict(status='passed',case=name,receipt_sha256=packet['receipt_sha256'],unchanged_operations=before)
        stage,staged=prepare(client)
        if name=='rejections':
            return dict(status='passed',case=name,rejected=reject(client,stage,staged),
                        preserved_stage_receipt=staged['receipt_sha256'])
        expected_fault='cut' if name.endswith('_cut') else name
        assert state['faults'][client.run]==expected_fault
        operation=submit(client,2)
        if not name.endswith('_cut'):
            installed_packet=finish(client,operation,'rollback_required')
            observed=installed_packet['body']['result']
            if name in ('disk','denied'):
                assert observed['directory_created'] is False and observed['injected']
                assert observed['reason'] in ('disk_budget','access_denied')
                return dict(status='passed',case=name,install=installed_packet,simulated_fault=True)
            if name=='reboot':
                assert observed['exit_code']==3010 and observed['reboot_pending'] and observed['injected']
                assert client.identity['execution']['process']['boot_guid']==client.ready()['execution']['process']['boot_guid']
            if name in ('partial','rollback_error','timeout','wrong_postcondition'):
                assert set(observed['files'])=={'README.txt'}
            if name=='wrong_postcondition':
                assert observed['exit_code']==0 and observed['reason']=='ValueError'
            if name=='timeout':
                assert observed['reason']=='TimeoutError'
            inspected=result(client,3,'rollback_required')
            rolled=result(client,4,'unknown' if name=='rollback_error' else 'rolled_back')
            return dict(status='passed',case=name,install=installed_packet,inspect=inspected,rollback=rolled,
                        simulated_fault=True)
        def applied():
            value=client.diagnostics(operation)
            return value if value['status']['state']=='running' and any(
                e['payload']['state']=='applied' for e in value['observations']) else None
        in_flight=wait(applied,timeout=5)
        file=Path(in_flight['observations'][0]['payload']['directory'])/'README.txt'
        private_acl=assert_raises((PermissionError,),file.read_bytes)
        execution=client.identity['execution']['process']
        role=name.split('_')[0]
        killed=cut(role)
        disconnected=None
        if role=='control':
            disconnected=assert_raises((OSError,RecoveryRequired,EOFError,TimeoutError),
                                       lambda:client.call('status',operation_id=operation['operation_id']))
        owned.start(role)
        wait(client.ready,timeout=60)
        client.claim()
        after=client.identity['execution']['process']
        duplicate=client.call('submit',document=operation)
        if role=='control':
            assert execution==after
            packet=finish(client,operation,'verified')
            assert packet['receipt']['completed_utc']>=killed['exited_utc']
            verified=result(client,3,'verified')
            rolled=result(client,4,'rolled_back')
        else:
            assert execution!=after and duplicate['state']=='unknown'
            assert_raises((RecoveryRequired,),lambda:client.call('fetch',operation_id=operation['operation_id']))
            packet=None
            verified=result(client,3,'rollback_required')
            assert verified['body']['result']['install_native_state']=='unknown'
            rolled=result(client,4,'rolled_back')
        final=client.diagnostics(operation)
        assert sum(event['event']=='native_dispatch' for event in final['events'])==1
        return dict(status='passed',case=name,cut=killed,operation=operation,at_cut=in_flight,
                    disconnect=disconnected,private_acl_denied=private_acl,same_executor=execution==after,
                    duplicate_state=duplicate['state'],install=packet,inspect=verified,rollback=rolled,final=final)
    finally:
        try:
            client.call('release')
        except (OSError,RecoveryRequired):
            pass


try:
    output=main()
except Exception as exc:
    output=dict(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
print(json.dumps(output,ensure_ascii=True))
