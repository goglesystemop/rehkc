"""Lease-fenced resource reconciliation, separate from operation outcome.

RPC control-plane only, never an LLM/native operation or arbitrary command.
The backend must provide live, read-only ownership evidence. LabStore records
inspect/reconcile/release independently and never changes an unknown receipt.
"""
import json
import time
from rea_operations import canonical, fingerprint
from rea_task_store import RecoveryRequired, OwnershipLost


def inspect_debugger(store, operation, processes):
    row=store.operation(operation)
    if row['state']!='unknown' or row['receipt'] is not None:raise RecoveryRequired('Only receipt-less unknown operations can be inspected')
    if row['input']['operation']!='analysis.x64dbg_behavior_trace':raise RecoveryRequired('No trusted reconciliation adapter for this operation')
    events=[dict(seq=r[0],event=r[1],payload=json.loads(r[2])) for r in store.db.execute('SELECT seq,event,payload FROM lab_events WHERE operation=? ORDER BY seq',(operation,))]
    current=processes.identity()
    proofs=[]
    for role in ('target','debugger'):
        starts=[e['payload'] for e in events if e['event']=='x64dbg_'+role+'_started']
        intents=[e['payload'] for e in events if e['event']=='x64dbg_'+role+'_started_intent']
        if len(starts)!=1 or len(intents)!=1:raise RecoveryRequired('Incomplete or ambiguous native start journal')
        source, intent=starts[0],intents[0]
        identity=source['identity'];executor=source['executor']
        if (source['job_name']!=intent['job_name'] or executor!=intent['executor']
                or not source['kill_on_close'] or not source['held_handle_verified']
                or not intent['kill_on_close'] or not intent['noninherited'] or intent['maximum_processes']!=1
                or identity['boot_guid']!=current['boot_guid'] or executor['boot_guid']!=current['boot_guid']
                or identity['sid']!=current['sid'] or executor['sid']!=current['sid']
                or identity['session_id']!=0 or executor['session_id']!=0):raise RecoveryRequired('Native ownership/boot evidence differs')
        exited=processes.exited(identity);absent=processes.job_absent(source['job_name'])
        parent_dead=executor!=current and processes.exited(executor)
        closed=[e['payload'] for e in events if e['event']=='x64dbg_job_closed' and e['payload'].get('identity')==identity and e['payload'].get('job_name')==source['job_name'] and e['payload'].get('executor')==executor and e['payload'].get('verified') is True]
        if not exited or not absent or not (parent_dead or executor==current and len(closed)==1):raise RecoveryRequired('Owned native generation/Job may still be active; reservation retained')
        proofs.append(dict(role=role,identity=identity,executor=executor,job_id=source['job_id'],job_name=source['job_name'],process_exited=exited,job_absent=absent,executor_exited=parent_dead,closed_by_current_executor=bool(closed)))
    return dict(schema='rea.resource-proof/1',worker_id=store.worker_id,machine_id=store.machine_id,
        operation=operation,run=row['run'],realm=row['realm'],input_sha256=row['input_sha'],old_session=row['session'],
        current_session=store.session,boot_guid=current['boot_guid'],native=proofs,
        journal_sha256=fingerprint([e for e in events if not e['event'].startswith('resource_')]),
        resources=[r[0] for r in store.db.execute('SELECT key FROM lab_resources WHERE operation=? ORDER BY key',(operation,))],
        unknown_preserved=True,no_in_flight=True,late_completion_fenced=True)


def command(service, realm, client, method, args):
    store=service.store
    if service.clients[client].get('resource_reconcile') is not True:raise PermissionError('Resource reconciliation not granted')
    expected={'run','holder','fence','operation_id'} | ({'proof_sha256'} if method!='resource_inspect' else set())
    if set(args)!=expected:raise ValueError('Invalid reconciliation request fields')
    run,holder,fence,ident=(args[k] for k in ('run','holder','fence','operation_id'))
    with service.mutex:
        with store.lock:
            store._fenced(run,realm,holder,fence)
            row=store.operation(ident)
            if row['run']!=run or row['realm']!=realm:raise PermissionError('Resource belongs to another run/realm')
            service._authorized(client,row['input']['target_sha256'],row['input']['operation'],row['input']['parameters'])
            if row['state']!='unknown' or row['receipt']:raise RecoveryRequired('Unknown outcome required; active release refused')
            if ident in service.active and not service.active[ident].done():raise RecoveryRequired('Native handler still in flight')
            released=store.db.execute("SELECT document FROM lab_resource_recovery WHERE operation=? AND phase='released'",(ident,)).fetchone()
            if released:
                doc=json.loads(released[0])
                if method!='resource_inspect' and args['proof_sha256']!=doc['proof_sha256']:raise RecoveryRequired('Wrong release proof')
                return doc
            inspector=getattr(service.registry,'resource_inspector',None)
            if inspector is None:raise RecoveryRequired('No resource ownership inspector available')
            proof=inspector(ident)
            if not proof['resources']:raise RecoveryRequired('No owned reservation to reconcile')
            sha=fingerprint(proof)
            if method!='resource_inspect' and args['proof_sha256']!=sha:raise RecoveryRequired('Ownership proof changed or wrong release request')
        phase={'resource_inspect':'inspected','resource_reconcile':'reconciled','resource_release':'released'}[method]
        with store.transaction():
            store._fenced(run,realm,holder,fence)
            previous=store.db.execute('SELECT phase,document FROM lab_resource_recovery WHERE operation=?',(ident,)).fetchone()
            if phase!='inspected':
                required='inspected' if phase=='reconciled' else 'reconciled'
                if not previous or previous[0]!=required:raise RecoveryRequired('Inspect/reconcile/release sequence required')
                before=json.loads(previous[1])
                if before['proof_sha256']!=sha or time.time()-before['utc']>30:raise RecoveryRequired('Stale resource inspection')
            row=store.operation(ident)
            if row['state']!='unknown' or row['receipt'] or row['session']!=proof['old_session']:raise OwnershipLost('Native generation changed')
            keys=[r[0] for r in store.db.execute('SELECT key FROM lab_resources WHERE operation=? ORDER BY key',(ident,))]
            if keys!=proof['resources']:raise OwnershipLost('Reservation ownership changed')
            document=dict(schema='rea.resource-reconciliation/1',phase=phase,proof=proof,proof_sha256=sha,run=run,operation_id=ident,holder_sha256=fingerprint(holder),fence=fence,utc=time.time())
            if phase=='released':store.db.execute('DELETE FROM lab_resources WHERE operation=?',(ident,))
            store.db.execute('INSERT OR REPLACE INTO lab_resource_recovery VALUES(?,?,?)',(ident,phase,canonical(document)))
            store._event(ident,'resource_'+phase,document)
        service.wake.set()
        return document
