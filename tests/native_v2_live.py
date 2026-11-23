"""One explicit Analysis/on Native /2 call; offline replay is never inference."""
import argparse,copy,hashlib,json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_operations import OperationRegistry,Authority,fingerprint
from rea_orchestrator import EvidenceStore
from rea_task_store import TaskStore,RecoveryRequired
from rea_run_coordinator import RunCoordinator
from rea_quality_routing import MeteredAdapter,register_routing_operations
from rea_inference_receipts import OP,NegativeInference,usage_summary
from rea_task_contract import TaskContract
from native_phase4_prompt import RolePromptExperiment,role_messages,PROMPT_ID
from native_phase4_live import role_schema,accept


def admission_binding(contract,refs,schema):
    return dict(schema='ankare.native-v2-admission/1',role='analyst',task_contract_sha256=contract.digest,
        required_refs=list(refs),allowed_actions=None,decision_schema_sha256=fingerprint(schema),
        implementation_sha256=hashlib.sha256(Path(accept.__code__.co_filename).read_bytes()).hexdigest())


def verify_current(pin):
    from rea_role_policy import local_catalog
    from local_responses_live import server_identity
    profiles=[e['profile'] for e in local_catalog(pin['profile']['base']) if e['profile']['model']==pin['profile']['model']]
    if profiles!=[pin['profile']]:raise RecoveryRequired('Loaded model/instance/config/capability changed; no loading')
    if server_identity(Path(pin['package']))!=pin['server']:raise RecoveryRequired('Installed LM Studio changed')


def snapshot(store,journal,run):
    row=journal.run(run);tables={}
    for table in ('evidence','durable_tasks','durable_attempts','durable_checkpoints','durable_imports'):
        rows=[tuple(x) for x in journal.db.execute('SELECT * FROM '+table+' WHERE run=? ORDER BY rowid',(run,))]
        tables[table]=dict(count=len(rows),sha256=fingerprint(rows))
    return dict(run=run,target=row['target'],config=row['config'],state=row['state'],consumed=row['consumed'],tables=tables)


def run_case(root,replay=False):
    root=Path(root).resolve();pin=json.loads((root/'experiment.json').read_text())
    os.environ.update(REHKC_DATA_DIR=str(root/'data'),REHKC_CONFIG_DIR=str(root/'config'))
    if pin['limits']!=dict(local=1,cloud=0,native_dispatch=0,retry=0,repair=0,max_output_tokens=4096):raise ValueError('Fixed acceptance budget changed')
    adapter=RolePromptExperiment(pin['profile'],pin['server'],role='analyst',reasoning='on',receipt_version=2,max_calls=1,output_tokens=4096)
    contract=TaskContract.create(pin['digest'],[dict(procedure='transform',arguments=[4])],'ghidra')
    schema=role_schema();refs=list(range(1,len(pin['source'])+1));messages=role_messages('analyst',pin,contract,refs)
    aid=admission_binding(contract,refs,schema)
    configuration=dict(workflow='ankare.native-v2-live/1',experiment=pin,adapter=adapter.identity,task_contract=contract.document,
        admission_identity=aid,messages_sha256=fingerprint(messages),prompt_id=PROMPT_ID,schema_sha256=fingerprint(schema))
    if replay:
        frozen=json.loads((root/'case.json').read_text())
        if frozen!=pin:raise RecoveryRequired('Immutable experiment changed')
        store=EvidenceStore(root/'state.sqlite');j=TaskStore(store);run=(root/'run-id').read_text()
        if hashlib.sha256(Path(pin['target']).read_bytes()).hexdigest()!=pin['digest']:raise RecoveryRequired('Target changed')
        try:
            row=j.run(run)
            from rea_run_coordinator import code_identity
            pinned=row['document']['configuration']
            if fingerprint(pinned)!=row['config'] or pinned['configuration']!=configuration or pinned['code_identity']!=code_identity():raise RecoveryRequired('Offline run configuration/code identity changed')
            store.read(run,row['target'])
            for key in [r[0] for r in j.db.execute('SELECT DISTINCT key FROM durable_checkpoints WHERE run=?',(run,))]:j.load_checkpoint(run,key)
            tasks=j.tasks(run)
            if any(t['state']!='completed' for t in tasks.values()):
                # No accepted receipt exists. Read-only diagnostics, no acquisition,
                # no new coordinator window or automatic reconciliation/dispatch.
                previous=j.load_checkpoint(run,'v2-live-final')['result']
                return dict(previous,snapshot=snapshot(store,j,run),usage=usage_summary(j,run),replay_kind='unknown_diagnostic_only')
        finally:store.close()
    else:
        with (root/'case.json').open('x') as f:json.dump(pin,f,indent=2)
    store=EvidenceStore(root/'state.sqlite');registry=OperationRegistry();register_routing_operations(registry,receipt_version=2)
    c=RunCoordinator(Path(pin['target']),store,registry,Authority('v2-test-operator',{'local':{'operations':[OP],'privileges':['user']}}),
        run_id=(root/'run-id').read_text() if replay else None,configuration=configuration,window_seconds=240,
        budgets=dict(model_calls=1,tokens=65536,attempts=1))
    (root/'run-id').write_text(c.run_id)
    seeded=c.once('v2-live-input',lambda:[c.master.record('operator','source_evidence_excerpt',dict(**f,target_sha256=pin['digest'])) for f in pin['source']])
    if seeded!=refs:raise RecoveryRequired('Evidence ID binding changed')
    def prepare(a,profile,check):
        check()
        if replay:raise RecoveryRequired('Offline replay attempted fresh HTTP')
        verify_current(pin)
    meter=MeteredAdapter(adapter,c,dict(id='analyst',provider='lmstudio',cost_per_call_micros=0),c.run_id+'/native-v2',{},prepare)
    try:
        try:
            response=meter.complete(messages,schema,admission=lambda value:accept(value,schema,refs,contract),admission_identity=aid)
            result=dict(run_id=c.run_id,status='decision_accepted',decision_accepted=True,response=response,goal_verified=False)
        except NegativeInference as exc:
            result=dict(run_id=c.run_id,status=exc.response['outcome']['status'],decision_accepted=False,
                outcome=exc.response['outcome'],goal_verified=False)
        except RecoveryRequired as exc:
            if replay:raise
            result=dict(run_id=c.run_id,status='unknown',decision_accepted=False,error=str(exc),provenance=getattr(exc,'provenance',{}),goal_verified=False)
        saved=c.once('v2-live-final',lambda:result)
        if saved!=result:raise RecoveryRequired('Receipt replay changed result')
        c.close(completed=result['decision_accepted'])
        return dict(result,snapshot=snapshot(store,c.journal,c.run_id),usage=usage_summary(c.journal,c.run_id),
            replay_kind='completed_resume' if result['decision_accepted'] else 'unknown_diagnostic_only' if result['status']=='unknown' else 'negative_receipt_replay')
    finally:
        if not replay:
            (root/'request.json').write_text(json.dumps(adapter.last_payload,indent=2));(root/'response.sse').write_bytes(adapter.last_stream)
            (root/'authoritative-schema.json').write_text(json.dumps(schema,indent=2))
        c.close();store.close()


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--replay',action='store_true');a=p.parse_args()
    result=run_case(a.work,a.replay)
    name='replay-'+str(len(list(a.work.glob('replay-*.json')))+1) if a.replay else 'first'
    (a.work/(name+'.json')).write_text(json.dumps(result,indent=2))
    print(json.dumps(dict(run=result['run_id'],status=result['status'],decision_accepted=result['decision_accepted'],usage=result['usage'])),flush=True)

if __name__=='__main__':main()
