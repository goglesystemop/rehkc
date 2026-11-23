"""Two explicitly authorized experimental calls, never an automatic model loop.

`experiment.json` is prepared/read-only-pinned before any real inference.
Separate off/on RunCoordinators use existing durable receipts, no new scheduler.
"""
import argparse,hashlib,json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]


def allowed_case(experiment,reasoning,resume):
    root=Path(experiment);work=root/('case-'+reasoning)
    if not resume:
        if (work/'case.json').exists():raise ValueError('Existing case cannot be reissued')
        if reasoning=='on':
            first=root/'case-off/first.json'
            if not first.exists() or (root/'case-off/failure.json').exists():raise ValueError('First case did not pass; second call forbidden')
            result=json.loads(first.read_text())
            if not result.get('decision_schema_accepted') or not result.get('off_observation_consistent'):raise ValueError('Off acceptance did not pass; stop')
    return work


def main():
    p=argparse.ArgumentParser();p.add_argument('--experiment',type=Path,required=True)
    p.add_argument('--reasoning',choices=['off','on'],required=True);p.add_argument('--resume',action='store_true');a=p.parse_args()
    root=a.experiment.resolve();pin=json.loads((root/'experiment.json').read_text())
    work=allowed_case(root,a.reasoning,a.resume);work.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.environ.update(REHKC_DATA_DIR=str(work/'data'),REHKC_CONFIG_DIR=str(work/'config'))
    from rea_native_reasoning_experiment import NativeReasoningExperiment
    from rea_role_policy import local_catalog
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_operations import OperationRegistry,Authority,fingerprint
    from rea_quality_routing import MeteredAdapter,register_routing_operations
    from rea_task_contract import TaskContract
    from rea_decision_repair import validate_decision
    from rea_task_store import TaskStore,RecoveryRequired
    from hybrid_resume_proof import snapshot
    from local_responses_live import case_schema
    case=dict(experiment=pin,reasoning=a.reasoning)
    casefile=work/'case.json';runfile=work/'run-id'
    if not a.resume:casefile.write_text(json.dumps(case,indent=2));casefile.chmod(0o600)
    elif json.loads(casefile.read_text())!=case:raise RecoveryRequired('Immutable experiment/case changed')
    if a.resume:
        if not runfile.exists():raise RecoveryRequired('Run not issued')
        s=EvidenceStore(work/'state.sqlite');j=TaskStore(s)
        try:
            if j.run(runfile.read_text())['state']!='completed' or not j.load_checkpoint(runfile.read_text(),'native-final'):
                raise RecoveryRequired('Failed/unresolved native case is not automatically retried')
        finally:s.close()
    adapter=NativeReasoningExperiment(pin['profile'],pin['server'],reasoning=a.reasoning,max_calls=1)
    contract=TaskContract.create(pin['digest'],[dict(procedure='transform',arguments=[4])],'ghidra')
    store=EvidenceStore(work/'state.sqlite');registry=OperationRegistry();register_routing_operations(registry)
    c=RunCoordinator(Path(pin['target']),store,registry,Authority('native-experiment-operator',{'local':{'operations':['routing.inference'],'privileges':['user']}}),
        run_id=runfile.read_text() if a.resume else None,configuration=dict(workflow='rea.native-reasoning-experiment/1',case=case,
        adapter=adapter.identity,task_contract=contract.document),window_seconds=240,budgets=dict(model_calls=1,tokens=65536,attempts=4))
    runfile.write_text(c.run_id)
    refs=c.once('native-input',lambda:[c.master.record('operator','source_evidence_excerpt',dict(**f,target_sha256=pin['digest'])) for f in pin['source']])
    schema=case_schema(contract,refs)
    messages=[dict(role='system',content='You are the AnkaRe Critic. Use only supplied verified facts. Return exactly one whole schema-valid JSON message, no markdown. No tools. Do not claim whole-program equivalence.'),
        dict(role='user',content=json.dumps(dict(role='critic',target_sha256=pin['digest'],goal='Review only the finite transform(4) fact, not a new analysis.',
            task_contract=contract.document,critic_scope=dict(assessment_scope='finite_task_contract',general_analysis='unverified',goal_verified=False),
            evidence=[dict(id=ref,fact=fact['fact']) for ref,fact in zip(refs,pin['source'])],required_evidence_refs=refs,
            instruction='Cite both IDs; actions must be empty. State the verified function_return claim for transform(4), result 19, ABI sysv_amd64_int32_1arg.')))]
    def prepare(client,profile,check):
        check()
        if a.resume:raise RecoveryRequired('Completed native replay attempted HTTP')
        if not any(e['profile']==pin['profile'] for e in local_catalog(pin['profile']['base'])):raise RecoveryRequired('Native instance/config/quantization changed')
        for path,digest in pin['server']['artifacts'].items():
            if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:raise RecoveryRequired('Installed native server changed')
    meter=MeteredAdapter(adapter,c,dict(id='critic',provider='lmstudio',cost_per_call_micros=0),
        c.run_id+'/native/'+fingerprint(adapter.identity),{},prepare)
    try:
        saved=c.journal.load_checkpoint(c.run_id,'native-final')
        if saved is not None:result=saved['result']
        else:
            response=meter.complete(messages,schema)
            validate_decision(response['value'],schema,refs,[],contract)
            observation=response['provenance']['reasoning_observation']
            off_ok=not observation['characters'] and observation['tokens']==0
            result=dict(run_id=c.run_id,reasoning=a.reasoning,parameter_acceptance=True,decision_schema_accepted=True,
                model=response['model'],usage=response['usage'],decision=response['value'],provenance=response['provenance'],
                off_observation_consistent=off_ok if a.reasoning=='off' else None,
                status='native_experimental_decision_accepted',goal_verified=False,internal_reasoning_mechanism_proven=False)
            if a.reasoning=='off' and not off_ok:raise RecoveryRequired('Native off produced reasoning; stop without on call')
            result=c.once('native-final',lambda:result);c.master.record('validator','native_transport_acceptance',result)
        c.close(completed=True)
        result=dict(result,durable_state=c.journal.run(c.run_id)['state'],consumed=c.journal.run(c.run_id)['consumed'],snapshot=snapshot(work/'state.sqlite',c.run_id))
        name='resume-'+str(len(list(work.glob('resume-*.json')))+1) if a.resume else 'first'
        (work/(name+'.json')).write_text(json.dumps(result,indent=2))
        print(json.dumps({k:result.get(k) for k in ('run_id','reasoning','status','model','usage')}),flush=True)
    except BaseException as exc:
        failure=dict(run_id=c.run_id,reasoning=a.reasoning,status='stopped_no_retry',type=type(exc).__name__,reason=str(exc),
            provenance=adapter.last_provenance,consumed=c.journal.run(c.run_id)['consumed'])
        c.master.record('validator','native_acceptance_failure',failure);(work/'failure.json').write_text(json.dumps(failure,indent=2));raise
    finally:
        if not a.resume:
            (work/'request.json').write_text(json.dumps(adapter.last_payload,indent=2));(work/'response.sse').write_bytes(adapter.last_stream)
            (work/'authoritative-schema.json').write_text(json.dumps(schema,indent=2))
        c.close();store.close()


if __name__=='__main__':main()
