"""Three separately budgeted role decisions using original schemas.

`experiment.json` is prepared/read-only-pinned before any real inference.
Separate off/on RunCoordinators use existing durable receipts, no new scheduler.
"""
import argparse,hashlib,json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]


ROLES={'planner':'off'}


def allowed_case(experiment,role,resume):
    root=Path(experiment);work=root/('case-'+role)
    if not resume:
        if (work/'case.json').exists():raise ValueError('Existing role case cannot be reissued')
        for earlier in list(ROLES)[:list(ROLES).index(role)]:
            prior=root/('case-'+earlier)
            if (prior/'failure.json').exists() or not (prior/'first.json').exists():raise ValueError('Earlier role failed/unresolved; stop')
    return work


def role_schema():
    from rea_llm_orchestration import decision_schema
    return decision_schema()


def accept(value,schema,refs,contract):
    # Exact generation schema retained. Normal causal citation projection is
    # applied only as the existing runtime admission constraint, never a fixture
    # return-value enum or forced zero-action schema.
    import copy
    from rea_decision_repair import constrain_citations,validate_decision
    admission=copy.deepcopy(schema);constrain_citations(admission,refs)
    validate_decision(value,admission,refs,None,contract)


def main():
    p=argparse.ArgumentParser();p.add_argument('--experiment',type=Path,required=True)
    p.add_argument('--role',choices=list(ROLES),required=True);p.add_argument('--resume',action='store_true');a=p.parse_args();a.reasoning=ROLES[a.role]
    root=a.experiment.resolve();pin=json.loads((root/'experiment.json').read_text())
    work=allowed_case(root,a.role,a.resume);work.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.environ.update(REHKC_DATA_DIR=str(work/'data'),REHKC_CONFIG_DIR=str(work/'config'))
    from native_planner_prompt import PlannerPromptExperiment as NativeReasoningExperiment
    from rea_role_policy import local_catalog
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_operations import OperationRegistry,Authority,fingerprint
    from rea_quality_routing import MeteredAdapter,register_routing_operations
    from rea_task_contract import TaskContract
    from rea_decision_repair import validate_decision
    from rea_task_store import TaskStore,RecoveryRequired
    from hybrid_resume_proof import snapshot
    # No prior narrowed case_schema is used.
    from native_planner_prompt import PROMPT_ID
    case=dict(experiment=pin,role=a.role,reasoning=a.reasoning,prompt_id=PROMPT_ID)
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
    schema=role_schema()
    from native_planner_prompt import messages_for
    messages=messages_for({'role': 'planner', 'target_sha256': '681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a', 'goal': 'Determine transform(4) from the supplied prior verified ELF evidence.', 'instruction': 'Create a plan for the finite task using the supplied existing evidence. Do not repeat completed analysis.', 'task_contract': {'document': {'alternative_engines': [], 'functions': [{'arguments': [4], 'procedure': 'transform'}], 'required_engine': 'ghidra', 'schema': 'rea.analysis-task-contract/1', 'target_sha256': '681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a'}, 'sha256': 'f27efca5d5c65cc5b96aaf2fabafa2d50c7ece76c6b858c956cae44ee333ee55'}, 'critic_scope': {'assessment_scope': 'finite_task_contract', 'general_analysis': 'unverified', 'goal_verified': False}, 'evidence': [{'id': 1, 'fact': 'Prior real Ghidra decompilation: transform(x) returns x * 3 + 7.'}, {'id': 2, 'fact': 'Prior bounded ELF/objdump validator verified transform(4) returns 19.'}], 'required_evidence_refs': [1, 2], 'already_attempted': ['ghidra_decompile/transform'], 'note': 'This is decision acceptance only. All actions are proposals; none will execute. Cite both evidence IDs. Return whole JSON with the original schema.'})
    def prepare(client,profile,check):
        check()
        if a.resume:raise RecoveryRequired('Completed native replay attempted HTTP')
        if not any(e['profile']==pin['profile'] for e in local_catalog(pin['profile']['base'])):raise RecoveryRequired('Native instance/config/quantization changed')
        for path,digest in pin['server']['artifacts'].items():
            if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:raise RecoveryRequired('Installed native server changed')
    meter=MeteredAdapter(adapter,c,dict(id=a.role,provider='lmstudio',cost_per_call_micros=0),
        c.run_id+'/native/'+fingerprint(adapter.identity),{},prepare)
    try:
        saved=c.journal.load_checkpoint(c.run_id,'native-final')
        if saved is not None:result=saved['result']
        else:
            response=meter.complete(messages,schema)
            accept(response['value'],schema,refs,contract)
            observation=response['provenance']['reasoning_observation']
            off_ok=not observation['characters'] and observation['tokens']==0
            result=dict(run_id=c.run_id,role=a.role,reasoning=a.reasoning,parameter_acceptance=True,decision_schema_accepted=True,
                model=response['model'],usage=response['usage'],decision=response['value'],provenance=response['provenance'],
                off_observation_consistent=off_ok if a.reasoning=='off' else None,
                status='native_role_decision_accepted',goal_verified=False,internal_reasoning_mechanism_proven=False)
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
