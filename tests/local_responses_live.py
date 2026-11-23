"""One explicitly selected default Responses acceptance, not a new agent loop.

Uses only RunCoordinator/MeteredAdapter/EvidenceStore. Explicit off/on cases are
blocked: no reliable installed-version-specific mapping was established.
"""
import argparse,copy,hashlib,json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]


def server_identity(package):
    document=json.loads(package.read_text());bundle=package.parent/'.webpack/main/index.js'
    return dict(version=document['version'],artifacts={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (package,bundle)})


def case_schema(contract,refs):
    from rea_llm_orchestration import DECISION_SCHEMA
    from rea_decision_repair import constrain_citations
    s=contract.decision_schema(DECISION_SCHEMA);s['properties']['actions']['maxItems']=0
    constrain_citations(s,refs)
    # The supplied immutable source fact is 19; it is not discovered in this
    # transport test. A different numeric claim fails rather than being edited.
    for b in s['properties']['claims']['items'].get('anyOf',[]):
        # The original schema shares INTEGER between argument and result. Break
        # that alias before narrowing this fixture's known result, never input.
        b['properties']['expected_return']=dict(b['properties']['expected_return'],enum=[19])
    return s


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--resume',action='store_true')
    p.add_argument('--sample',type=Path);p.add_argument('--source-state',type=Path)
    p.add_argument('--package',type=Path,default=Path('/opt/LM-Studio/resources/app/package.json'));a=p.parse_args()
    root=a.work.resolve();root.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.environ.update(REHKC_DATA_DIR=str(root/'data'),REHKC_CONFIG_DIR=str(root/'config'))
    from rea_local_responses import LocalResponsesAdapter
    from rea_role_policy import local_catalog
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_operations import OperationRegistry,Authority,fingerprint
    from rea_quality_routing import MeteredAdapter,register_routing_operations
    from rea_task_contract import TaskContract
    from rea_decision_repair import validate_decision
    from rea_task_store import TaskStore,RecoveryRequired
    from hybrid_resume_proof import snapshot
    from rehkc_reference_state import _reader,_evidence
    pinfile=root/'case.json';runfile=root/'run-id'
    if not a.resume:
        if pinfile.exists() or runfile.exists():raise ValueError('One new acceptance only; do not reissue a failed case')
        if not a.sample or not a.source_state:raise ValueError('Known sample and read-only source state required')
        target=root/'known.elf';target.write_bytes(a.sample.read_bytes());digest=hashlib.sha256(target.read_bytes()).hexdigest()
        values=local_catalog('http://127.0.0.1:1234');matches=[e['profile'] for e in values if e['profile']['model']=='gemma4-12b']
        if len(matches)!=1:raise ValueError('Existing Gemma instance missing/ambiguous; never load')
        source=[]
        with _reader(a.source_state) as db:
            run=db.execute('SELECT * FROM durable_runs').fetchone()
            if run['target']!=digest:raise ValueError('Source evidence target mismatch')
            for ident in (47,71):
                e=_evidence(db,run,ident)
                if ident==47:
                    assert e['kind']=='tool_result' and e['payload']['action']==dict(operation='ghidra_decompile',procedure='transform')
                    fact='Prior real Ghidra decompilation: transform(x) returns x * 3 + 7.'
                else:
                    assert e['kind']=='claim_verdict' and e['payload']['status']=='verified' and e['payload']['observed_return']==19
                    fact='Prior bounded ELF/objdump validator verified transform(4) returns 19.'
                source.append(dict(source_run=run['id'],source_ref=ident,source_sha256=fingerprint(e),fact=fact))
        pin=dict(schema='ankare.local-responses-case/1',target=str(target),digest=digest,profile=matches[0],server=server_identity(a.package.resolve()),
                 reasoning='provider_default',source=source,limits=dict(local=1,cloud=0,native=0,automatic_repair=0),
                 blocked={'off':'No reliable installed Gemma Responses effort mapping','on':'No reliable installed Gemma Responses effort mapping'})
        pinfile.write_text(json.dumps(pin,indent=2));pinfile.chmod(0o600)
    pin=json.loads(pinfile.read_text());target=Path(pin['target'])
    if a.resume:
        if not runfile.exists():raise RecoveryRequired('No issued run exists')
        store=EvidenceStore(root/'state.sqlite');journal=TaskStore(store)
        try:
            if journal.run(runfile.read_text())['state']!='completed' or not journal.load_checkpoint(runfile.read_text(),'acceptance-final'):
                raise RecoveryRequired('Failed/unresolved acceptance is never automatically retried')
        finally:store.close()
    adapter=LocalResponsesAdapter(pin['profile'],pin['server'],max_calls=1)
    contract=TaskContract.create(pin['digest'],[dict(procedure='transform',arguments=[4])],'ghidra')
    store=EvidenceStore(root/'state.sqlite');registry=OperationRegistry();register_routing_operations(registry)
    c=RunCoordinator(target,store,registry,Authority('local-responses-operator',{'local':{'operations':['routing.inference'],'privileges':['user']}}),
        run_id=runfile.read_text() if a.resume else None,configuration=dict(workflow='rea.local-responses-acceptance/1',case=pin,
        adapter=adapter.identity,task_contract=contract.document),window_seconds=240,budgets=dict(model_calls=1,tokens=65536,attempts=4))
    runfile.write_text(c.run_id);result=None
    def seed():
        refs=[]
        for fact in pin['source']:refs.append(c.master.record('operator','source_evidence_excerpt',dict(**fact,target_sha256=pin['digest'])))
        return refs
    refs=c.once('acceptance-input',seed);schema=case_schema(contract,refs)
    messages=[dict(role='system',content='You are the AnkaRe Critic decision provider. Use only the supplied immutable facts. Submit one schema-valid decision. No executable actions are allowed. Do not claim whole-program equivalence.'),
        dict(role='user',content=json.dumps(dict(role='critic',target_sha256=pin['digest'],goal='Review only the finite transform(4) fact from the supplied prior evidence.',
            task_contract=contract.document,critic_scope=dict(assessment_scope='finite_task_contract',general_analysis='unverified',goal_verified=False),
            evidence=[dict(id=ref,fact=fact['fact']) for ref,fact in zip(refs,pin['source'])],
            required_evidence_refs=refs,instruction='Cite both supplied IDs, select no actions, and state only claims supported by these excerpts. This is a transport acceptance, not a new analysis.')))]
    def prepare(client,profile,check):
        check()
        if a.resume:raise RecoveryRequired('Completed resume attempted fresh HTTP')
        current=local_catalog(pin['profile']['base'])
        if not any(e['profile']==pin['profile'] for e in current):raise RecoveryRequired('Loaded Gemma metadata changed; no inference')
        for path,digest in pin['server']['artifacts'].items():
            if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:raise RecoveryRequired('Installed server artifact changed')
    meter=MeteredAdapter(adapter,c,dict(id='critic',provider='lmstudio',cost_per_call_micros=0),
        c.run_id+'/local-responses/'+fingerprint(adapter.identity),{},prepare)
    try:
        completed=c.journal.load_checkpoint(c.run_id,'acceptance-final')
        if completed is not None:result=completed['result']
        else:
            response=meter.complete(messages,schema)
            validate_decision(response['value'],schema,refs,[],contract)
            result=dict(run_id=c.run_id,parameter_acceptance=True,decision_schema_accepted=True,
                response_id=response['provenance']['response_id'],model=response['model'],usage=response['usage'],
                decision=response['value'],provenance=response['provenance'],reasoning_applied_verified=False,
                status='transport_decision_accepted',goal_verified=False)
            result=c.once('acceptance-final',lambda:result)
            c.master.record('validator','transport_acceptance',result)
        c.close(completed=True)
        result=dict(result,durable_state=c.journal.run(c.run_id)['state'],consumed=c.journal.run(c.run_id)['consumed'],snapshot=snapshot(root/'state.sqlite',c.run_id))
        suffix='resume-'+str(len(list(root.glob('resume-*.json')))+1) if a.resume else 'first'
        (root/(suffix+'.json')).write_text(json.dumps(result,indent=2))
        print(json.dumps({k:result.get(k) for k in ('run_id','status','durable_state','model','response_id','usage')}),flush=True)
    except BaseException as exc:
        failure=dict(run_id=c.run_id,status='stopped_no_retry',type=type(exc).__name__,reason=str(exc),
                     provenance=adapter.last_provenance,consumed=c.journal.run(c.run_id)['consumed'])
        c.master.record('validator','acceptance_failure',failure)
        (root/'failure.json').write_text(json.dumps(failure,indent=2));raise
    finally:
        if not a.resume:
            (root/'request.json').write_text(json.dumps(adapter.last_payload,indent=2))
            (root/'response.sse').write_bytes(adapter.last_stream)
            (root/'authoritative-schema.json').write_text(json.dumps(schema,indent=2))
        c.close();store.close()


if __name__=='__main__':main()
