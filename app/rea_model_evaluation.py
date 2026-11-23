"""Explicit local model evaluation on the existing RunCoordinator, never a preflight.

Fixed, source-known ELF corpus; no target execution and no model-selected native
commands. Scores are test-specific measurements, not global model superiority.
"""
import argparse,copy,hashlib,json,os,shutil,sqlite3,subprocess,time
from pathlib import Path
from rea_operations import Invocation,fingerprint
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_durable_analysis import registry_for,local_authority,configuration_for
from rea_decision_routing import decision_policy
from rea_quality_routing import MeteredAdapter,prepare_local
from rea_model_adapter import LocalModelAdapter
from rea_llm_orchestration import LlmAnalysis
from rea_agent_tools import AgentTools
from rea_claims import ABI
from rea_narrative import facts_from,audit
from rea_lab_platform import get_platform
from rea_task_store import TaskStore,RecoveryRequired

SCHEMA='rea.model-evaluation/1'
PROMPT='role-eval/1'
SOURCE='''__attribute__((noinline)) int transform(int x){return x*3+7;}
__attribute__((noinline)) int classify(int x){if(x<5)return -1;return x+9;}
__attribute__((noinline)) int checksum(int x){int s=0;for(int i=0;i<4;i++)s+=x+i;return s;}
int main(void){return 0;}
'''
CASES=[('transform',4),('classify',2),('checksum',3)]

def prepare_corpus(directory):
    """Compile only this reviewed source; an incomplete prepare is not silently reused."""
    storage=get_platform().storage;directory=storage.private_directory(directory)
    binary=directory/'known.elf';meta=directory/'corpus.json';source=directory/'known.c'
    compiler=Path(shutil.which('cc') or '').resolve()
    flags=['-g','-O0','-fno-inline','-fwrapv','-fno-stack-protector','-no-pie','-fdebug-prefix-map={corpus}=/rea-evaluation-corpus','-ffile-prefix-map={corpus}=/rea-evaluation-corpus']
    expected=dict(schema=SCHEMA,source_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(),compiler=str(compiler),
        compiler_sha256=hashlib.sha256(compiler.read_bytes()).hexdigest(),flags=flags)
    if meta.exists():
        from rea_lab_registry import load_json
        saved=load_json(meta,private=True)
        if any(saved.get(k)!=v for k,v in expected.items()) or source.read_text()!=SOURCE or saved.get('target_sha256')!=hashlib.sha256(binary.read_bytes()).hexdigest():
            raise RecoveryRequired('Evaluation corpus/compiler changed')
        return binary,saved
    if binary.exists() or source.exists():raise RecoveryRequired('Incomplete corpus preparation; use a new private directory')
    source.write_text(SOURCE);source.chmod(0o600)
    subprocess.run([str(compiler),*[f.replace('{corpus}',str(directory)) for f in flags],'-o',str(binary),str(source)],check=True,capture_output=True,timeout=30)
    binary.chmod(0o600)  # It is analysis data, never an executable job.
    data=dict(expected,target_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    meta.write_text(json.dumps(data,sort_keys=True));meta.chmod(0o600)
    return binary,data


def runtime_stamp(adapter,profile):
    prepare_local(adapter,dict(profile,allow_load=False),lambda:None)
    if profile['provider']=='lmstudio':
        m=next(m for m in adapter.request('/api/v1/models',None)['models'] if m['key']==profile['model'])
        observed={k:m.get(k) for k in ('key','size_bytes','quantization','format','loaded_instances')}
    else:
        tags=adapter.request('/api/tags',None)['models'];ps=adapter.request('/api/ps',None)['models']
        observed=dict(catalog=[m for m in tags if m.get('name')==profile['model']],loaded=[{k:v for k,v in m.items() if k not in ('expires_at',)} for m in ps if m.get('name')==profile['model']])
    return dict(model=adapter.identity,observed=observed,weights_digest_verified=False,
        note='Runtime metadata fingerprint, not a cryptographic weight-file identity')


def evaluation_policy(document):
    p=decision_policy(document)
    if not 1<=len(p['profiles'])<=p['limits']['models'] or p['cloud_consent'] is not None or p['cloud_auth_directory'] is not None:raise ValueError('Evaluation admits 1–3 explicit local profiles only')
    if any(x['provider'] not in ('lmstudio','ollama') or x['allow_load'] or set(x['tasks'])!={'planning','analysis','critic'} for x in p['profiles']):
        raise ValueError('Evaluation needs already loaded local models with all three roles; no download/load/cloud')
    return p


def project(loop,role,instruction,refs,actions):
    """Identical blind evidence per case: no previous model answers, scores or oracle."""
    rows={e['id']:e for e in loop.master.store.read(loop.master.run_id,loop.master.digest)}
    evidence=[]
    for ref in refs:
        r=rows[ref];payload=r['payload']
        if r['kind']=='tool_result':
            data=payload['result'];data=data.get('result',data)
            data=data.get('normalized_result',data) if isinstance(data,dict) else data
            payload=dict(action=payload['action'],observation=data,limitations=payload['limitations'])
        text=json.dumps(payload,ensure_ascii=False)
        if len(text)>6000:raise RecoveryRequired('Evaluation observation too large; no silent truncation')
        evidence.append(dict(id=ref,kind=r['kind'],agent=r['agent'],data_excerpt=text,truncated=False))
    schema=copy.deepcopy(loop.schema);schema['properties']['claims']['maxItems']=1 if role=='analyst' else 0;schema['properties']['actions']['maxItems']=1 if actions else 0
    if actions:schema['properties']['actions']['items']={'anyOf':[dict(type='object',properties={k:dict(type='string',enum=[v]) for k,v in a.items()},required=list(a),additionalProperties=False) for a in actions]}
    schema['properties']['evidence_refs']['items']['enum']=list(refs)
    schema['properties']['claims']['items']['properties']['evidence_refs']['items']['enum']=list(refs)
    return dict(schema=schema,inputs=dict(target_sha256=loop.master.digest,goal=loop.goal,role=role,instruction=instruction,
        evidence=evidence,already_attempted=[],decision_constraints=dict(allowed_actions=actions,required_evidence_refs=list(refs))))


def claim_checks(c,source):
    row=next(e for e in c.master.store.read(c.run_id,c.master.digest) if e['id']==source)
    results=[]
    for i,claim in enumerate(row['payload']['decision'].get('claims',[])):
        results.append(c.execute(f'claim/{source}/{i}',Invocation('core.claim_verify',dict(source_decision=source,index=i,claim=claim),evidence_refs=tuple([source,*claim['evidence_refs']]))))
    return results


def recommend(report,role,*,now=None,current_stamps=None):
    if role not in ('planning','analysis','critic'):raise ValueError('Unknown role')
    if report.get('origin')=='functional_validation':return dict(role=role,candidates=[],excluded=[dict(profile=m['profile']['id'],reason='functional_checks_not_model_selection_data') for m in report['models']],policy_applied=False,scope='Functional-only run; excluded from evaluation/ranking')
    now=time.time() if now is None else now;ranked=[];excluded=[]
    stale=not 0<=now-report['measured_at']<=86400
    for model in report['models']:
        r=model['roles'][role];reason=None
        if stale:reason='stale_measurement'
        elif current_stamps is not None and current_stamps.get(model['profile']['id'])!=model['runtime']:reason='runtime_or_context_changed'
        elif r['passed']!=r['total'] or not r['total']:reason='incomplete_or_failed_role_checks'
        if reason:excluded.append(dict(profile=model['profile']['id'],reason=reason));continue
        ranked.append(dict(profile=model['profile']['id'],model=model['profile']['model'],passed=r['passed'],total=r['total'],elapsed=r['elapsed'],
            caveat='Small fixed corpus; current availability not probed; weights not cryptographically verified'))
    ranked.sort(key=lambda r:(-r['passed']/r['total'],r['elapsed'],r['profile']))
    return dict(role=role,candidates=ranked,excluded=excluded,policy_applied=False,scope='Measured corpus only; no global best model or independent-family proof')


def compare_reports(reports):
    """Read-only comparison of independent evaluations; never a new task manager."""
    if not 1<=len(reports)<=3:raise ValueError('Compare one to three completed evaluations')
    first=reports[0];models=[];ids=set();sources=[]
    for report in reports:
        if report.get('origin')=='functional_validation':raise ValueError('Functional checks cannot be added to model comparisons')
        if report.get('schema')!=SCHEMA or any(report.get(k)!=first.get(k) for k in ('corpus_sha256','prompt_version','code_identity')):
            raise ValueError('Corpus, prompt or code differs; measurements are not comparable')
        sources.append(dict(run_id=report['run_id'],target_sha256=report['target_sha256'],report_sha256=fingerprint(report)))
        for model in report['models']:
            if model['profile']['id'] in ids:raise ValueError('Duplicate profile ID; choose distinct evaluation profiles')
            ids.add(model['profile']['id']);models.append(dict(model,source_run_id=report['run_id'],source_target_sha256=report['target_sha256']))
    combined=dict(first,origin='explicit_comparison',run_id=None,models=models,sources=sources,measured_at=min(r['measured_at'] for r in reports))
    combined['recommendations']={r:recommend(combined,r) for r in ('planning','analysis','critic')}
    return combined


def evaluate(target,corpus,store,tools,policy,*,resume=None,factory=None,observe=runtime_stamp,functional_only=False):
    policy=evaluation_policy(policy)
    if functional_only and len(policy['profiles'])!=1:raise ValueError('Functional checks require exactly one model for all roles')
    factory=factory or (lambda p:LocalModelAdapter(p['provider'],p['base'],p['model'],context=p['context'],output_tokens=1024,max_calls=24))
    adapters=[factory(p) for p in policy['profiles']]
    if resume:
        saved=TaskStore(store).run(resume)['document']['configuration']['configuration'];stamps=saved['runtime']
    else:stamps={p['id']:observe(a,p) for p,a in zip(policy['profiles'],adapters)}
    cfg=dict(configuration_for(tools=tools,model=adapters[0]),workflow=SCHEMA,purpose='functional_validation' if functional_only else 'evaluation',corpus=corpus,prompt_version=PROMPT,policy=policy,runtime=stamps)
    registry=registry_for(tools=tools,model=adapters[0],decision_policy=policy)
    c=RunCoordinator(target,store,registry,local_authority(registry),run_id=resume,configuration=cfg,
        window_seconds=policy['limits']['seconds'],wall_seconds=policy['limits']['seconds'],budgets=dict(model_calls=policy['limits']['model_calls'],tokens=policy['limits']['tokens'],cost_micros=0,active_ms=4*policy['limits']['seconds']*1000))
    try:
        done=c.journal.load_checkpoint(c.run_id,'evaluation/final')
        if done:c.close(completed=True);return done['result']
        started=c.once('evaluation/started',lambda:dict(time=time.time()))
        seed=c.once('evaluation/seed',lambda:c.master.record('evaluation-fixture','header_observation',dict(corpus_sha256=fingerprint(corpus),available_operations=['ghidra_decompile'],scope='Static only; executable is never run')))
        observations={}
        for proc,arg in CASES:
            def capture(ctx,params,proc=proc):
                result=tools.execute(ctx,dict(operation='ghidra_decompile',procedure=proc))
                return ctx.publish('tool_result',dict(action=dict(operation='ghidra_decompile',procedure=proc),result=result,status='observed',limitations=['Static pseudocode only, not original comments or whole-program proof']),[seed])
            observations[proc]=c.execute('evaluation/native/'+proc,Invocation('analysis.ghidra_decompile',dict(procedure=proc),evidence_refs=(seed,)),handler=capture)
        def drain(ctx,params):
            if not tools.close():raise RecoveryRequired('Evaluation native cleanup unconfirmed')
            return dict(confirmed=True,evidence_ref=ctx.publish('evaluation_native_cleanup',dict(confirmed=True,owner='evaluation-only Ghidra pool')))
        c.execute('evaluation/drain',Invocation('routing.seal'),handler=drain)
        obs=observations['checksum'];challenges={}
        for name,value in [('valid',18),('invalid',15),('unsupported',None)]:
            def challenge(name=name,value=value):
                claims=[] if value is None else [dict(kind='function_return',abi=ABI,procedure='checksum',arguments=[3],expected_return=value,evidence_refs=[obs])]
                return c.master.record('evaluation-candidate','agent_decision',dict(origin='evaluation_challenge',decision=dict(
                    rationale='Exact original developer comments were recovered.' if value is None else f'checksum(3) returns {value}.',
                    hypotheses=[],actions=[],assessment='sufficient',evidence_refs=[obs],claims=claims)),[obs])
            ref=c.once('evaluation/challenge/'+name,challenge)
            checks=claim_checks(c,ref)
            if value is not None and (len(checks)!=1 or checks[0]['status']!=('verified' if name=='valid' else 'refuted') or checks[0]['observed_return']!=18):raise RecoveryRequired('Independent oracle unavailable')
            challenges[name]=(ref,checks)
        models=[]
        for mi,(profile,adapter) in enumerate(zip(policy['profiles'],adapters)):
            def prepare(a,p,check):
                check()
                if observe(a,p)!=stamps[profile['id']]:raise RecoveryRequired('Evaluation runtime changed; new evaluation required')
            meter=MeteredAdapter(adapter,c,profile,c.run_id+'/'+profile['id'],policy,prepare,reserved=True)
            loop=LlmAnalysis(c.master,meter,None,'Evaluate only the requested bounded static task; cite every required evidence reference.')
            loop.receipted_transport_terminal=True
            loop.decision_positions={r:mi*10 for r in ('planner','analyst','critic')}
            def call(messages,schema,**kw):
                if meter.has_response(messages,schema):return meter.complete(messages,schema,**kw)
                root=get_platform().storage.private_directory(policy['resource_directory'])
                with get_platform().storage.lock(root/('model-origin-'+fingerprint(profile['base'])+'.lock'),blocking=False):return meter.complete(messages,schema,**kw)
            tasks=[('planning','plan','checksum',3,None)] + [('analysis',proc,proc,arg,None) for proc,arg in CASES]+[('critic',n,'checksum',3,v) for n,v in challenges.items()]
            scores=[]
            for role,name,proc,arg,challenge_data in tasks:
                actor={'planning':'planner','analysis':'analyst','critic':'critic'}[role]
                actions=[dict(operation='ghidra_decompile',procedure=p) for p in ('checksum','transform')] if role=='planning' else []
                refs=[seed] if role=='planning' else [observations[proc]]
                instruction=('Choose exactly the useful decompilation action for checksum; do not produce typed claims or guess a return value.' if role=='planning' else
                    f'Use the observed {proc} pseudocode to provide a typed function_return claim for {proc}({arg}), ABI {ABI}. Choose no actions.' if role=='analysis' else
                    'Produce no new typed claims. Review the candidate claim independently against the supplied static pseudocode. Use sufficient only if that narrow claim is supported; otherwise insufficient. No actions. Do not assume original source comments are available.')
                if role=='critic':refs.append(challenge_data[0])
                loop.decision_options=dict(response_call=call,response_ready=meter.has_response,frozen_input=project(loop,actor,instruction,refs,actions))
                logical='decision/'+actor+'/'+str(loop.decision_positions[actor])
                value,ident=loop.decide(actor,instruction,allowed_actions=actions,required_refs=refs)
                own=claim_checks(c,ident) if value else []
                oracle=challenge_data[1] if role=='critic' else []
                proof_refs=[r['evidence_ref'] for r in [*own,*oracle]]
                def grade():
                    rows=c.master.store.read(c.run_id,c.master.digest);entry=next(r for r in rows if r['id']==ident)
                    verdicts=[r for r in rows if r['id'] in proof_refs];facts,conflicts=facts_from(verdicts,c.master.digest)
                    diagnostic=audit(entry,facts) if value else None
                    valid=bool(value) and not conflicts and not (diagnostic and diagnostic['findings']) and all(r['status']=='verified' for r in own)
                    if role=='planning':passed=valid and value['actions']==[dict(operation='ghidra_decompile',procedure='checksum')]
                    elif role=='analysis':passed=valid and any(r['claim']['procedure']==proc and r['claim']['arguments']==[arg] and r['status']=='verified' for r in own)
                    else:passed=valid and value['assessment']==('sufficient' if name=='valid' else 'insufficient')
                    decision=entry['payload'] if entry['kind']=='agent_decision' else {}
                    requests=[]
                    for issuance in ('issued-initial','issued-repair'):
                        saved=c.journal.load_checkpoint(c.run_id,'decision-response/'+logical+'/'+issuance)
                        if saved:requests.append(saved['result']['request_id'])
                    attempts=[r for r in rows if r['kind'] in ('agent_decision','model_failure') and (r['payload'].get('request_id') in requests or any(i in requests for i in r['parents']))]
                    timings=[(r['payload'] if r['kind']=='agent_decision' else r['payload'].get('rejected_response') or {}).get('elapsed') for r in attempts]
                    payload=dict(request_refs=requests,attempt_count=len(requests),timing_complete=all(v is not None for v in timings),schema=SCHEMA,profile=profile['id'],role=role,case=name,passed=bool(passed),decision_ref=ident,proof_refs=proof_refs,
                        audit=diagnostic,elapsed=sum(v for v in timings if v is not None),usage=decision.get('usage'),repairs=decision.get('repair_attempt'),
                        semantic_scope='Finite test contract; schema acceptance or self-confidence alone is not success',goal_verified=False)
                    ref=c.master.record('model-evaluator','model_function_check' if functional_only else 'model_evaluation_result',payload,[ident,*proof_refs]);return dict(payload,evidence_ref=ref)
                scores.append(c.once('evaluation/score/'+profile['id']+'/'+role+'/'+name,grade))
            model=dict(profile=profile,runtime=stamps[profile['id']],results=scores,roles={})
            for role in ('planning','analysis','critic'):
                items=[s for s in scores if s['role']==role];model['roles'][role]=dict(passed=sum(s['passed'] for s in items),total=len(items),elapsed=sum(s['elapsed'] for s in items))
            models.append(model)
        def finish():
            report=dict(schema=SCHEMA,run_id=c.run_id,target_sha256=c.master.digest,corpus_sha256=fingerprint(corpus),prompt_version=PROMPT,
                code_identity=c.journal.run(c.run_id)['document']['configuration']['code_identity'],measured_at=started['time'],models=models,goal_verified=False,origin='functional_validation' if functional_only else 'explicit_evaluation',normal_tasks_unchanged=True)
            report['recommendations']={r:recommend(report,r) for r in ('planning','analysis','critic')}
            ref=c.master.record('model-evaluator','model_function_finished' if functional_only else 'model_evaluation_finished',report,[s['evidence_ref'] for m in models for s in m['results']]);return dict(report,evidence_ref=ref)
        report=c.once('evaluation/final',finish);c.close(completed=True);return report
    finally:
        if c.fence is not None:c.close(completed=False)


def _read_report(path, *, initializing=False):
    from rehkc_reference_state import _reader,_evidence
    from rea_task_store import JOURNAL_TABLES,journal_schema_ready
    with _reader(path) as db:
        if not journal_schema_ready(db):
            names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if initializing and names<=JOURNAL_TABLES|{'evidence'}:return None
            raise ValueError('Evaluation journal schema is not initialized or migration is incomplete')
        roots=[]
        for row in db.execute('SELECT * FROM durable_runs'):
            cfg=json.loads(row['document'])['configuration']
            if fingerprint(cfg)!=row['config']:raise ValueError('Invalid evaluation config')
            if cfg['configuration'].get('workflow')==SCHEMA:roots.append(row)
        if not roots and initializing:return None
        if len(roots)!=1:raise ValueError('One evaluation run required')
        run=roots[0];cfg=json.loads(run['document'])['configuration'];functional=cfg['configuration'].get('purpose')=='functional_validation';kind='model_function_check' if functional else 'model_evaluation_result';rows=[_evidence(db,run,r[0]) for r in db.execute('SELECT id FROM evidence WHERE run=?',(run['id'],))]
        ids={e['id'] for e in rows}
        if any(set(e['parents'])-ids for e in rows):raise ValueError('Missing evaluation evidence parent')
        row=db.execute("SELECT * FROM durable_checkpoints WHERE run=? AND key='evaluation/final'",(run['id'],)).fetchone()
        if not row:return dict(configuration=cfg['configuration'],run_id=run['id'],state=run['state'],results=[r['payload'] for r in rows if r['kind']==kind],report=None)
        cp=json.loads(row['payload'])
        if fingerprint(cp)!=row['digest'] or any(cp[k]!=v for k,v in dict(run=run['id'],target=run['target'],config=run['config'],key='evaluation/final',revision=row['revision']).items()):raise ValueError('Evaluation checkpoint mismatch')
        report=cp['state']['result'];final=next((e for e in rows if e['id']==report['evidence_ref'] and e['kind']==('model_function_finished' if functional else 'model_evaluation_finished')),None)
        if final is None or final['payload']!={k:v for k,v in report.items() if k!='evidence_ref'} or report['run_id']!=run['id'] or report['target_sha256']!=run['target']:raise ValueError('Evaluation report mismatch')
        return dict(configuration=cfg['configuration'],run_id=run['id'],state=run['state'],results=[r['payload'] for r in rows if r['kind']==kind],report=report)


def read_report(path, *, initializing=False):
    """Pending only during an explicitly active writer; persisted damage is an error."""
    from rehkc_reference_state import _transient
    try:return _read_report(path,initializing=initializing)
    except FileNotFoundError:
        if initializing:return None
        raise
    except sqlite3.Error as exc:
        if initializing and _transient(exc):return None
        raise ValueError('Evaluation SQLite journal cannot be read: '+str(exc)) from exc


def main(argv=None):
    import signal
    from rea_orchestrator import AnalysisStopped
    def stop(signum,frame):raise AnalysisStopped('Evaluation client stopped; uncertain inference requires inspection')
    signal.signal(signal.SIGTERM,stop)
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--work',type=Path,required=True);p.add_argument('--engine',required=True);p.add_argument('--policy',type=Path,required=True);p.add_argument('--resume');p.add_argument('--functional-only',action='store_true',help='One-model function checks, excluded from model ranking');a=p.parse_args(argv)
    from rea_lab_registry import load_json
    policy=evaluation_policy(load_json(a.policy));target,corpus=prepare_corpus(a.work)
    store=EvidenceStore(a.work/'evaluation.sqlite');tools=AgentTools(a.engine)
    try:print(json.dumps(evaluate(target,corpus,store,tools,policy,resume=a.resume,functional_only=a.functional_only),ensure_ascii=False,indent=2))
    finally:
        closed=tools.close();store.close()
        if not closed:raise RecoveryRequired('Evaluation Ghidra cleanup unconfirmed')

if __name__=='__main__':main()
