"""Operator-selected other-local-model trial in a NEW pinned run, not an automatic router."""
import argparse,copy,hashlib,json,os,sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_claims import ABI,collect as collect_claims
from rea_durable_analysis import registry_for,local_authority,configuration_for,static_tasks
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_narrative import collect,build
from rea_operations import Invocation
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--target',type=Path,required=True)
    p.add_argument('--archive-report',type=Path,required=True);p.add_argument('--model',required=True)
    p.add_argument('--resume');a=p.parse_args();a.work=a.work.resolve();a.work.mkdir(mode=0o700,parents=True,exist_ok=bool(a.resume))
    os.environ.update(REHKC_DATA_DIR=str(a.work/'data'),REHKC_CONFIG_DIR=str(a.work/'config'),REHKC_TOOLS_DIR=str(a.work/'tools'))
    old=json.loads(a.archive_report.read_text())
    model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234',a.model,max_calls=4,context=16384,output_tokens=1024)
    model.request_timeout=180
    registry=registry_for(model=model);store=EvidenceStore(a.work/'state.sqlite')
    goal='Rewrite the archived inconsistent explanation using independent numeric proof. Correct both prose and numeric claims; do not infer a decompiler bug.'
    config=configuration_for(model=model,goal=goal);config.update(workflow='rea.narrative-quality-trial/1',archive_sha256=hashlib.sha256(a.archive_report.read_bytes()).hexdigest())
    c=RunCoordinator(a.target,store,registry,local_authority(registry),run_id=a.resume,configuration=config,
        window_seconds=240,budgets={'model_calls':4,'tokens':262144})
    try:
        assert c.master.digest==old['target_sha256']
        c.master.run(static_tasks())
        def seed():
            ref=c.master.record('operator-test','quality_trial_source',dict(origin_run=old['run_id'],original=old['critic_assessment'],
                report_sha256=config['archive_sha256'],mode='manual/operator-selected existing other local model; no automatic quality routing claim'))
            value=copy.deepcopy(old['critic_assessment']);value['evidence_refs']=[ref];value['actions']=[]
            value['claims']=[dict(kind='function_return',abi=ABI,procedure='checksum',arguments=[3],expected_return=15,evidence_refs=[ref])]
            source=c.master.record('critic-archive','agent_decision',dict(decision=value,historical_transcription=True),[ref])
            return dict(source_decision=source,index=0,claim=value['claims'][0])
        params=c.once('quality-seed',seed)
        verdict=c.execute(f"claim/{params['source_decision']}/0",Invocation('core.claim_verify',params,
            evidence_refs=(params['source_decision'],*params['claim']['evidence_refs'])))
        loop=LlmAnalysis(c.master,model,None,goal);state=collect(loop)
        archive_audit=next(x['evidence_ref'] for x in state['audits'] if x['target_source']==params['source_decision'])
        value,ident=loop.decide('critic',
            'Rewrite the explanation. The independent machine-code return is 18 for checksum(3), so the old calculation of 15 is wrong. '
            'Use the supplied claim_verdict and narrative_audit references. Do not blame the decompiler without causal evidence. '
            'Use no actions. Provide a short correct explanation and a typed claim for this exact input; no general equivalence.',
            allowed_actions=[],required_refs=(verdict['evidence_ref'],archive_audit))
        claims=collect_claims(loop);narrative=build(loop,ident)
        report=dict(run_id=c.run_id,target_sha256=c.master.digest,origin_run=old['run_id'],
            model_identity=model.identity,trial='Operator-selected alternate local model, separate configuration-pinned run',
            status='partial' if value else 'model_decision_failed',goal_verified=False,
            raw_model=value,claim_validation=claims,narrative=narrative)
        c.once('quality-trial-result',lambda:c.master.record('operator-test','quality_trial_finished',report,[narrative['evidence_ref']]))
        report['evidence']=store.read(c.run_id,c.master.digest)
        c.close(completed=value is not None)
        (a.work/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
        print(json.dumps(dict(run_id=c.run_id,model=a.model,status=report['status'],
            final_narrative_issue=narrative['escalation']['needed'],calls=model.calls)),flush=True)
        if value is None:raise SystemExit(1)
    finally:c.close();store.close()


if __name__=='__main__':main()
