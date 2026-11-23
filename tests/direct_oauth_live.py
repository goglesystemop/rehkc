"""Explicit opt-in ONE harmless direct OAuth decision, then offline receipt replay.

Not a tournament or model benchmark. Never run by test discovery. Credentials
stay in the selected existing AnkaRe store, never in evidence or argv values.
"""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import sys
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_cloud_adapter import ChatGPTModelAdapter,CloudConsent
from rea_chatgpt import ChatGPTStore
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_orchestrator import EvidenceStore
from rea_quality_routing import MeteredAdapter,register_routing_operations,prepare_local
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--work',type=Path,required=True);p.add_argument('--auth-directory',type=Path,required=True)
    p.add_argument('--accept-one-call',action='store_true');p.add_argument('--resume',action='store_true')
    a=p.parse_args();root=a.work.resolve()
    preflight=json.loads((root/'oauth-preflight.json').read_text())
    if preflight['status']!='account_catalog_verified':raise ValueError('Account catalogue was not verified')
    model='gpt-6.1-sol'
    if model not in {m['slug'] for m in preflight['models']}:raise ValueError('Acceptance model not in actual selected-account catalogue')
    runfile=root/'live-run-id'
    if not a.resume and (not a.accept_one_call or runfile.exists()):raise ValueError('Explicit single-call acceptance required; use --resume for existing run')
    target=root/'known-transport-fixture.txt'
    if not target.exists():target.write_text('Owned harmless transport fixture. No executable is run. No binary equivalence evidence.\n')
    digest=hashlib.sha256(target.read_bytes()).hexdigest()
    contract=TaskContract.create(digest,[dict(procedure='checksum',arguments=[3])],'ghidra',('radare2',))
    adapter=ChatGPTModelAdapter(model,CloudConsent(digest,True,False,True),
        store=ChatGPTStore(a.auth_directory),account_id=preflight['binding']['account_id'],max_calls=1,context=16384)
    if adapter.account_binding!=preflight['binding']:raise ValueError('Account registration changed since preflight')
    registry=registry_for(model=adapter);register_routing_operations(registry)
    store=EvidenceStore(root/'live.sqlite')
    c=RunCoordinator(target,store,registry,local_authority(registry),run_id=runfile.read_text() if a.resume else None,
        configuration=dict(model=adapter.identity,task_contract=contract.document,purpose='single-direct-oauth-acceptance'),
        window_seconds=180,budgets=dict(model_calls=1,tokens=1048576))
    runfile.write_text(c.run_id)
    meter=MeteredAdapter(adapter,c,dict(id='chosen-chatgpt-account',provider='chatgpt',cost_per_call_micros=0),
        c.run_id+'/critic',{},prepare_local,reserved=True)
    actual_request=http.client.HTTPSConnection.request
    def observe(connection,method,url,*args,**kwargs):
        if connection.host=='api.openai.com' and method=='POST' and url=='/v1/responses':
            prior=(root/'inference-posts.jsonl').read_text().splitlines() if (root/'inference-posts.jsonl').exists() else []
            if prior:raise RuntimeError('Second acceptance inference dispatch forbidden')
            # Owned acceptance body only; never retain Authorization headers.
            body=args[0] if args else kwargs.get('body')
            (root/'wire-request.json').write_text(json.dumps(json.loads(body),ensure_ascii=False,indent=2))
            with (root/'inference-posts.jsonl').open('a') as f:
                f.write(json.dumps(dict(method=method,path=url,run_id=c.run_id))+'\n')
        return actual_request(connection,method,url,*args,**kwargs)
    result=dict(run_id=c.run_id,model=model,goal_verified=False,native_dispatch=0)
    completed=False
    try:
        loop=LlmAnalysis(c.master,meter,None,'Transport acceptance only: inspect the supplied scope, do not claim binary behavior.')
        with patch.object(http.client.HTTPSConnection,'request',observe):
            value,decision_id=loop.decide('critic',
                'This is one harmless connection test. No executable was analyzed and evidence excerpts are withheld. '
                'Return assessment insufficient, actions [], claims [], cite the supplied task_contract evidence ID. '
                'State that Ghidra/function behavior evidence is missing; do not invent numeric results.',allowed_actions=[],required_refs=(loop.contract_ref,))
        completed=value is not None
        result.update(status='passed' if completed else 'rejected_decision',decision=value,decision_id=decision_id,
            schema_valid=completed,consumed=c.journal.run(c.run_id)['consumed'],
            tasks={k:dict(state=v['state'],attempts=v['attempts']) for k,v in c.journal.tasks(c.run_id).items()})
    except Exception as exc:
        result.update(status='blocked_or_failed',error_type=type(exc).__name__,reason=str(exc)[:600])
    finally:
        c.close(completed=completed)
        rows=store.read(c.run_id,digest)
        result.update(evidence_ids=[e['id'] for e in rows],evidence_sha256=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest(),
            provenance=[e['payload'] for e in rows if e['kind']=='routing_inference_receipt'],
            provider_events=[e['payload'] for e in rows if e['kind'] in ('model_provider_event','model_provider_stop')],
            run_state=c.journal.run(c.run_id)['state'],sqlite_integrity=store.db.execute('PRAGMA integrity_check').fetchone()[0])
        suffix='resume-'+str(len(list(root.glob('live-resume-*.json')))+1) if a.resume else 'first'
        (root/('live-'+suffix+'.json')).write_text(json.dumps(result,ensure_ascii=False,indent=2))
        store.close()
    print(json.dumps(result,ensure_ascii=False,indent=2))


if __name__=='__main__':main()
