"""Opt-in real IDA + local LLM probe. Reads an operator-provided binary, never executes it.

Network/model failures are recorded here separately from unit regressions.
No VM, tunnel, model server, installed package or user setting is configured by this script.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def evidence_proof(report, direct, target_unchanged):
    decisions=[e for e in report['evidence'] if e['kind']=='agent_decision']
    ida_results=[e for e in report['evidence'] if e['kind']=='tool_result' and e['payload']['action']['operation'].startswith('ida_')]
    ids={e['id'] for e in ida_results}
    critiques=[e for e in decisions if e['agent']=='critic' and ids.intersection(e['payload']['decision']['evidence_refs'])]
    # Transport identity is an object for the real adapter, not necessarily a string.
    transports={json.dumps(e['payload']['transport'],sort_keys=True) for e in decisions}
    return {'real_model_roles':sorted({e['agent'] for e in decisions}),
        'actual_models':sorted({e['payload']['model'] for e in decisions}),
        'actual_transports':[json.loads(v) for v in sorted(transports)],
        'ida_tool_result_ids':sorted(ids),'critic_directly_cites_ida_tool_result':bool(critiques),
        'direct_live_operations':list(direct),'decisions':len(decisions),
        'target_unchanged':target_unchanged}


def proof_passed(proof):
    return bool(proof['ida_tool_result_ids'] and proof['critic_directly_cites_ida_tool_result'] and
        {'planner','analyst','critic'}<=set(proof['real_model_roles']) and proof['target_unchanged'])


def xref_replanning_proof(report):
    """Verify actual decision/result citations, not just controller success telemetry."""
    from rea_llm_orchestration import action_key
    rows=report['evidence'];byid={e['id']:e for e in rows};chains=[]
    decisions=[e for e in rows if e['kind']=='agent_decision']
    def grounded_key(action,before,instance):
        key=action_key(action);value=key[1]
        if key[0]!='ida_xrefs' or not isinstance(value,str) or re.fullmatch('0x[0-9a-fA-F]+',value):return key
        if not instance:return key[0],None
        # Only earlier structured observations from the SAME target/DB can establish an
        # alias. A future xref response cannot retroactively ground an invented symbol.
        addresses={hex(int(data['address'],16)) for row in rows
            if row['id']<before and row['kind']=='static_provider_observation'
            for payload in (row['payload'],) if payload.get('engine')=='ida'
            and payload.get('provenance',{}).get('target_sha256')==report['target_sha256']
            and payload.get('database',{}).get('instance_id')==instance
            for data in (payload.get('result',{}),) if isinstance(data,dict) and data.get('name')==value
            and isinstance(data.get('address'),str) and re.fullmatch('0x[0-9a-fA-F]+',data['address'])}
        return key[0],next(iter(addresses)) if len(addresses)==1 else None
    def chooses(e,key,instance):return key[1] is not None and any(grounded_key(a,e['id'],instance)==key for a in e['payload']['decision']['actions'])
    def cites(e,ident):return ident in e['payload']['decision']['evidence_refs'] and ident in e['parents']
    for x in rows:
        if x['kind']!='tool_result' or x['payload']['action']['operation']!='ida_xrefs':continue
        result=x['payload']['result'];data=result.get('result',{});instance=result.get('database',{}).get('instance_id')
        key=grounded_key(x['payload']['action'],x['id'],instance)
        if key[1]!=data.get('address'):continue
        provider=byid.get(result.get('evidence_ref'));provenance=result.get('provenance',{})
        if (result.get('engine')!='ida' or provenance.get('target_sha256')!=report['target_sha256']
                or not provider or provider['kind']!='static_provider_observation' or provider['id'] not in x['parents']
                or provider['payload'].get('provenance')!=provenance
                or not isinstance(data.get('incoming'),list) or not isinstance(data.get('outgoing'),list)):
            continue
        for critic in decisions:
            if critic['agent']!='critic' or critic['id']>=x['id'] or critic['payload']['decision']['assessment']!='insufficient' or not chooses(critic,key,instance):continue
            for planner in decisions:
                if planner['agent']!='planner' or not critic['id']<planner['id']<x['id'] or not cites(planner,critic['id']) or not chooses(planner,key,instance):continue
                for analyst in decisions:
                    if (analyst['agent']!='analyst' or not planner['id']<analyst['id']<x['id']
                            or not chooses(analyst,key,instance) or not cites(analyst,planner['id']) or not cites(analyst,critic['id'])
                            or analyst['id'] not in x['parents'] or analyst['id'] not in provider['parents']):continue
                    for final in decisions:
                        if final['agent']=='critic' and final['id']>x['id'] and cites(final,x['id']):
                            comparisons=[e['id'] for e in rows if e['kind']=='static_engine_comparison' and
                                any(pair['left']['address']==data.get('address') and
                                    pair['right']['address']==data.get('address') and
                                    {pair['left']['engine'],pair['right']['engine']}=={'ida','ghidra'}
                                    for pair in e['payload']['pairs'])]
                            chains.append({'critic_proposal':critic['id'],'planner':planner['id'],'analyst':analyst['id'],
                                'provider_observation':provider['id'],'xref_result':x['id'],'final_critic':final['id'],
                                'assessment':final['payload']['decision']['assessment'],
                                'incoming_count':len(data['incoming']),'outgoing_count':len(data['outgoing']),
                                'scope':data.get('scope'),'truncated':data.get('truncated'),
                                'same_function_comparison_refs':comparisons})
    ghidra=[e['id'] for e in rows if e['kind']=='tool_result' and e['payload']['result'].get('engine')=='ghidra']
    comparisons=[e['id'] for e in rows if e['kind']=='static_engine_comparison' and e['payload']['pairs']]
    return {'causal_xref_chains':chains,'ghidra_result_refs':ghidra,'comparison_refs':comparisons,
            'passed':bool(any(c['same_function_comparison_refs'] for c in chains) and ghidra)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target',type=Path,required=True)
    p.add_argument('--database',required=True,help='Explicit approved path on the IDA server')
    p.add_argument('--endpoint',default='http://127.0.0.1:18737/mcp')
    p.add_argument('--procedure',required=True,help='Address/symbol previously observed in IDA')
    p.add_argument('--package',type=Path,required=True,help='Read-only runtime/tool environment')
    p.add_argument('--work',type=Path,required=True,help='New directory; existing paths refused')
    p.add_argument('--provider',choices=['ollama','lmstudio'],default='lmstudio')
    p.add_argument('--base',default='http://127.0.0.1:1234');p.add_argument('--model',required=True)
    p.add_argument('--timeout',type=float,default=1800)
    p.add_argument('--state',type=Path,help='Append a NEW run to an existing private SQLite store; preserve historical rows')
    p.add_argument('--require-xref-replanning',action='store_true',help='Require a real Critic -> Planner -> Analyst -> IDA xref -> Critic chain')
    a=p.parse_args()
    a.work.mkdir(parents=True,exist_ok=False,mode=0o700)
    sys.dont_write_bytecode=True  # Installed package is an input, never a bytecode output directory.
    os.environ['REHKC_DATA_DIR']=str(a.work/'isolated-data')
    sys.path.insert(0,str(a.package/'app'))
    import rehkc_boot
    rehkc_boot.tool_environment()
    sys.path.insert(0,str(ROOT/'app'))
    from rea_ida import IdaProvider
    from rea_agent_tools import AgentTools
    from rea_model_adapter import LocalModelAdapter
    from rea_orchestrator import MasterOrchestrator,EvidenceStore
    from rea_llm_orchestration import LlmAnalysis
    digest=hashlib.sha256(a.target.read_bytes()).hexdigest()
    ida=IdaProvider(a.endpoint,{digest:a.database},a.work/'ida-state')
    tools=AgentTools(str(a.package/'app/rea-engine'),ida_provider=ida)
    state=a.state or a.work/'evidence.sqlite'
    if state.exists() and os.path.samefile(a.target,state):raise ValueError('Target/state collision')
    store=EvidenceStore(state)
    historical=list(store.db.execute('SELECT * FROM evidence ORDER BY id'))
    report={'target_sha256':digest,'target_executed':False,'live_status':'incomplete','state':str(state.resolve())}
    try:
        direct={}
        for op in ('ida_functions','ida_disassemble','ida_pseudocode','ida_xrefs'):
            direct[op]=ida.query(digest,op,'' if op=='ida_functions' else a.procedure)
            (a.work/'direct.json').write_text(json.dumps(direct,indent=2))
            print('live',op,'passed',flush=True)
        model=LocalModelAdapter(a.provider,a.base,a.model,output_tokens=1024,context=16384)
        master=MasterOrchestrator(a.target,store,timeout=a.timeout)
        goal=(f'Inspect the previously observed Notepad function at {a.procedure}. '
              'Obtain official IDA pseudocode and independent Ghidra pseudocode for that same address. '
              'Compare their observations, then request IDA xrefs if necessary. '
              'Use the shared evidence to explain limitations. Do not execute the target or claim functional equivalence.')
        if a.require_xref_replanning:
            goal += (' First obtain both decompiler observations, then have Critic assess the missing cross-reference evidence. '
                'The previous scoped review requested entry xrefs to clarify the WinMain/FUN naming discrepancy. '
                'Replan from actual Critic recommendations, acquire entry xrefs, and have Critic re-evaluate them. '
                'Entry xrefs alone cannot establish all calls inside the function.')
        report.update(LlmAnalysis(master,model,tools,goal).run())
        report['proof']=evidence_proof(report,direct,digest==hashlib.sha256(a.target.read_bytes()).hexdigest())
        report['live_status']='passed' if proof_passed(report['proof']) else 'partial'
        if a.require_xref_replanning:
            report['xref_replanning_proof']=xref_replanning_proof(report)
            if not report['xref_replanning_proof']['passed']:report['live_status']='partial'
        print(json.dumps(report['proof'],indent=2),flush=True)
    except Exception as exc:
        report['live_error']=type(exc).__name__+': '+str(exc)[:3000]
        print(report['live_error'],flush=True)
    finally:
        try:report['native_cleanup_confirmed']=tools.close()
        except Exception as exc:report['cleanup_error']=str(exc)[:1000]
        after=list(store.db.execute('SELECT * FROM evidence ORDER BY id'))
        report['historical_evidence_unchanged']=after[:len(historical)]==historical
        if not report['historical_evidence_unchanged'] or report.get('native_cleanup_confirmed') is not True:
            report['live_status']='partial'
        store.close()
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
    return 0 if report['live_status']=='passed' else 2


if __name__=='__main__':raise SystemExit(main())
