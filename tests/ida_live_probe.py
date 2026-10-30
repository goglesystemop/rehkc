"""Opt-in real IDA + local LLM probe. Reads an operator-provided binary, never executes it.

Network/model failures are recorded here separately from unit regressions.
No VM, tunnel, model server, installed package or user setting is configured by this script.
"""
import argparse
import hashlib
import json
import os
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
    store=EvidenceStore(a.work/'evidence.sqlite')
    report={'target_sha256':digest,'target_executed':False,'live_status':'incomplete'}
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
        report.update(LlmAnalysis(master,model,tools,goal).run())
        report['proof']=evidence_proof(report,direct,digest==hashlib.sha256(a.target.read_bytes()).hexdigest())
        report['live_status']='passed' if proof_passed(report['proof']) else 'partial'
        print(json.dumps(report['proof'],indent=2),flush=True)
    except Exception as exc:
        report['live_error']=type(exc).__name__+': '+str(exc)[:3000]
        print(report['live_error'],flush=True)
    finally:
        try:report['native_cleanup_confirmed']=tools.close()
        except Exception as exc:report['cleanup_error']=str(exc)[:1000]
        store.close()
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
    return 0 if report['live_status']=='passed' else 2


if __name__=='__main__':raise SystemExit(main())
