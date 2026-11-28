"""Opt-in real-model/native-engine probe; compiles but never executes a known fixture."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--package',type=Path,required=True,help='Read-only installed runtime/tool environment')
    p.add_argument('--work',type=Path,required=True,help='New directory; existing paths refused')
    p.add_argument('--provider',choices=['ollama','lmstudio'],required=True)
    p.add_argument('--base',required=True);p.add_argument('--model',required=True)
    p.add_argument('--stripped',action='store_true')
    p.add_argument('--timeout',type=float,default=1800)
    a=p.parse_args()
    a.work.mkdir(parents=True,exist_ok=False,mode=0o700)
    os.environ['REHKC_DATA_DIR']=str(a.work/'isolated-data')
    sys.path.insert(0,str(a.package/'app'))
    import rehkc_boot
    rehkc_boot.tool_environment()
    sys.path.insert(0,str(ROOT/'app'))
    from rea_model_adapter import LocalModelAdapter
    from rea_agent_tools import AgentTools
    from rea_orchestrator import EvidenceStore,MasterOrchestrator
    from rea_llm_orchestration import LlmAnalysis
    fixture=ROOT/'tests/fixtures/orchestration_sample.c'
    target=a.work/'known-source.elf'
    subprocess.run(['cc','-g','-O0','-no-pie','-o',str(target),str(fixture)],check=True)
    if a.stripped:subprocess.run(['strip','--strip-all',str(target)],check=True)
    before=hashlib.sha256(target.read_bytes()).hexdigest()
    store=EvidenceStore(a.work/'evidence.sqlite');tools=AgentTools(str(a.package/'app/rea-engine'))
    try:
        model=LocalModelAdapter(a.provider,a.base,a.model,output_tokens=1024)
        master=MasterOrchestrator(target,store,timeout=a.timeout)
        goal=('Recover the function transform. First request ghidra_decompile and radare_disassemble '
              'with the exact procedure string transform. Evaluate actual results. If that fails, '
              'use evidence to propose a different useful static analysis. Do not invent addresses or claim equivalence.')
        report=LlmAnalysis(master,model,tools,goal).run()
        report['native_cleanup_confirmed']=tools.close()
        report['target_unchanged']=before==hashlib.sha256(target.read_bytes()).hexdigest()
        report['source_sha256']=hashlib.sha256(fixture.read_bytes()).hexdigest()
        report['stripped']=a.stripped
        (a.work/'report.json').write_text(json.dumps(report,indent=2))
        events=report['evidence']
        decisions=[e for e in events if e['kind']=='agent_decision']
        failures=[e for e in events if e['kind']=='tool_failure']
        changes=[e for e in events if e['kind']=='strategy_change' and e['payload'].get('source')=='llm_replanning']
        descendants = {e['id']:set(e['parents']) for e in events}
        def reaches(ident, ancestor):
            return ident == ancestor or any(reaches(p, ancestor) for p in descendants.get(ident, ()))
        causal_changes = [e['id'] for e in changes if any(reaches(e['id'], f['id']) for f in failures)]
        proof={'causal_failure_to_replan_links':causal_changes, 'roles':sorted({e['agent'] for e in decisions}), 'decisions':len(decisions),
               'actual_tool_failures':[e['id'] for e in failures],
               'llm_strategy_changes':[e['id'] for e in changes],
               'new_tool_results_after_failure':[e['id'] for e in events if e['kind']=='tool_result'
                    and failures and e['id']>failures[0]['id']],
               'native_cleanup_confirmed':report['native_cleanup_confirmed'],
               'target_unchanged':report['target_unchanged']}
        (a.work/'proof.json').write_text(json.dumps(proof,indent=2))
        print(json.dumps(proof,indent=2))
        assert {'planner','analyst','critic'}<=set(proof['roles']), 'Real three-role loop not established'
        assert proof['target_unchanged'] and proof['native_cleanup_confirmed']
        if a.stripped:
            assert failures and changes and proof['new_tool_results_after_failure'] and causal_changes, 'LLM recovery not established'
            assert any(a['operation'] not in ('headers','strings') for e in changes for a in e['payload']['scheduled']), 'Only bootstrap work repeated'
    finally:tools.close();store.close()


if __name__=='__main__':main()
