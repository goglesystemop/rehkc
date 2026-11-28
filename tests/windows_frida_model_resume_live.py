"""Controlled cut of one real Planning/Analysis/Critic run, via the normal CLI."""
import argparse
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_lab_client import LabTools
from rea_llm_orchestration import main as run_agents
from windows_ida_client_live import save

GOAL=('Observe the approved Windows fixture with frida_attach_trace. Compare the three ordered '
      'argument/return tuples with the fixture baseline and verify detach reason and exit code. '
      'Critic should cite both baseline and tool result, and keep its rationale below 300 characters.')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target',type=Path,required=True)
    p.add_argument('--client',type=Path,required=True)
    p.add_argument('--work',type=Path,required=True)
    p.add_argument('--base',required=True)
    p.add_argument('--model',required=True)
    p.add_argument('--provider',choices=('ollama','lmstudio'),default='lmstudio')
    p.add_argument('--engine',help='Use the W3-D hybrid fixture')
    action=p.add_mutually_exclusive_group(required=True)
    action.add_argument('--cut',action='store_true')
    action.add_argument('--resume')
    a=p.parse_args()
    real_call=LabTools._call
    def instrumented_call(client,method,**parameters):
        if method!='submit' or parameters['document']['operation']!='analysis.frida_attach_trace':
            return real_call(client,method,**parameters)
        if not a.cut:
            raise AssertionError('Resume attempted to resubmit Frida instead of using durable receipt')
        doc=parameters['document']
        assert doc['operation']=='analysis.frida_attach_trace' and doc['parameters']=={}
        save(a.work/'intent.json',dict(document=doc,holder=client.bound['holder']))
        end=time.monotonic()+30
        while not (a.work/'armed').exists():
            if time.monotonic()>end:
                raise TimeoutError('Own test cut was not armed')
            time.sleep(.05)
        real_call(client,method,**parameters)
        save(a.work/'submitted.json',doc)
        while True:
            time.sleep(.1)

    goal=('Assess whether the exported function has enough evidence for a bounded behavior hypothesis. '
          'Choose useful analyses, cite evidence, and ask for another approach when a single source is insufficient. '
          'Keep each rationale under 250 characters.') if a.engine else GOAL
    args=[str(a.target),'--state',str(a.work/'evidence.sqlite'),'--lab-config',str(a.client),
          '--goal',goal,'--provider',a.provider,'--base',a.base,'--model',a.model,
          '--context','16384','--output-tokens','768' if a.provider=='ollama' else '1024',
          '--timeout','850' if a.provider=='ollama' else '600','--durable']
    if a.engine:
        args+=['--hybrid-fixture','--engine',a.engine]
    if a.resume:
        args+=['--resume',a.resume]
    out=StringIO()
    with patch.object(LabTools,'_call',instrumented_call), redirect_stdout(out):
        run_agents(args)
    raw=json.loads(out.getvalue())
    assert a.resume==raw['run_id'] and raw['durable_state']=='completed'
    doc=json.loads((a.work/'intent.json').read_text())['document']
    events=raw['evidence']
    receipt,=[e for e in events if e['kind']=='lab_completion_receipt'
              and e['payload']['receipt']['operation']=='analysis.frida_attach_trace']
    observation,=[e for e in events if e['kind']=='frida_trace_observation']
    result,=[e for e in events if e['kind']=='tool_result'
             and e['payload']['action']['operation']=='frida_attach_trace']
    assert receipt['id'] in observation['parents'] and observation['id'] in result['parents']
    assert doc['operation_id']==receipt['payload']['receipt']['operation_id']
    if a.engine:
        assert raw['semantic']['status']=='tested_equivalent'
        assert raw['critic_assessment'] and raw['semantic']['validation_ref'] in raw['critic_assessment']['evidence_refs']
    else:
        assert raw['critic_assessment'] and result['id'] in raw['critic_assessment']['evidence_refs']
    save(a.work/'agent-resume-report.json',raw)
    save(a.work/'resume-report.json',dict(status='passed',run_id=a.resume,document=doc,evidence=events,
        receipt_id=receipt['id'],provider_id=observation['id'],tool_result_id=result['id']))
    print(json.dumps(dict(status='passed',run_id=a.resume,critic=raw['critic_assessment']['assessment'])))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
