"""Opt-in REAL model worker; native adapter ownership lives in the test supervisor.

The IPC proxy never fabricates results: all tool observations come from AgentTools
in the supervisor. Killing this process cannot close a native stdio session.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.dont_write_bytecode=True


def read_message(stream):
    raw=stream.readline(8*1024**2+1)
    if not raw.endswith(b'\n') or len(raw)>8*1024**2:raise ValueError('IPC response bound exceeded')
    return json.loads(raw)


class ProxyTools:
    def __init__(self,config):
        from rea_ida import IdaProvider
        self.engine=config['engine'];self.sandbox=None;self.config=config
        self.ida=IdaProvider(config['endpoint'],{config['target_sha256']:config['database']},config['ida_state'])

    def execute(self,ctx,action):
        from rea_agent_tools import validate_action
        validate_action(action);ctx.check()
        request=dict(action=action,agent=ctx.agent,identity=ctx.operation_identity,
            decision_evidence=getattr(ctx,'decision_evidence',None),remaining=max(.1,ctx.master.deadline-time.monotonic()))
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
            connection.settimeout(request['remaining']);connection.connect(self.config['socket'])
            connection.sendall(json.dumps(request).encode()+b'\n')
            with connection.makefile('rb') as stream:response=read_message(stream)
        ctx.check()
        if not response['ok']:raise RuntimeError(response['error'])
        result=response['result']
        refs={}
        for event in response['events']:
            refs[event['id']]=ctx.publish(event['kind'],event['payload'],event['parents'])
        if isinstance(result,dict) and 'evidence_ref' in result:
            result['evidence_ref']=refs[result['evidence_ref']]
        return result


def main():
    p=argparse.ArgumentParser();p.add_argument('--config',type=Path,required=True)
    p.add_argument('--work',type=Path,required=True);p.add_argument('--resume');p.add_argument('--cut',choices=['after-tools','inflight-ida'])
    a=p.parse_args();config=json.loads(a.config.read_text())
    os.environ['REHKC_DATA_DIR']=config['isolated_data']
    sys.path.insert(0,str(Path(config['package'])/'app'))
    import rehkc_boot
    rehkc_boot.tool_environment()
    sys.path.insert(0,str(ROOT/'app'))
    from rea_orchestrator import EvidenceStore
    from rea_model_adapter import LocalModelAdapter
    from rea_durable_analysis import registry_for,local_authority,configuration_for
    from rea_run_coordinator import RunCoordinator
    from rea_llm_orchestration import LlmAnalysis
    tools=ProxyTools(config)
    model=LocalModelAdapter('lmstudio',config['model_base'],config['model'],output_tokens=1024,context=16384)
    store=EvidenceStore(a.work/'evidence.sqlite');registry=registry_for(tools,model)
    pinned=configuration_for(tools,model,config['goal']);pinned['supervisor_socket']=config['socket']
    pinned['worker_source_sha256']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    coordinator=None
    try:
        coordinator=RunCoordinator(config['target'],store,registry,local_authority(registry),run_id=a.resume,
            configuration=pinned,window_seconds=1800,budgets={'tokens':1048576,'active_ms':14400000,'model_calls':20})
        (a.work/'run-id').write_text(coordinator.run_id)
        if a.cut=='after-tools' and not a.resume:
            native=coordinator.master.run
            def run(tasks):
                tasks=tuple(tasks);result=native(tasks)
                if any(t.name.startswith('analysis-tool-') for t in tasks):
                    observed=store.read(coordinator.run_id,coordinator.master.digest,'tool_result')
                    engines={e['payload']['result'].get('engine') for e in observed}
                    if {'ida','ghidra'} <= engines:
                        (a.work/'ready').write_text(json.dumps(dict(point='native-receipts-before-review',run=coordinator.run_id,
                            tool_refs=[e['id'] for e in observed])))
                        while True:time.sleep(.1)
                return result
            coordinator.master.run=run
        report=LlmAnalysis(coordinator.master,model,tools,config['goal']).run()
        coordinator.close(completed=report['status'] not in ('paused','aborted'),reason=report.get('reason') or 'Live workflow completed')
        report['durable_state']=coordinator.journal.run(coordinator.run_id)['state']
        (a.work/('resume-report.json' if a.resume else 'report.json')).write_text(json.dumps(report,indent=2))
        print(json.dumps(dict(run_id=coordinator.run_id,status=report['status'],durable_state=report['durable_state'],
                             critic_assessment=report.get('critic_assessment'),reason=report.get('reason'))),flush=True)
    finally:
        if coordinator is not None:coordinator.close()
        store.close()


if __name__=='__main__':main()
