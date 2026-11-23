"""Subprocess fixture: real journal/ELF decoder, scripted inference/native tool.

Only this disposable process is killed. No LM Studio/Ghidra server is used.
"""
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from test_task_contract import Tools,response
from test_claim_validation import claim
from rea_analysis import StaticAnalysis,digest_file
from rea_claims import collect
from rea_durable_analysis import registry_for,local_authority
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_contract import TaskContract
from rea_task_store import RecoveryRequired


def append(path,text):
    with path.open('a') as f:f.write(text+'\n')


def run(work,run_id,gate):
    def wait(label):
        (work/'ready').write_text(label)
        while True:time.sleep(.02)
    class ObservedTools(Tools):
        def execute(self,ctx,action):
            append(work/'native-dispatch',json.dumps(action,sort_keys=True))
            if gate=='native-pending':wait('native-pending')
            return super().execute(ctx,action)
    tools=ObservedTools();model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture',context=16384)
    contract=TaskContract.create(digest_file(work/'known.elf'),[dict(procedure='checksum',arguments=[3])],'ghidra')
    registry=registry_for(tools,model);store=EvidenceStore(work/'state.sqlite')
    c=RunCoordinator(work/'known.elf',store,registry,local_authority(registry),run_id=run_id,
        configuration=dict(task_contract=contract.document,model=model.identity),window_seconds=25,
        budgets=dict(model_calls=10,tokens=2000000))
    (work/'run-id').write_text(c.run_id)
    loop=LlmAnalysis(c.master,model,tools,'Observe requested checksum only')
    ref=c.once('seed',lambda:c.master.record('headers','header_observation',{}))
    old_once=c.once
    def once(key,callback,**kw):
        result=old_once(key,callback,**kw)
        if gate=='repaired' and key.endswith('/outcome-1'):wait('repaired')
        return result
    c.once=once
    def complete(messages,schema,**kw):
        inp=json.loads(messages[-1]['content']);repair='decision_repair' in inp
        append(work/'model-dispatch','repair' if repair else 'initial')
        if gate=='repair-pending' and repair:wait('repair-pending')
        return response(ref,actions=[dict(operation='ghidra_decompile',procedure='checksum')],
            claims=[claim('checksum',3 if repair else 1,18 if repair else 10,refs=[ref])])
    original=StaticAnalysis.command
    def decode(self,*args,**kw):
        if kw.get('operation')=='Independent claim disassembly':append(work/'decoder-dispatch','decode')
        return original(self,*args,**kw)
    status='completed'
    try:
        with patch.object(model,'complete',side_effect=complete),patch.object(StaticAnalysis,'command',decode):
            value,ident=loop.decide('analyst','Observe pinned function/input')
            if value:
                c.master.run([loop.tool_task(value['actions'][0],ident,0)])
                collect(loop);coverage=loop.contract_coverage('done')
                assert coverage['satisfied']
                if gate=='native-done':wait('native-done')
            else:status='insufficient'
    except RecoveryRequired:status='paused'
    c.close(completed=status in ('completed','insufficient'));store.close()
    (work/'result.json').write_text(json.dumps(dict(run_id=c.run_id,status=status)))


if __name__=='__main__':run(Path(sys.argv[1]),None if sys.argv[2]=='-' else sys.argv[2],sys.argv[3])
