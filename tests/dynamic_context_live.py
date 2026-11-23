"""Explicit ONE real Ghidra + ONE local Responses decision. No fallback/repair.

Acceptance driver only; same coordinator, input checkpoint, meter and validators.
Offline completed replay executes the cached logical decision, not a new one.
"""
import argparse,copy,hashlib,http.client,json,os,sys,time
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]


def append(root,name,value):
    with (root/name).open('a') as f:f.write(json.dumps(value,ensure_ascii=False)+'\n')


def configure(root,pin):
    os.environ.update(REHKC_CONFIG_DIR=str(root/'config'),REHKC_DATA_DIR=str(root/'data'),
        REHKC_TOOLS_DIR=str(root/'tools'),XDG_CACHE_HOME=str(root/'cache'),GHIDRA_INSTALL_DIR=pin['ghidra'],JAVA_HOME=pin['jdk'],
        REA_BIN_PATH=pin['engine'])


def guard_post(root,path):
    if path!='/v1/responses':raise RuntimeError('Only local Responses inference is authorized')
    log=root/'http-posts.jsonl'
    if log.exists() and log.read_text().strip():raise RuntimeError('ONE inference already issued; no resend')


def validate_flags(durable,dynamic):
    if not durable or not dynamic:raise ValueError('Both explicit --durable --dynamic-context flags required')


def snapshot(c):
    from sdk_combined_live import snapshot as snap
    return snap(c.master.store,c.journal,c.run_id)


def run(root,replay=False):
    from rea_context import POLICY
    from rea_operations import fingerprint
    from rea_local_responses import LocalResponsesAdapter
    from rea_agent_tools import AgentTools
    from rea_durable_analysis import registry_for,local_authority,configuration_for
    from rea_quality_routing import MeteredAdapter,register_routing_operations
    from rea_llm_orchestration import LlmAnalysis
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_task_contract import TaskContract
    from rea_task_store import RecoveryRequired
    root=Path(root).resolve();pin=json.loads((root/'case.json').read_text());configure(root,pin)
    if pin['limits']!=dict(ghidra=1,local=1,cloud=0,seconds=240,output=4096,retry=0,repair=0,fallback=0):raise ValueError('Acceptance limits changed')
    target=Path(pin['target'])
    if hashlib.sha256(target.read_bytes()).hexdigest()!=pin['digest']:raise RecoveryRequired('Target bytes changed')
    if not replay:
        with (root/'started').open('x') as f:f.write(fingerprint(pin))
    model=LocalResponsesAdapter(pin['profile'],pin['server'],max_calls=1,output_tokens=4096)
    model.request_timeout=240
    contract=TaskContract.create(pin['digest'],[dict(procedure='transform',arguments=[4])],'ghidra')
    tools=AgentTools(pin['engine']);reg=registry_for(tools,model);register_routing_operations(reg)
    cfg=dict(configuration_for(tools,model,pin['goal'],task_contract=contract.document),workflow='ankare.dynamic-context-live/1',
        context_policy=POLICY,acceptance=pin,cli_opt_in=dict(durable=True,dynamic_context=True))
    store=EvidenceStore(root/'state.sqlite');c=RunCoordinator(target,store,reg,local_authority(reg),
        configuration=cfg,run_id=(root/'run-id').read_text() if replay else None,window_seconds=480,
        budgets=dict(model_calls=1,tokens=65536,attempts=8))
    (root/'run-id').write_text(c.run_id);loop=LlmAnalysis(c.master,model,tools,pin['goal'],task_contract=contract.document)
    def prepare(adapter,profile,check):
        check()
        if replay:raise AssertionError('Offline replay attempted prepare/catalogue')
        from rea_role_policy import local_catalog
        if not any(r['profile']==pin['profile'] for r in local_catalog(pin['profile']['base'])):
            raise RecoveryRequired('Loaded model/profile changed; no inference')
        for path,digest in pin['server']['artifacts'].items():
            if hashlib.sha256(Path(path).read_bytes()).hexdigest()!=digest:raise RecoveryRequired('LM Studio runtime changed')
    meter=MeteredAdapter(model,c,dict(id='analyst',provider='lmstudio',cost_per_call_micros=0),c.run_id+'/context-live',{},prepare,reserved=True)
    loop.decision_options=dict(response_call=meter.complete,response_ready=meter.has_response,repair_admit=lambda:False)
    old_request=http.client.HTTPConnection.request;old_native=AgentTools.execute
    def request(conn,method,path,*args,**kw):
        if method=='POST':
            if replay:raise AssertionError('Offline replay attempted HTTP POST')
            guard_post(root,path)
            frozen=c.journal.load_checkpoint(c.run_id,'decision-response/decision/analyst/0/input')
            if frozen is None or 'context_manifest' not in frozen['result']:raise RecoveryRequired('No durable manifest before HTTP')
            body=args[0] if args else kw.get('body',b'')
            append(root,'http-posts.jsonl',dict(time_ns=time.time_ns(),path=path,host=conn.host,
                request_sha256=hashlib.sha256(body.encode() if isinstance(body,str) else body).hexdigest(),
                manifest_sha256=frozen['result']['context_manifest_sha256']))
        return old_request(conn,method,path,*args,**kw)
    def native(t,ctx,action):
        if replay:raise AssertionError('Offline replay attempted native dispatch')
        if action!=dict(operation='ghidra_decompile',procedure='transform'):raise RecoveryRequired('Only one approved Ghidra action')
        log=root/'native-dispatch.jsonl'
        if log.exists() and log.read_text().strip():raise RecoveryRequired('Native budget exhausted; never repeat')
        append(root,'native-dispatch.jsonl',dict(time_ns=time.time_ns(),action=action,target_sha256=ctx.master.digest))
        return old_native(t,ctx,action)
    try:
        with patch.object(http.client.HTTPConnection,'request',request),patch.object(AgentTools,'execute',native):
            if replay:
                before=snapshot(c)
                final=c.journal.load_checkpoint(c.run_id,'live-final')
                if not c.was_completed or final is None:raise RecoveryRequired('Only completed runs may use completed replay')
                with patch('rea_context.rank',side_effect=AssertionError('No retrieval on completed replay')):
                    value,ident=loop.decide('analyst',pin['instruction'],allowed_actions=[],required_refs=tuple(final['result']['required_refs']))
                c.close(completed=True)
                if before!=snapshot(c):raise RecoveryRequired('Completed replay changed persistent state')
                return dict(final['result'],snapshot=before,replay='completed_offline')
            parent=c.once('operator-request',lambda:c.master.record('operator','analysis_request',dict(
                target_sha256=pin['digest'],procedure='transform',arguments=[4],required_engine='ghidra',sample='known benign source fixture')))
            task=loop.tool_task(dict(operation='ghidra_decompile',procedure='transform'),parent,0)
            c.run_tasks([task])
            observed=c.master.store.read(c.run_id,c.master.digest,'tool_result')
            if len(observed)!=1 or observed[0]['payload']['result'].get('engine')!='ghidra':raise RecoveryRequired('Real Ghidra result absent; do not send model')
            cleanup=tools.close()
            (root/'ghidra-cleanup.json').write_text(json.dumps(dict(confirmed=cleanup,clients=[dict(pid=x.process.pid,exit=x.process.poll()) for x in tools.clients]),indent=2))
            if not cleanup:raise RecoveryRequired('Ghidra cleanup unconfirmed; do not send model')
            refs=[observed[0]['id']]
            # Full real schema; proposals forbidden only because native budget is
            # already spent. Typed numeric claims are NOT narrowed to expected 19.
            value,ident=loop.decide('analyst',pin['instruction'],allowed_actions=[],required_refs=tuple(refs))
            if value is not None:
                from rea_claims import collect
                collect(loop)
            verdicts=c.master.store.read(c.run_id,c.master.digest,'claim_verdict')
            frozen=c.journal.load_checkpoint(c.run_id,'decision-response/decision/analyst/0/input')['result']
            coverage=contract.coverage(c.master.store.read(c.run_id,c.master.digest),c.master.digest)
            result=dict(run_id=c.run_id,status='decision_accepted' if value is not None else 'decision_rejected',
                decision=value,decision_evidence=ident,required_refs=refs,manifest_sha256=frozen['context_manifest_sha256'],
                serialized_input_sha256=frozen['context_manifest']['serialized_input_sha256'],finite_coverage=coverage,
                verdicts=verdicts,goal_verified=False,critic_executed=False,
                usage=next((e['payload']['usage'] for e in c.master.store.read(c.run_id,c.master.digest,'agent_decision') if e['id']==ident),None),
                provider_provenance=model.last_provenance,model=model.identity)
            result=c.once('live-final',lambda:result);c.close(completed=value is not None)
            return dict(result,snapshot=snapshot(c))
    except BaseException as exc:
        (root/'failure.json').write_text(json.dumps(dict(type=type(exc).__name__,reason=str(exc),run=c.run_id,
            provenance=model.last_provenance,reservation=c.journal.run(c.run_id)['consumed'],automatic_retry=False),indent=2))
        raise
    finally:
        if not replay:
            (root/'request.json').write_text(json.dumps(model.last_payload,indent=2));(root/'response.sse').write_bytes(model.last_stream)
            (root/'provider-provenance.json').write_text(json.dumps(model.last_provenance,indent=2))
        tools.close();c.close();store.close()


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--durable',action='store_true');p.add_argument('--dynamic-context',action='store_true');p.add_argument('--replay',action='store_true')
    a=p.parse_args();validate_flags(a.durable,a.dynamic_context)
    result=run(a.work,a.replay);name='replay-'+str(len(list(a.work.glob('replay-*.json')))+1) if a.replay else 'first'
    (a.work/(name+'.json')).write_text(json.dumps(result,indent=2));print(json.dumps(dict(run=result['run_id'],status=result['status'],snapshot=result['snapshot'])),flush=True)

if __name__=='__main__':main()
