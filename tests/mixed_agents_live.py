"""One opt-in mixed-role run. No tournament, loading, fallback or new scheduler."""
import argparse,hashlib,http.client,json,os,shutil,sys,threading,urllib.request
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]


def loaded():
    with urllib.request.urlopen('http://127.0.0.1:1234/api/v1/models',timeout=10) as r:d=json.load(r)
    rows=[i for m in d['models'] if m['key']=='gemma4-12b' for i in m.get('loaded_instances',[]) if i['id']=='gemma4-12b']
    if len(rows)!=1:raise RuntimeError('Existing Gemma instance unavailable; no model loading permitted')
    return rows[0]


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--resume',action='store_true');a=p.parse_args()
    root=a.work.resolve();root.mkdir(exist_ok=True)
    os.environ.update(REHKC_CONFIG_DIR=str(root/'config'),REHKC_DATA_DIR=str(root/'data'))
    from rea_agent_tools import AgentTools
    from rea_cloud_adapter import ChatGPTModelAdapter,CloudConsent
    from rea_chatgpt import ChatGPTStore
    from rea_durable_analysis import registry_for,local_authority
    from rea_llm_orchestration import LlmAnalysis
    from rea_model_adapter import LocalModelAdapter
    from rea_operations import fingerprint
    from rea_orchestrator import EvidenceStore
    from rea_quality_routing import register_routing_operations
    from rea_role_models import RoleModels
    from rea_run_coordinator import RunCoordinator
    from rea_task_contract import TaskContract
    from rea_task_store import BudgetExhausted,RecoveryRequired
    from rehkc_tools import apply_environment
    apply_environment()  # Read existing tool receipt; no installation/update.
    runfile=root/'run-id'
    if not a.resume and runfile.exists():raise ValueError('Only one new RUN_ID is allowed')
    target=root/'known.elf'
    if not target.exists():
        prior=Path('../ankare-task-contract-20261118/live-gemma').resolve()
        shutil.copyfile(prior/'known.elf',target);shutil.copyfile(prior/'known.c',root/'known.c')
    digest=hashlib.sha256(target.read_bytes()).hexdigest()
    pin=json.loads((root/'model-before.json').read_text()) if a.resume else loaded()
    if not (root/'model-before.json').exists():(root/'model-before.json').write_text(json.dumps(pin,indent=2))
    if pin!=json.loads((root/'model-before.json').read_text()):raise RecoveryRequired('LM Studio instance/config changed')
    contract=TaskContract.create(digest,[dict(procedure='transform',arguments=[4])],'ghidra')
    account=json.loads(Path('../ankare-wire-schema-20261119/oauth-preflight.json').read_text())['binding']
    local=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','gemma4-12b',max_calls=12,output_tokens=1024,context=16384)
    cloud=ChatGPTModelAdapter('gpt-6.1-sol',CloudConsent(digest,True,True,True),
        store=ChatGPTStore(Path.home()/'.config/rehkc/chatgpt'),max_calls=2,context=16384,account_id=account['account_id'])
    if cloud.account_binding!=account:raise RecoveryRequired('OAuth account/client/resource changed')
    roles=RoleModels(dict(planner=('local',local),analyst=('cloud',cloud),
        **{'analyst-review':('cloud',cloud),'critic':('local',local)}),dict(local=12,cloud=2))
    engine=str(Path('../orchestration-goal-kde/package/app/rea-engine').resolve())
    tools=AgentTools(engine);store=EvidenceStore(root/'state.sqlite')
    reg=registry_for(tools,roles);register_routing_operations(reg)
    c=RunCoordinator(target,store,reg,local_authority(reg),run_id=runfile.read_text() if a.resume else None,
        configuration=dict(role_models=roles.identity,task_contract=contract.document,review_order='analysis_before_critic',purpose='functional_validation',
            limits=dict(local=12,cloud=2,total=14,native=4),engine=engine),
        window_seconds=1200,budgets=dict(model_calls=14,tokens=1048576,active_ms=3600000,attempts=64))
    runfile.write_text(c.run_id)
    def prepare(adapter,profile,check):
        check()
        if adapter is cloud:return cloud.prepare()
        if loaded()!=pin:raise RecoveryRequired('Gemma runtime identity/config changed')
        return dict(state='existing_loaded_instance',identity=pin)
    roles.bind(c,prepare)
    lock=threading.Lock()
    def append(name,data):
        with (root/name).open('a') as f:f.write(json.dumps(data,ensure_ascii=False)+'\n')
    def lines(name):return [json.loads(x) for x in (root/name).read_text().splitlines()] if (root/name).exists() else []
    def dispatch(group,role):
        with lock:
            rows=lines('inference.jsonl')
            if a.resume:raise RecoveryRequired('Completed resume attempted fresh inference')
            if len(rows)>=14 or sum(r['group']==group for r in rows)>={'local':12,'cloud':2}[group]:raise BudgetExhausted('Actual HTTP inference limit reached')
            append('inference.jsonl',dict(group=group,role=role,run_id=c.run_id))
    original_local=local.request;original_http=http.client.HTTPSConnection.request;original_plain_http=http.client.HTTPConnection.request;original_native=tools.execute
    def local_request(path,payload,check=lambda:None,timeout=120):
        if payload is not None:
            assert path=='/v1/chat/completions' and payload['model']=='gemma4-12b'
            dispatch('local',json.loads(payload['messages'][-1]['content'])['role'])
        return original_local(path,payload,check,timeout)
    def cloud_request(connection,method,url,*args,**kwargs):
        if a.resume:raise RecoveryRequired('Completed resume attempted HTTP access')
        if connection.host=='api.openai.com' and method=='POST' and url=='/v1/responses':
            payload=json.loads(args[0] if args else kwargs['body'])
            assert payload['model']=='gpt-6.1-sol' and 'reasoning' not in payload
            body=json.loads(payload['input'][0]['content']);dispatch('cloud',body['role'])
            append('cloud-inputs.jsonl',dict(role=body['role'],body=body,tools=payload['tools']))
        return original_http(connection,method,url,*args,**kwargs)
    def plain_request(connection,method,url,*args,**kwargs):
        if a.resume:raise RecoveryRequired('Completed resume attempted HTTP access')
        return original_plain_http(connection,method,url,*args,**kwargs)
    def native(ctx,action):
        if a.resume:raise RecoveryRequired('Completed resume attempted native redispatch')
        key=ctx.operation_identity['idempotency_key']
        def reserve():
            n=c.journal.db.execute("SELECT count(*) FROM durable_checkpoints WHERE run=? AND key LIKE 'acceptance-native/%'",(c.run_id,)).fetchone()[0]
            if n>=4:raise BudgetExhausted('Native dispatch cap exhausted')
            return dict(action=action,ordinal=n+1)
        c.once('acceptance-native/'+fingerprint(key),reserve)
        append('native.jsonl',dict(action=action,target=digest,operation=ctx.operation_identity))
        return original_native(ctx,action)
    report=None;cleanup=False
    try:
        loop=LlmAnalysis(c.master,roles,tools,
            'Analyze exactly transform(4) in the selected known-source ELF. Ghidra is mandatory. '
            'Use ghidra_decompile with procedure transform; headers/strings are already collected. '
            'After observing decompilation, state a typed function_return claim for transform with arguments [4], '
            'ABI sysv_amd64_int32_1arg and the return value derived from the binary. Cite observations. '
            'Do not change inputs or engines, execute the target, or claim whole-program equivalence.',rounds=1,ordered_review=True)
        with patch.object(local,'request',local_request),patch.object(http.client.HTTPSConnection,'request',cloud_request),patch.object(http.client.HTTPConnection,'request',plain_request),patch.object(tools,'execute',native):
            report=loop.run()
        report['durable_consumed']=c.journal.run(c.run_id)['consumed']
    finally:
        cleanup=tools.close();c.close(completed=bool(report and report.get('status')=='partial'))
        if report is None:report=dict(status='driver_exception',goal_verified=False)
        report.update(run_id=c.run_id,durable_state=c.journal.run(c.run_id)['state'],cleanup=cleanup,
            evidence=store.read(c.run_id,digest),model_unchanged=None if a.resume else loaded()==pin,
            actual_inference=lines('inference.jsonl'),actual_native=lines('native.jsonl'),
            sqlite_integrity=store.db.execute('PRAGMA integrity_check').fetchone()[0])
        suffix='resume-'+str(len(list(root.glob('resume-*.json')))+1) if a.resume else 'first'
        (root/(suffix+'.json')).write_text(json.dumps(report,ensure_ascii=False,indent=2))
        store.close()
    print(json.dumps({k:report.get(k) for k in ('run_id','status','durable_state','model_decisions','model_failures','goal_verified','cleanup','model_unchanged','reason')},ensure_ascii=False))


if __name__=='__main__':main()
