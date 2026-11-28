"""Explicit bounded acceptance. --prepare is models-free; --live needs a gate.

Existing normal role factory, coordinator, context /2 and inference ledger only.
No target execution, source/oracle transfer, probes, retry or model management.
"""
import argparse,copy,hashlib,json,os,resource,shutil,subprocess,sys,time
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_operations import fingerprint
from rea_multistage import WORKFLOW,PROJECTION,PHASES

PROCS=['normalize_units','base_charge','discount_charge','delivery_charge','loop_charge','quote_total']
INPUTS=[-2,6,12]
FLAGS=['-O0','-fno-inline','-fno-ipa-stack-alignment','-fno-pie','-no-pie','-fwrapv','-fno-stack-protector']
BUDGETS=dict(model_calls=4,tokens=139264,active_ms=3600000,attempts=64)


def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def write(p,v):p.write_text(json.dumps(v,indent=2,ensure_ascii=False))
def append(root,name,v):
    with (root/name).open('a') as f:f.write(json.dumps(v,ensure_ascii=False)+'\n')
def source_pin():
    root=Path(__file__).resolve().parents[1]
    return {str(p.relative_to(root)):digest(p) for folder in ('app','tests') for p in sorted((root/folder).rglob('*'))
            if p.is_file() and p.suffix in ('.py','.c','.cjs','.json')}


def resources(root):
    disk=shutil.disk_usage(root);used=sum(p.stat().st_size for p in root.rglob('*') if p.is_file() and not p.is_symlink())
    memory={k:int(v.split()[0])*1024 for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())}
    r=dict(free_bytes=disk.free,isolated_bytes=used,mem_available=memory['MemAvailable'],time_ns=time.time_ns())
    if disk.free<1024**3 or used>4*1024**3 or r['mem_available']<1024**3:raise RuntimeError('Disk/memory acceptance ceiling unavailable')
    return r


def configure(root,pin):
    os.environ.update(REHKC_CONFIG_DIR=str(root/'config'),REHKC_DATA_DIR=str(root/'data'),
        REHKC_TOOLS_DIR=str(root/'tools'),XDG_CACHE_HOME=str(root/'cache'),GHIDRA_INSTALL_DIR=pin['ghidra'],
        JAVA_HOME=pin['jdk'],REA_BIN_PATH=pin['engine'],REHKC_DISABLE_ANALYSIS_CACHE='1')


def prepare(root,catalogue,previous,*,handoff_v2=False,adjudication=False,capacity=False):
    if capacity:adjudication=True
    from rea_role_policy import SCHEMA,ROLES,AUTHORITY,make_roles
    from rea_model_capabilities import LEGACY
    from rea_claims import call_identity
    from rea_task_contract import TaskContract,MULTI_SCHEMA
    root.mkdir(parents=True,exist_ok=True)
    if (root/'case.json').exists():raise RuntimeError('Immutable case already exists')
    h=root/'holdout';h.mkdir(exist_ok=True)
    repo=Path(__file__).resolve().parents[1]
    shutil.copyfile(repo/'tests/fixtures/quote_benchmark.c',h/'quote.c');shutil.copyfile(repo/'tests/quote_oracle.py',h/'oracle.py')
    compiler=Path(shutil.which('gcc')).resolve();target=h/'quote-sysv.elf'
    subprocess.run([str(compiler),*FLAGS,'-o',str(target),str(h/'quote.c')],check=True,capture_output=True)
    rows=json.loads(Path(catalogue).read_text());matches=[r['profile'] for r in rows if r['profile']['model']=='gemma4-12b']
    if len(matches)!=1:raise RuntimeError('Exactly one already loaded Gemma instance required')
    p=matches[0];sha=digest(target)
    if (handoff_v2 or adjudication) and p['context']!=16384:raise RuntimeError('Existing loaded context cannot support fixed 16384 client budget; no auto-load/config change')
    policy=dict(schema=SCHEMA,target_sha256=sha,profiles={'local':p},authority=copy.deepcopy(AUTHORITY),
        transfer=dict(allow_goal=False,allow_task_scope=False,allow_excerpts=False),
        roles={r:dict(profile='local',mode='manual',locked=True,reasoning=copy.deepcopy(LEGACY),calls=1,
            full_intervention=False,rule='manual-pinned') for r in ROLES})
    roles,_=make_roles(policy,sha)
    tc=TaskContract.parse(dict(schema=MULTI_SCHEMA,target_sha256=sha,
        functions=[dict(procedure='quote_total',arguments=[x]) for x in INPUTS],observation_procedures=PROCS,
        required_engine='ghidra',alternative_engines=[]))
    prior=json.loads(Path(previous).read_text())
    pin=dict(workflow=WORKFLOW,target=str(target.resolve()),digest=sha,task_contract=tc.document,role_policy=policy,
        claim_validator=call_identity(PROCS),goal='Determine quote_total(-2), quote_total(6), quote_total(12) by combining the six observed functions. '
            'Explain branch and bounded-loop dependencies; only finite inputs, no whole-program equivalence.',
        engine=prior['engine'],ghidra=prior['ghidra'],jdk=prior['jdk'],
        build=dict(compiler=str(compiler),compiler_sha256=digest(compiler),flags=FLAGS,
            version=subprocess.run([str(compiler),'--version'],check=True,capture_output=True,text=True).stdout,
            source=str((h/'quote.c').resolve()),source_sha256=digest(h/'quote.c'),oracle=str((h/'oracle.py').resolve()),oracle_sha256=digest(h/'oracle.py')),
        budgets=BUDGETS,window_seconds=1800,wall_seconds=7200,evidence_limits=[1024,32*1024**2],disk_limit=4*1024**3,
        context=16384,output=1024,transport='/v1/chat/completions',retries=0,cloud=0,native_limit=6,decoder_function_limit=6)
    if handoff_v2:
        from rea_multistage import HANDOFF_PROJECTION,prompt_pin
        pin.update(context_projection=HANDOFF_PROJECTION,multistage_prompt=prompt_pin(),acceptance_source_sha256=fingerprint(source_pin()))
    if adjudication:
        from rea_multistage import ADJUDICATION_PROJECTION,adjudication_prompt_pin
        from rea_claims import adjudication_policy
        pin.update(context_projection=ADJUDICATION_PROJECTION,multistage_prompt=adjudication_prompt_pin(),
            numerical_adjudication=adjudication_policy(),evaluation_limit=3,acceptance_source_sha256=fingerprint(source_pin()))
    if capacity:
        from rea_context import CAPACITY_CERTIFICATE_V2,capacity_policy
        from rea_multistage import CAPACITY_PROJECTION,CAPACITY_PROMPT_ANALYST_ARITHMETIC,capacity_prompt_pin
        pin.update(context_policy=capacity_policy(),context_projection=CAPACITY_PROJECTION,
            multistage_prompt=capacity_prompt_pin(CAPACITY_PROMPT_ANALYST_ARITHMETIC),evidence_id_limit=1024,
            capacity_certificate_schema=CAPACITY_CERTIFICATE_V2)
    for path in (pin['engine'],pin['ghidra'],pin['jdk']):
        if not Path(path).exists():raise RuntimeError('Existing tool path unavailable')
    write(root/'case.json',pin);write(root/'prepare-resources.json',resources(root));write(root/'prepared-source-pin.json',source_pin())
    return pin


def run(root,replay=False,*,replay_configuration=None,replay_database_sha256=None):
    if replay:
        from rea_completed_replay import read_completed
        root=root.resolve()
        case=json.loads((root/'case.json').read_text())
        if (not isinstance(replay_configuration,dict)
                or replay_configuration.get('configuration',{}).get('acceptance')!=case):
            raise ValueError('Replay requires the trusted historical configuration for this case')
        return read_completed(root/'state.sqlite',(root/'run-id').read_text().strip(),
            target_sha256=case['digest'],configuration=replay_configuration,database_sha256=replay_database_sha256)
    from rea_role_policy import make_roles
    from rea_durable_analysis import registry_for,local_authority,configuration_for
    from rea_quality_routing import register_routing_operations
    from rea_agent_tools import AgentTools
    from rea_analysis import StaticAnalysis
    from rea_orchestrator import EvidenceStore
    from rea_run_coordinator import RunCoordinator
    from rea_llm_orchestration import LlmAnalysis
    from rea_context import POLICY
    from sdk_combined_live import snapshot
    root=root.resolve();pin=json.loads((root/'case.json').read_text());configure(root,pin)
    if digest(pin['target'])!=pin['digest']:raise RuntimeError('Target changed')
    if 'acceptance_source_sha256' in pin and pin['acceptance_source_sha256']!=fingerprint(source_pin()):
        raise RuntimeError('Acceptance source/fixture pin changed')
    if pin['budgets']!=BUDGETS:raise RuntimeError('Acceptance budget changed')
    gate=json.loads((root/'preflight.json').read_text())
    if not gate['passed'] or gate['source_pin']!=source_pin() or gate['case_sha256']!=fingerprint(pin):raise RuntimeError('Missing/stale models-free preflight gate')
    summary=json.loads(Path(gate['regression_summary']).read_text())
    if summary['failed_suites'] or not summary['source_unchanged']:raise RuntimeError('Full stable regression required')
    if 'context_policy' in pin:
        from rea_context import capacity_certificate
        if ((root/'state.sqlite').exists() or pin['evidence_id_limit']!=1024 or pin['evidence_limits'][0]!=1024):
            raise RuntimeError('Capacity acceptance requires an exclusive fresh SQLite/ID envelope')
        certificate=capacity_certificate(pin)
        if not certificate['passed'] or gate.get('capacity_certificate')!=certificate:raise RuntimeError('Missing/current-case predictive capacity proof')
        preview=Path(gate['historical_preview'])
        if digest(preview)!=gate['historical_preview_sha256']:raise RuntimeError('Exact historical preview changed')
        measured=json.loads(preview.read_text())
        if not measured['passed'] or measured['case_sha256']!=fingerprint(pin) or measured['implementation_sha256']!=certificate['implementation_sha256']:
            raise RuntimeError('Exact preview belongs to a different case/implementation')
    with (root/'started').open('x') as f:f.write(str(time.time_ns()))
    roles,prepare_role=make_roles(pin['role_policy'],pin['digest']);tools=AgentTools(pin['engine'])
    reg=registry_for(tools,roles,claim_profile=pin['claim_validator'],numerical_adjudication=pin.get('numerical_adjudication'),context_policy=pin.get('context_policy'));register_routing_operations(reg)
    cfg=dict(configuration_for(tools,roles,pin['goal'],task_contract=pin['task_contract']),workflow=WORKFLOW,
        context_policy=pin.get('context_policy',POLICY),context_projection=pin.get('context_projection',PROJECTION),native_dispatch_limit=6,
        role_policy=pin['role_policy'],role_models=roles.identity,claim_validator=pin['claim_validator'],acceptance=pin)
    if 'multistage_prompt' in pin:cfg['multistage_prompt']=pin['multistage_prompt']
    if 'numerical_adjudication' in pin:cfg['numerical_adjudication']=pin['numerical_adjudication']
    store=EvidenceStore(root/'state.sqlite');c=RunCoordinator(Path(pin['target']),store,reg,local_authority(reg),
        configuration=cfg,
        window_seconds=pin['window_seconds'],wall_seconds=pin['wall_seconds'],budgets=BUDGETS)
    (root/'run-id').write_text(c.run_id)
    roles.bind(c,prepare_role);loop=LlmAnalysis(c.master,roles,tools,pin['goal'])
    adapter=roles.expected('planner');original_request=adapter.request;original_native=tools.execute;original_command=StaticAnalysis.command
    def model_request(path,payload,check=lambda:None,timeout=120):
        if payload is not None:
            if path!='/v1/chat/completions' or payload.get('model')!=adapter.model:raise RuntimeError('Unapproved inference transport/model')
            role=json.loads(payload['messages'][1]['content'])['role']
            log=root/'http-posts.jsonl';sent=[json.loads(s) for s in log.read_text().splitlines()] if log.exists() else []
            if role not in PHASES or any(x['role']==role for x in sent) or len(sent)>=4:raise RuntimeError('No repeat inference permitted')
            frozen=c.journal.load_checkpoint(c.run_id,'decision-response/decision/'+role+'/0/input')
            if frozen is None:raise RuntimeError('No durable context before dispatch')
            append(root,'resources.jsonl',resources(root))
            append(root,'http-posts.jsonl',dict(role=role,time_ns=time.time_ns(),path=path,request_sha256=fingerprint(payload),
                manifest_sha256=frozen['result']['context_manifest_sha256']))
            write(root/('request-'+role+'.json'),payload)
        response=original_request(path,payload,check,timeout)
        if payload is not None:write(root/('response-'+role+'.json'),response)
        return response
    def native(ctx,action):
        log=root/'native-dispatch.jsonl';sent=[json.loads(s) for s in log.read_text().splitlines()] if log.exists() else []
        if (action['operation']!='ghidra_decompile' or action['procedure'] not in PROCS or len(sent)>=6 or
                any(x['action']==action for x in sent)):raise RuntimeError('Native dispatch ceiling/no-repeat')
        append(root,'resources.jsonl',resources(root));append(root,'native-dispatch.jsonl',dict(action=action,time_ns=time.time_ns()))
        return original_native(ctx,action)
    def command(service,args,*a,**kw):
        if kw.get('operation')=='Enrolled direct-call decode':
            log=root/'decoder-dispatch.jsonl';count=len(log.read_text().splitlines()) if log.exists() else 0
            if count>=6:raise RuntimeError('Six decoder dispatch ceiling')
            append(root,'decoder-dispatch.jsonl',dict(args=args,time_ns=time.time_ns()))
        return original_command(service,args,*a,**kw)
    from rea_claim_machine import evaluate_calls
    from contextlib import nullcontext
    def evaluation(functions,entry,argument,*a,**kw):
        log=root/'evaluation-dispatch.jsonl';sent=[json.loads(s) for s in log.read_text().splitlines()] if log.exists() else []
        if len(sent)>=3 or any(x['entry']==entry and x['argument']==argument for x in sent):raise RuntimeError('Independent evaluation ceiling/no-repeat')
        append(root,'evaluation-dispatch.jsonl',dict(entry=entry,argument=argument,time_ns=time.time_ns(),
            operation=getattr(c.local,'operation_identity',None)))
        return evaluate_calls(functions,entry,argument,*a,**kw)
    try:
        with patch.object(adapter,'request',side_effect=model_request),patch.object(tools,'execute',side_effect=native),patch.object(StaticAnalysis,'command',command), (patch('rea_claim_machine.evaluate_calls',side_effect=evaluation) if 'numerical_adjudication' in pin else nullcontext()):
            result=loop.run()
        c.close(completed=bool(result.get('workflow_completed')))
        return dict(result,snapshot=snapshot(store,c.journal,c.run_id),replay=None,
            process_resources=dict(maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                children_maxrss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss))
    finally:
        clean=tools.close()
        write(root/'cleanup.json',dict(confirmed=clean,clients=[dict(pid=x.process.pid,exit=x.process.poll()) for x in tools.clients]))
        c.close();store.close()


def main():
    p=argparse.ArgumentParser();p.add_argument('--work',required=True,type=Path);p.add_argument('--prepare',action='store_true');p.add_argument('--catalogue',type=Path);p.add_argument('--previous',type=Path);p.add_argument('--live',action='store_true');p.add_argument('--replay',action='store_true');p.add_argument('--handoff-v2',action='store_true');p.add_argument('--adjudication',action='store_true');p.add_argument('--capacity',action='store_true')
    p.add_argument('--replay-config',type=Path)
    p.add_argument('--replay-db-sha256')
    a=p.parse_args()
    if sum((a.prepare,a.live,a.replay))!=1:p.error('Exactly one explicit operation required')
    if a.handoff_v2 and not a.prepare:p.error('--handoff-v2 is a prepare-time immutable option')
    if a.adjudication and (not a.prepare or a.handoff_v2):p.error('--adjudication is an exclusive prepare-time option')
    if a.capacity and (not a.prepare or a.adjudication or a.handoff_v2):p.error('--capacity is an exclusive prepare-time option')
    if a.replay:
        if a.replay_config is None:p.error('--replay requires --replay-config from the trusted historical archive')
        result=run(a.work,True,replay_configuration=json.loads(a.replay_config.read_text()),
            replay_database_sha256=a.replay_db_sha256)
        print(json.dumps(result,ensure_ascii=False))
        return
    if a.replay_config or a.replay_db_sha256:p.error('Replay pins are valid only with --replay')
    if a.prepare:result=prepare(a.work.resolve(),a.catalogue,a.previous,handoff_v2=a.handoff_v2,adjudication=a.adjudication,capacity=a.capacity)
    else:
        result=run(a.work)
        write(a.work/'first.json',result)
    print(json.dumps({k:v for k,v in result.items() if k in ('run_id','status','workflow_completed','critic_assessment','reason','goal_verified','model_calls') or k=='digest'}),flush=True)

if __name__=='__main__':main()
