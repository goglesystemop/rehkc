"""W5-B composition, reusing the durable Lab/static scheduler and evidence bridge."""
import copy
import re
from rea_debug_analysis import DebugTools, CORRELATION
from rea_agent_tools import AgentTools
from rea_hybrid_analysis import inspect_ghidra
from rea_lab_frida import OPERATION as FRIDA, KIND as FRIDA_KIND
from rea_x64dbg import SCOPE, expected
from rea_x64dbg_advanced import SHA256, OPERATION, KIND, ENTRY
from rea_operations import fingerprint,Invocation
from rea_orchestrator import Context
from rea_semantic import STATIC


def correlate(static, frida, debugger):
    errors=[];base=static['image_base'];d_base=debugger['module']['base']
    def mismatch(area,detail,**details):errors.append(dict(area=area,detail=detail,**details))
    if static['target_sha256']!=SHA256 or static['result_sha256']!=fingerprint({k:v for k,v in static.items() if k!='result_sha256'}):mismatch('provenance','static SHA256/digest differs')
    graph=[]
    for source in [dict(rva=ENTRY,assembly=static['assembly']),*static['callees']]:
        for address,callee in re.findall(r'(?im)^(0x[0-9a-f]+):\s*CALL\s+(?:0x)?([0-9a-f]+)',source['assembly']):
            graph.append(dict(source_rva=int(address,16)-base,target_rva=int(callee,16)-base))
    for edge in (dict(source_rva=0x1004,target_rva=0x1010),dict(source_rva=0x1014,target_rva=0x1020)):
        if edge not in graph:mismatch('call_graph','Ghidra direct call missing',**edge)
    observed={tuple(e['data'][k] for k in ('a','b')):e['data']['result'] for e in frida['trace']['events']}
    for row in debugger['cases']:
        key=tuple(row['input'])
        if observed.get(key)!=row['result'] or row['result']!=expected(*key):mismatch('data_flow','independent return values disagree',inputs=row['input'],frida=observed.get(key),debugger=row['result'],oracle=expected(*key))
    if frida['hook']['rva']!=ENTRY or frida['target']==debugger['target']['identity']:mismatch('provenance','RVA or independent process generation differs')
    trace=debugger['trace'];branches=[dict(index=r['index'],rva=r['rva'],target_rva=r['branch']['target']-d_base if r['branch']['target'] is not None else None,taken=r['branch']['taken']) for r in trace['instructions'] if r['branch']['kind']=='conditional']
    for row in trace['instructions']:
        if row['branch']['kind']=='call':
            edge=dict(source_rva=row['rva'],target_rva=row['branch']['target']-d_base)
            if edge not in graph:mismatch('control_flow','Observed call missing from Ghidra',index=row['index'],**edge)
    memory=[dict(index=r['index'],rva=r['rva'],before=m['before'],after=m['after']) for r in trace['instructions'] for m in r['memory'] if m['address']==d_base+0x2000]
    if not any(m['rva']==0x1031 and m['before']&0xffffffff==0x12345678 and m['after']&0xffffffff==0xffffffff for m in memory):mismatch('memory','Native trace lacks target cell write',instruction_rva=0x1031)
    for watch in debugger['watchpoints']:
        if watch['after']!=expected(*watch['input']):mismatch('memory','Hardware hit differs from second function result',instruction_rva=watch['instruction_rva'],observed=watch['after'],expected=expected(*watch['input']))
    return dict(schema='rea.debug-behavior-correlation/1',target_sha256=SHA256,rva=ENTRY,status='consistent' if not errors else 'conflict',conflicts=errors,
        static_call_graph=graph,observed_frames=debugger['stack'],branches=branches,memory=memory,
        watchpoint_limitations=[w['reason'] for w in debugger['watchpoints'] if w.get('status')=='not_observed'],
        coverage=dict(control_flow='one function invocation, nested calls, 64 loop iterations',data_flow='three debugger and three Frida input/return pairs',memory='native first-call read/write operands and second-call 4-byte write hit; readwrite watchpoint status reported separately'),
        static_generation=static['session'],frida_generation=frida['target'],debugger_generation=debugger['debugger']['identity'],debuggee_generation=debugger['target']['identity'])


class BehaviorTools(DebugTools):
    def __init__(self,engine,lab):
        if lab.capabilities['providers'].get('target_sha256')!=SHA256 or not {'analysis.'+OPERATION,'analysis.'+FRIDA}<=lab.capabilities['operations'].keys():raise ValueError('Enrolled W5-B Worker required')
        from rehkc_boot import tool_environment
        from rea_analysis import engine_identity
        tool_environment();self.static=AgentTools(engine);self.engine=engine;self.lab=lab
        self.worker_identity=lab.worker_identity;self.debug_operation=OPERATION
        self.capabilities={'operations':{'analysis.'+n:{} for n in (STATIC,FRIDA,OPERATION)}}
        self.hybrid_identity=dict(worker=lab.worker_identity,scope=SCOPE,ghidra=engine_identity(engine),profile='w5b')

    def execute(self,ctx,action):
        if action['operation']==STATIC:return inspect_ghidra(ctx,self.static,advanced=True)
        return self.lab.execute(ctx,action)


def collect(analysis):
    ctx=Context(analysis.master,'debug-correlation')
    static=[e for e in ctx.evidence('tool_result') if e['payload']['action']['operation']==STATIC]
    frida=ctx.evidence(FRIDA_KIND);debug=ctx.evidence(KIND)
    if not static or not frida or not debug:return None
    s,f,d=static[-1],frida[-1],debug[-1];refs=[s['id'],f['id'],d['id']]
    receipts=ctx.evidence('lab_completion_receipt')
    for event in (f,d):
        receipt,=[r for r in receipts if r['id'] in event['parents']]
        if receipt['payload']['receipt']['run_id']!=analysis.master.run_id or receipt['payload']['receipt_sha256']!=fingerprint(receipt['payload']['receipt']):raise ValueError('Cross-run correlation receipt')
        refs.append(receipt['id'])
    def work(local,_):
        result=correlate(s['payload']['result'],f['payload']['result'],d['payload']['result'])
        ref=local.publish(CORRELATION,result,refs)
        wrong=copy.deepcopy(d['payload']['result']);wrong['watchpoints'][0]['after']=7
        negative=correlate(s['payload']['result'],f['payload']['result'],wrong)
        local.publish('debug_counterexample',dict(source='synthetic negative control; real data unchanged',status=negative['status'],conflicts=negative['conflicts']),[ref,*refs])
        return ref
    return analysis.coordinator.execute('debug/correlation',Invocation('core.debug_correlate',evidence_refs=tuple(refs)),handler=work)


def prompt_summary(data):
    return dict(engine='x64dbg',module=data['module'],cases=data['cases'],
        trace=dict(count=data['trace']['count'],artifact_sha256=data['trace']['artifact_sha256'],coverage=data['trace']['coverage']),
        watchpoints=[{k:w[k] for k in ('kind','bytes','instruction_rva','paused_rva','hits','before','after')} for w in data['watchpoints']],
        watchpoint_limitations=[w['reason'] for w in data['watchpoints'] if w.get('status')=='not_observed'],
        stack=dict(method=data['stack']['method'],trusted_frames=data['stack']['trusted_frames'],rvas=[f['rva'] for f in data['stack']['frames']],unresolved=data['stack']['unresolved']),cleanup=data['cleanup'])
