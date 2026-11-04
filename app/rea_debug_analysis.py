"""W5-A three-engine correlation over the existing durable agent scheduler."""
from rea_agent_tools import AgentTools
from rea_hybrid_analysis import inspect_ghidra
from rea_lab_frida import KIND as FRIDA_KIND, OPERATION as FRIDA
from rea_model_adapter import object_schema
from rea_operations import Operation, fingerprint
from rea_run_coordinator import local_discovery, local_read_recovery
from rea_semantic import STATIC
from rea_x64dbg import ENTRY, FIXTURE_SHA256, JCC, KIND, OPERATION, SCOPE

CORRELATION = 'debug_function_correlation'


def correlate(static, frida, debugger):
    errors=[]
    if static.get('result_sha256')!=fingerprint({k:v for k,v in static.items() if k!='result_sha256'}):
        errors.append('static evidence digest differs')
    if (static['engine']!='ghidra' or static['target_sha256']!=FIXTURE_SHA256
            or static['entry_va']-static['image_base']!=ENTRY or static['rva']!=ENTRY
            or static['export']['entry_bytes']!='83f9077c068d044901d0c38d044929d0c3'):
        errors.append('static function source or RVA differs')
    lines=static['assembly'].splitlines()
    branch=[line for line in lines if line.lower().startswith(hex(static['image_base']+JCC)+':')]
    if len(branch)!=1 or 'JL ' not in branch[0].upper():
        errors.append('Ghidra conditional branch missing')
    if frida['hook']['rva']!=ENTRY or int(frida['hook']['address'],16)-int(frida['hook']['base'],16)!=ENTRY:
        errors.append('Frida base, address and function RVA differ')
    if frida['target']['pid']==debugger['target']['identity']['pid'] and frida['target']==debugger['target']['identity']:
        errors.append('independent dynamic executions share a process generation')
    observed={tuple(e['data'][k] for k in ('a','b')):e['data']['result'] for e in frida['trace']['events']}
    for row in debugger['cases']:
        if row['result']!=observed.get(tuple(row['input'])):
            errors.append('Frida and x64dbg return values disagree')
        if row['registers']['rip']-debugger['module']['base']!=ENTRY or row['branch_rva']!=JCC:
            errors.append('x64dbg instruction address differs')
    return dict(schema='rea.debug-correlation/1',target_sha256=FIXTURE_SHA256,rva=ENTRY,branch_rva=JCC,
                status='consistent' if not errors else 'conflict',conflicts=errors,
                static_generation=static['session'],frida_generation=frida['target'],
                debugger_generation=debugger['debugger']['identity'],debuggee_generation=debugger['target']['identity'],
                covered_inputs=[row['input'] for row in debugger['cases']],
                coverage='One reviewed export, two branch paths and bounded memory. No general executable equivalence.')


class DebugTools:
    input_scope=SCOPE
    ida=None
    sandbox=None

    def __init__(self, engine, lab):
        if (lab.capabilities['providers'].get('target_sha256')!=FIXTURE_SHA256
                or not {'analysis.'+OPERATION,'analysis.'+FRIDA}<=lab.capabilities['operations'].keys()):
            raise ValueError('Debug correlation requires an enrolled W5-A Worker')
        from rehkc_boot import tool_environment
        tool_environment()
        self.static=AgentTools(engine)
        self.lab=lab
        self.engine=engine
        self.worker_identity=lab.worker_identity
        self.capabilities={'operations':{'analysis.'+name:{} for name in (STATIC,FRIDA,OPERATION)}}
        from rea_analysis import engine_identity
        self.hybrid_identity=dict(worker=lab.worker_identity,scope=SCOPE,ghidra=engine_identity(engine))

    def register_durable_operations(self, registry):
        self.lab.register_durable_operations(registry)
        registry.register(Operation('analysis.'+STATIC,'1',object_schema({}),None,effect='temporary',
            resource='ghidra',discover=local_discovery,verification='Ghidra branch and source bytes'))
        registry.register(Operation('core.debug_correlate','1',object_schema({}),None,effect='compute',
                                    discover=local_discovery,recover=local_read_recovery))

    def execute(self, ctx, action):
        if action['operation']==STATIC:
            return inspect_ghidra(ctx,self.static,branch=True)
        return self.lab.execute(ctx,action)

    def record_result(self, ctx, action, result, parent, source_refs):
        if action['operation']!=STATIC:
            return self.lab.record_result(ctx,action,result,parent,source_refs)
        ctx.publish('tool_result',dict(action=action,result=result,status='observed',
                    limitations=['Static function and conditional branch only.']),[parent,*source_refs])
        return result

    def close(self):
        self.static.close()
        return self.lab.close()


def collect(analysis):
    from rea_operations import Invocation
    from rea_orchestrator import Context
    ctx=Context(analysis.master,'debug-correlation')
    static=[e for e in ctx.evidence('tool_result') if e['payload']['action']['operation']==STATIC]
    frida=ctx.evidence(FRIDA_KIND)
    debug=ctx.evidence(KIND)
    if not static or not frida or not debug:
        return None
    s,f,d=static[-1],frida[-1],debug[-1]
    receipts=ctx.evidence('lab_completion_receipt')
    refs=[s['id'],f['id'],d['id']]
    for row in (f,d):
        receipt,=[r for r in receipts if r['id'] in row['parents']]
        if (receipt['payload']['receipt']['run_id']!=analysis.master.run_id
                or receipt['payload']['receipt_sha256']!=fingerprint(receipt['payload']['receipt'])):
            raise ValueError('Cross-run debugger correlation receipt')
        refs.append(receipt['id'])
    def work(local, _):
        value=correlate(s['payload']['result'],f['payload']['result'],d['payload']['result'])
        ref=local.publish(CORRELATION,value,refs)
        # This is a labelled falsified candidate, never a claimed Frida event.
        import copy
        wrong=copy.deepcopy(f['payload']['result'])
        wrong['trace']['events'][0]['data']['result']=7
        rejected=correlate(s['payload']['result'],wrong,d['payload']['result'])
        local.publish('debug_counterexample',dict(source='synthetic negative control from actual observations',
            hypothesis='The first call returns 7 under an always-3*a+b hypothesis',
            status=rejected['status'],conflicts=rejected['conflicts']),[ref,*refs])
        return ref
    return analysis.coordinator.execute('debug/correlation',
        Invocation('core.debug_correlate',evidence_refs=tuple(refs)),handler=work)
