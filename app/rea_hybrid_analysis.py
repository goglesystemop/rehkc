"""Opt-in Ghidra/Frida composition on the existing durable agent and Lab paths."""
import hashlib
import socket
import time

from rea_agent_tools import AgentTools
from rea_analysis import engine_identity, observation
from rea_lab_frida import KIND as FRIDA_KIND, OPERATION as FRIDA
from rea_model_adapter import object_schema
from rea_operations import Invocation, Operation, fingerprint
from rea_orchestrator import Context
from rea_run_coordinator import local_discovery, local_read_recovery
from rea_semantic import (CANDIDATE, DSL, FIELDS, SCOPE, STATIC, correlate, differential,
                          fixture_export, static_expression)
from rea_task_store import RecoveryRequired
from rea_semantic_fixture import HOLDOUT, HOLDOUT_KIND, SHA256, verify_holdout


def inspect_ghidra(ctx, tools, *, branch=False, advanced=False):
    from rea_mcp import SelectedTargetTools
    m=ctx.master
    with ctx.path.open('rb') as stream:
        export=fixture_export(stream.read(65537),branch=branch,advanced=advanced)
    lease=tools.pool.acquire(tools.engine,ctx.path,m.digest,m.stop,m.deadline,time.monotonic(),
                             check=ctx.check,expected_signature=m.before)
    healthy=False
    try:
        router=SelectedTargetTools(lease.client,ctx.path,lease.inventory,lambda event:None,
                                   digest=m.digest,expected_signature=m.before,enable_cache=False,max_calls=12)
        records={}
        def read(name, params):
            packet=(router.execute(name,params,requested_by='hybrid-static') if name in router.available
                    else lease.client.call('tools/call',dict(name=name,arguments=params)))
            try:data=observation(packet)
            except (ValueError,KeyError,TypeError) as exc:
                ctx.publish('ghidra_response_diagnostic',dict(tool=name,packet_sha256=fingerprint(packet),packet_keys=sorted(packet),is_error=packet.get('isError'),exception=type(exc).__name__,native_retry=False))
                raise
            if packet.get('isError') or data.get('error'):
                ctx.publish('ghidra_response_diagnostic',dict(tool=name,packet_sha256=fingerprint(packet),error=data.get('error'),native_retry=False))
            if (packet.get('isError') or data.get('error') or data['provider']['id']!='ghidra'
                    or data['subject']['digest']['sha256']!=m.digest):
                raise ValueError('Ghidra returned no verified evidence for '+name)
            key=name if name not in records else name+'/'+params.get('procedure','')
            records[key]=dict(id=data['evidence_id'],sha256=fingerprint(data),version=data['provider']['version'])
            return data['normalized_result']

        inventory=read('list_procedures',{})
        mapping=read('inspect_native_load_image',{})['observations']
        if (mapping['language_id']!='x86:LE:64:default'
                or [x['original_sha256'] for x in mapping['source_files']]!=[m.digest]):
            raise ValueError('Ghidra PE source identity mismatch')
        image_base=int(mapping['image_base'],16)
        entry=image_base+export['rva']
        procedure=hex(entry)
        matched=[f for f in inventory if f['address']==procedure and not f['procedure']['external']]
        if len(matched)!=1 or matched[0]['value']!=export['symbol']:
            raise ValueError('Ghidra inventory does not map the pinned export entry')
        pseudocode=read('procedure_pseudo_code',{'procedure':procedure})
        assembly=read('procedure_assembly',{'procedure':procedure})
        if not isinstance(pseudocode,str) or not isinstance(assembly,str) or not assembly.startswith(procedure+':'):
            raise ValueError('Ghidra entry code was unavailable')
        signature=next((line.strip() for line in pseudocode.splitlines() if export['symbol']+'(' in line),'')
        if not signature:
            raise ValueError('Ghidra did not recover the approved export prototype')
        versions={record['version'] for record in records.values()}
        version, = versions
        ctx.check()
        callees=[]
        if advanced:
            for rva in (0x1010,0x1020):
                address=hex(image_base+rva)
                callees.append(dict(rva=rva,assembly=read('procedure_assembly',{'procedure':address}),pseudocode=read('procedure_pseudo_code',{'procedure':address})))
        hypothesis=None if branch or advanced else static_expression(bytes.fromhex(export['entry_bytes']))
        result=dict(engine='ghidra',version=version,run_id=m.run_id,target_sha256=m.digest,export=export,
                    rva=export['rva'],image_base=image_base,entry_va=entry,signature=signature,
                    inventory=inventory,pseudocode=pseudocode,assembly=assembly,provider_evidence=records,
                    machine=socket.gethostname(),session=dict(mcp_pid=lease.client.process.pid,
                       inventory_evidence=records['list_procedures']['id']),
                    toolchain=engine_identity(tools.engine,ctx.check),
                    hypothesis=hypothesis,
                    semantics='Win64 ECX/EDX low words, EAX return modulo 2^32; two’s-complement display')
        if advanced:result['callees']=callees
        result['result_sha256']=fingerprint(result)
        healthy=True
        return result
    finally:
        lease.release(healthy=healthy)
        # Close the completed ephemeral local analysis before a later Control/client cut.
        tools.close()


class HybridTools:
    input_scope=SCOPE
    ida=None
    sandbox=None

    def __init__(self, engine, lab):
        if (lab.capabilities.get('providers',{}).get('target_sha256')!=SHA256
                or not {'analysis.'+FRIDA,'analysis.'+HOLDOUT}<=lab.capabilities['operations'].keys()):
            raise ValueError('Hybrid workflow needs an enrolled W3-D fixture Worker')
        from rehkc_boot import tool_environment
        tool_environment()
        self.static=AgentTools(engine)
        self.lab=lab
        self.worker_identity=lab.worker_identity
        self.capabilities={'operations':{'analysis.'+name:{} for name in (STATIC,FRIDA)}}
        self.hybrid_identity=dict(worker=lab.worker_identity,ghidra=engine_identity(engine),
                                  scope=SCOPE,fixture_sha256=SHA256)

    def register_durable_operations(self, registry):
        self.lab.register_durable_operations(registry)
        registry.register(Operation('analysis.'+STATIC,'1',object_schema({}),None,effect='temporary',
            resource='ghidra',discover=local_discovery,verification='Ghidra inventory and PE export/bytes'))
        for name in ('correlate','freeze_candidate','compare_holdout'):
            registry.register(Operation('core.'+name,'1',object_schema({}),None,effect='compute',
                                       discover=local_discovery,recover=local_read_recovery))

    def execute(self, ctx, action):
        if action['operation']==STATIC:
            return inspect_ghidra(ctx,self.static)
        return self.lab.execute(ctx,action)

    def record_result(self, ctx, action, result, parent, source_refs):
        if action['operation']!=STATIC:
            return self.lab.record_result(ctx,action,result,parent,source_refs)
        ctx.publish('tool_result',dict(action=action,result=result,status='observed',
                    limitations=['Bounded Ghidra and source-byte evidence; static inference only.']),
                    [parent,*source_refs])
        return result

    def close(self):
        return self.lab.close() and self.static.close()


def bootstrap(ctx):
    with ctx.path.open('rb') as stream:
        export=fixture_export(stream.read(65537))
    ctx.publish('semantic_target',dict(target_sha256=SHA256,format='PE32+',export=export,
                scope='One reviewed Win64 fixture export'))


def collect_correlation(analysis):
    """Use only completed, run-local evidence and bind the link durably."""
    m=analysis.master
    ctx=Context(m,'correlation')
    statics=[e for e in ctx.evidence('tool_result') if e['payload']['action']['operation']==STATIC]
    dynamics=ctx.evidence(FRIDA_KIND)
    if not statics or not dynamics:
        return None
    static,=statics
    dynamic,=dynamics
    receipt,=[e for e in ctx.evidence('lab_completion_receipt') if e['id'] in dynamic['parents']]
    target,=ctx.evidence('semantic_target')
    parents=(target['id'],static['id'],dynamic['id'],receipt['id'])
    def work(local,params):
        with local.path.open('rb') as stream:
            export=fixture_export(stream.read(65537))
        if export!=target['payload']['export']:
            raise ValueError('Bootstrap export identity changed')
        value=correlate(static,dynamic,receipt,export,m.run_id)
        return local.publish('function_correlation',value,parents)
    return analysis.coordinator.execute('hybrid/correlation',Invocation('core.correlate',evidence_refs=parents),handler=work)


def finish(analysis, correlation_ref):
    """Freeze the model's expression before any independent fixture execution."""
    if correlation_ref is None:
        return dict(status='insufficient',reason='Missing static or dynamic function evidence'),None
    decision, ref=analysis.decide('semantic', 'Propose exactly one semantic_candidate with integer '
        'a_factor, b_factor and constant representing the low 32 bits of a_factor*a+b_factor*b+constant. '
        'Use the static hypothesis and discovery calls. Cite the function correlation.',required_refs=(correlation_ref,))
    actions=[] if decision is None else [a for a in decision['actions'] if a['operation']==CANDIDATE]
    if len(actions)!=1:
        return dict(status='insufficient',reason='Model returned no single admissible candidate'),None
    expression={key:actions[0][key] for key in FIELDS}
    result=validate_candidate(analysis.coordinator,analysis.tools.lab,correlation_ref,expression,ref,'hybrid_model')
    critic,_=analysis.decide('critic-final','Assess only the finite differential test coverage. '
        'Cite the comparison and avoid mathematical equivalence claims.',
        allowed_actions=[],required_refs=(result['validation_ref'],))
    return result,critic


def validate_candidate(coordinator, lab, correlation_ref, expression, source_ref, source):
    if source not in ('hybrid_model','static'):
        raise ValueError('Unrecognized candidate provenance')
    ctx=Context(coordinator.master,'semantic-validator')
    link,=[e for e in ctx.evidence('function_correlation') if e['id']==correlation_ref]
    proposal_sha=fingerprint(expression)
    discovery=differential(expression,link['payload']['discovery'])
    candidate_parents=tuple(dict.fromkeys((correlation_ref,source_ref)))
    def freeze(local,params):
        return local.publish('semantic_candidate',dict(schema=DSL,source=source,expression=expression,
            expression_sha256=proposal_sha,discovery=discovery),candidate_parents)
    candidate=coordinator.execute('hybrid/candidate',
        Invocation('core.freeze_candidate',evidence_refs=candidate_parents),handler=freeze)
    frozen,=[e for e in ctx.evidence('semantic_candidate') if e['id']==candidate]
    sealed=frozen['payload']
    if (tuple(frozen['parents'])!=candidate_parents or sealed['schema']!=DSL or sealed['source']!=source
            or sealed['expression_sha256']!=proposal_sha
            or fingerprint(sealed['expression'])!=proposal_sha or sealed['discovery']!=discovery):
        raise RecoveryRequired('Frozen semantic candidate changed; holdout refused')
    expression=sealed['expression']
    discovery=sealed['discovery']
    action={'operation':HOLDOUT}
    def oracle(local,params):
        packet=lab.execute(local,action)
        lab.record_result(local,action,packet,candidate,(correlation_ref,))
    coordinator.execute('hybrid/holdout',Invocation('analysis.'+HOLDOUT,evidence_refs=(candidate,correlation_ref)),handler=oracle)
    observation_row,=ctx.evidence(HOLDOUT_KIND)
    receipt,=[e for e in ctx.evidence('lab_completion_receipt') if e['id'] in observation_row['parents']]
    value=observation_row['payload']['result']
    verify_holdout(value,receipt['payload']['receipt']['operation_id'])
    parents=(candidate,correlation_ref,observation_row['id'],receipt['id'])
    def compare(local,params):
        test=differential(expression,value['cases'])
        static=link['payload']['static_hypothesis']
        # The discovery a-values are odd. This deliberately wrong candidate agrees
        # on all three but differs at even a. Only the held-out run exposes it.
        negative=dict(static,a_factor=static['a_factor']^2**31,constant=static['constant']^2**31)
        neg_discovery=differential(negative,link['payload']['discovery'])
        neg_held=differential(negative,value['cases'])
        status='counterexample' if discovery['mismatches'] else test['status']
        return local.publish('semantic_differential',dict(schema='rea.differential/1',status=status,
            discovery=discovery,candidate=test,
            negative_control=dict(expression=negative,discovery=neg_discovery,holdout=neg_held),
            expression_sha256=fingerprint(expression),inputs_sha256=value['inputs_sha256'],
            method=value['method'],coverage='Finite signed presentation of 32-bit input/output words'),parents)
    verification=coordinator.execute('hybrid/compare',
        Invocation('core.compare_holdout',evidence_refs=parents),handler=compare)
    result,=[e['payload'] for e in ctx.evidence('semantic_differential') if e['id']==verification]
    return dict(status=result['status'],correlation_ref=correlation_ref,
                candidate_ref=candidate,validation_ref=verification,holdout_receipt_ref=receipt['id'])
