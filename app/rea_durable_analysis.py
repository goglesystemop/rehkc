"""Trusted registry for current static agents. No new shell/VM/admin capability."""
from pathlib import Path
import hashlib

from rea_agent_tools import OPERATIONS
from rea_ida import IDA_OPERATIONS
from rea_model_adapter import object_schema
from rea_operations import Operation, OperationRegistry, Invocation, Authority
from rea_run_coordinator import RunCoordinator, local_discovery, local_read_recovery
from rea_orchestration import header_agent, minimal_header_agent, strings_agent, validation_agent
from rea_orchestrator import Task
from rea_task_store import RecoveryRequired

EMPTY = object_schema({})


def registry_for(tools=None, model=None, decision_policy=None,*,claim_profile=None,numerical_adjudication=None,context_policy=None):
    registry = OperationRegistry()
    if decision_policy is not None:
        from rea_quality_routing import register_routing_operations
        register_routing_operations(registry)
    from rea_lab_tshark import SCOPE
    from rea_lab_frida import SCOPE as FRIDA_SCOPE
    from rea_semantic import SCOPE as HYBRID_SCOPE
    scope=getattr(tools,'input_scope',None)
    if scope==HYBRID_SCOPE:
        from rea_hybrid_analysis import bootstrap
        workers=[('semantic_target',bootstrap)]
    elif scope==SCOPE:
        workers=[('capture',capture_agent),('capture_validate',capture_validation_agent)]
    elif scope==FRIDA_SCOPE:
        workers=[('frida_fixture',frida_fixture_agent),('frida_validate',frida_validation_agent)]
    else:
        workers=[('headers',header_agent),('strings',strings_agent),('validator',validation_agent)]
    for name, worker in workers:
        def handler(ctx, params, work=worker):return work(ctx)
        registry.register(Operation('core.'+name,'1',EMPTY,handler,discover=local_discovery,recover=local_read_recovery))
    if model is not None:
        from rea_claims import PARAMETERS, identity, verify
        decoder=claim_profile if claim_profile is not None else identity()
        if claim_profile is not None:
            from rea_claims import call_identity,decode_call_function
            if call_identity(decoder['procedures'])!=decoder:raise RecoveryRequired('Invalid explicit direct-call profile')
            registry.register(Operation('core.claim_decode','2',object_schema({'procedure':{'type':'string','enum':decoder['procedures']}}),
                lambda ctx,p:decode_call_function(ctx,p,decoder),discover=local_discovery,recover=None,
                verification='Exact ELF function bytes and pinned decoder; ambiguous read is not automatically repeated'))
        def verify_claim(ctx,params):return verify(ctx,params,decoder)
        if numerical_adjudication is not None:
            from rea_claims import adjudication_policy,observe,OBS_PARAMETERS,recover_observation,recover_comparison
            if numerical_adjudication!=adjudication_policy() or claim_profile is None:raise RecoveryRequired('Invalid observation policy/profile')
            registry.register(Operation('core.binary_observe','1',OBS_PARAMETERS,lambda ctx,p:observe(ctx,p,decoder),
                effect='compute',discover=local_discovery,recover=recover_observation,max_attempts=1,
                verification='Pinned target/ABI/input, complete bounded evaluation, durable observation; no model expected value'))
        registry.register(Operation('core.claim_verify','2' if numerical_adjudication is not None else '1',PARAMETERS,verify_claim,
            discover=local_discovery,recover=recover_comparison if numerical_adjudication is not None else local_read_recovery,
            max_attempts=1 if numerical_adjudication is not None else 2,
            verification='Target bytes, pinned independent decoder, declared ABI and bounded instruction evaluation'))
        capacity=bool(context_policy and context_policy.get('schema')=='rea.context-policy/3')
        from rea_context import recover_capacity_decision
        registry.register(Operation('agent.decision','2' if capacity else '1',object_schema({
            'role':{'type':'string','maxLength':64},'instruction':{'type':'string','maxLength':2500},
            'required_refs':{'type':'array','items':{'type':'integer','minimum':1},'maxItems':16},
            'constraints':{'type':'string','maxLength':4096}}),None,effect='compute',
            discover=local_discovery,recover=recover_capacity_decision if capacity else local_read_recovery,
            verification='JSON Schema, causal citations, model identity and persisted budget reservation'))
        registry.register(Operation('agent.review','1',EMPTY,None,effect='compute',discover=local_discovery,recover=local_read_recovery))
    if tools is not None:
        if hasattr(tools,'register_durable_operations'):
            tools.register_durable_operations(registry)
            return registry
        for name in OPERATIONS+tuple(IDA_OPERATIONS if tools.ida is not None else ()):
            schema = object_schema({'procedure':{'type':'string','maxLength':256}})
            native = name not in ('headers','strings')
            def execute(ctx,parameters,operation_name=name):
                return tools.execute(ctx,dict(operation=operation_name,**parameters))
            def discover(master, invocation, operation_name=name):
                result=local_discovery(master,invocation)
                result['admission']='configured dispatcher; native adapter still validates live state and acquires its own lease'
                if operation_name in IDA_OPERATIONS:
                    result['ready']=result['ready'] and not tools.ida.dirty.exists() and master.digest in tools.ida.targets
                    result['native_quarantine_preserved']=True
                return result
            # Native completion, children and session idleness must be reconciled independently.
            # No automatic replay until an adapter provides this attestation.
            registry.register(Operation('analysis.'+name,'1',schema,execute,
                effect='temporary' if native else 'read',
                resource='ida' if name in IDA_OPERATIONS else 'ghidra' if name=='ghidra_decompile' else name,
                discover=discover,recover=None if native else local_read_recovery,
                verification='existing adapter target/hash/provenance checks plus operation receipt',
                rollback='existing native cleanup/quarantine; never clear automatically'))
        # Explicitly retain sandbox opt-in. Capture recovery never starts/restores a VM implicitly.
        if tools.sandbox is not None:
            for name in ('sandbox_inspect','sandbox_capture'):
                def execute(ctx,parameters,operation_name=name):return tools.execute(ctx,dict(operation=operation_name,**parameters))
                registry.register(Operation('analysis.'+name,'1',object_schema({'profile':{'type':'string','maxLength':64}}),execute,
                    effect='sandbox',resource='sandbox',discover=local_discovery,
                    verification='existing profile/known-source/no-NIC/baseline gates',
                    rollback='existing SandboxManager cleanup and quarantine'))
    return registry


def local_authority(registry, selected_lab=None):
    from rea_lab_frida import OPERATION, PRIVILEGE
    privileges=['user']
    op=registry.operations.get('analysis.'+OPERATION)
    if op and op.effect=='instrumentation' and op.privilege==PRIVILEGE:
        privileges.append(PRIVILEGE)
    operations=list(registry.operations)
    grants={'local':{'operations':operations,'privileges':privileges}}
    if selected_lab is not None:
        remote=[name for name in operations if name.startswith(('analysis.', 'lab.guest.'))]
        grants['local']['operations']=[name for name in operations if name not in remote]
        remote_privs=['user']
        for name in remote:
            rop=registry.operations.get(name)
            if rop is not None and rop.privilege not in remote_privs:
                remote_privs.append(rop.privilege)
        grants[selected_lab]={'operations':remote,'privileges':remote_privs}
    return Authority('local-operator',grants)


def static_tasks():
    return [Task('headers',header_agent,alternative=minimal_header_agent,invocation=Invocation('core.headers')),
            Task('strings',strings_agent,invocation=Invocation('core.strings')),
            Task('validator',validation_agent,('headers','strings'),invocation=Invocation('core.validator'))]


def capture_framing(ctx):
    from rea_pcap import MAX_BYTES, inspect_capture
    with ctx.path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    if hashlib.sha256(raw).hexdigest() != ctx.master.digest:
        raise ValueError('Capture SHA256 changed')
    return inspect_capture(raw, ctx.check)


def capture_agent(ctx):
    from rea_lab_tshark import SCOPE
    format_name, frames = capture_framing(ctx)
    return ctx.publish('capture_framing', dict(input_scope=SCOPE, format=format_name, packets=len(frames),
                                                target_sha256=ctx.master.digest))


def capture_validation_agent(ctx):
    format_name, frames = capture_framing(ctx)
    times = [frame.epoch_ns for frame in frames]
    time_range = [min(times), max(times)] if times else None
    checks = []
    for observation in ctx.evidence('packet_capture_observation'):
        result = observation['payload']['result']
        checks.append(dict(evidence_ref=observation['id'],
            framing_matches=(result['format'], result['packets'], result['capture_time_ns'])
                            == (format_name, len(frames), time_range)))
    return ctx.publish('capture_validation', dict(format=format_name, packets=len(frames),
        capture_time_ns=time_range, observation_checks=checks,
        coverage='Input SHA256 and frame metadata; protocol decoding is outside this check.'),
        [item['evidence_ref'] for item in checks])


def frida_fixture_agent(ctx):
    from rea_lab_frida import FIXTURE_HASHES, FUNCTION, fixture_cases
    if ctx.master.digest not in FIXTURE_HASHES:
        raise ValueError('Only the reviewed Frida fixture is authorized')
    return ctx.publish('frida_fixture_baseline',dict(target_sha256=ctx.master.digest,function=FUNCTION,
        expected_calls=[list(x) for x in fixture_cases(ctx.master.digest)],source='reviewed fixture source and pinned executable'))


def frida_validation_agent(ctx):
    from rea_lab_frida import KIND, verify_result
    baseline=ctx.evidence('frida_fixture_baseline')[0]
    checks=[]
    for event in ctx.evidence(KIND):
        result=event['payload']['result']
        verify_result(result,event['payload']['provenance']['operation_identity']['operation_id'],ctx.master.digest)
        checks.append(dict(observation=event['id'],fixture_and_cleanup_match=True))
    return ctx.publish('frida_trace_validation',dict(checks=checks,scope='owned fixture calls and lifecycle'),
        [baseline['id'],*(x['observation'] for x in checks)])


def configuration_for(tools=None, model=None, goal=None, rounds=2,task_contract=None):
    config = dict(goal=goal,rounds=rounds)
    if task_contract is not None:
        from rea_task_contract import TaskContract
        config['task_contract']=TaskContract.parse(task_contract).document
    if model is not None:
        from rea_claims import identity
        config.update(model=model.identity,claim_validator=identity())
    if tools is not None:
        if hasattr(tools,'hybrid_identity'):
            config['hybrid']=tools.hybrid_identity
            return config
        if hasattr(tools,'worker_identity'):
            config['lab_worker']=tools.worker_identity
            return config
        if hasattr(tools,'native_identity'):
            config['native_backend']=tools.native_identity
            return config
        engine=Path(tools.engine)
        config['engine']={'path':str(engine.resolve()),'sha256':hashlib.sha256(engine.read_bytes()).hexdigest()}
        from rea_analysis import engine_identity
        config['analysis_toolchain_identity']=engine_identity(tools.engine)
        if tools.ida is not None:
            ida=tools.ida
            config['ida']=dict(key=ida.key,targets=ida.targets,allow_open=ida.allow_open,state=str(ida.state.resolve()))
            if ida.instances:config['ida']['instances']=ida.instances
            if getattr(ida,'input_paths',None):config['ida']['input_paths']=ida.input_paths
        if tools.sandbox is not None:
            # Operator must keep the same profiles; this is a fingerprint, not a secret export.
            from dataclasses import asdict
            config['sandbox_profiles']={k:asdict(v) for k,v in tools.sandbox.profiles.items()}
    return config


def analyze_durable(target, state, *, resume=None, timeout=120, wall_seconds=86400):
    from rea_orchestrator import EvidenceStore
    target, state = Path(target).resolve(strict=True),Path(state).absolute()
    for suffix in ('','-journal','-wal','-shm'):
        candidate=Path(str(state)+suffix)
        if candidate.exists() and candidate.samefile(target):raise ValueError('Target/state collision')
    store=EvidenceStore(state)
    coordinator=None
    try:
        registry=registry_for()
        coordinator=RunCoordinator(target,store,registry,local_authority(registry),run_id=resume,
                                   window_seconds=timeout,wall_seconds=wall_seconds)
        try:
            report=coordinator.master.run(static_tasks())
        except RecoveryRequired as exc:
            report=dict(run_id=coordinator.run_id,target_sha256=coordinator.master.digest,
                        status='paused',reason=str(exc),tasks={k:v['state'] for k,v in coordinator.journal.tasks(coordinator.run_id).items()},
                        evidence=store.read(coordinator.run_id,coordinator.master.digest))
        coordinator.close(completed=report['status']=='completed',reason=report.get('reason') or 'Static workflow completed')
        report['durable_state']=coordinator.journal.run(coordinator.run_id)['state']
        return report
    finally:
        if coordinator is not None:coordinator.close()
        store.close()
