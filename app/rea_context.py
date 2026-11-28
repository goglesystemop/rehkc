"""Opt-in deterministic views of EXISTING evidence and decision checkpoints.

No model, embeddings, storage, credentials, router or inference. Summaries are
source-linked views, never new independent evidence or authority.
"""
import copy,json
from pathlib import Path
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired
from rea_task_contract import procedure_identity
from rea_ghidra_diagnostics import KIND as LOCAL_GHIDRA_DIAGNOSTIC

LEGACY_POLICY=dict(schema='rea.context-policy/1',algorithm='relevance-v1',max_evidence=24,excerpt_chars=850,safety_bytes=512)
POLICY=dict(LEGACY_POLICY,schema='rea.context-policy/2',algorithm='relevance-lifecycle-v2')
SCHEMA='rea.context-manifest/2'
CAPACITY_SCHEMA='rea.context-manifest/3'
CAPACITY_CERTIFICATE_V1='rea.capacity-certificate/1'
CAPACITY_CERTIFICATE_V2='rea.capacity-certificate/2'
EXCLUDED={'model_request','model_provider_event','inference_terminal_v2','inference_outcome_v2',
          'inference_assurance_phase_v3','task_started','task_finished'}


def capacity_policy(notes_inline_for=()):
    return dict(schema='rea.context-policy/3',algorithm='provenance-views-v1',safety_bytes=512,
        max_evidence=23,analytic_limit=3600,audit_limit=900,notes_inline_for=list(notes_inline_for))


def policy(value):
    if isinstance(value,dict) and value.get('schema')=='rea.context-policy/3':
        roles=value.get('notes_inline_for',[])
        if (not isinstance(roles,list) or len(set(roles))!=len(roles) or
                any(r not in ('planner','analyst','analyst-review','critic') for r in roles) or value!=capacity_policy(roles)):
            raise RecoveryRequired('Unsupported capacity policy')
    elif value not in (POLICY,LEGACY_POLICY):raise RecoveryRequired('Unsupported context policy; no legacy downgrade')
    return copy.deepcopy(value)


def adapter_for(model,role):
    # RoleModels owns the immutable selection. Generic/hybrid adapters keep their
    # conservative envelope; this function does not select a different model.
    expected=getattr(model,'expected',None)
    return expected(role) if callable(expected) else model


def budget_for(model,role,configuration=None):
    adapter=adapter_for(model,role);identity=adapter.identity
    context=adapter.context;output=adapter.output_tokens
    snapshot=identity.get('decision_binding',{}).get('capability_snapshot',{})
    # Existing opt-in Responses/native adapters carry their pinned observed
    # profile directly; metadata is not an enforcement or fresh-readiness claim.
    profile=getattr(adapter,'profile',None)
    if isinstance(profile,dict) and 'capability_snapshot' in profile:
        from rea_model_capabilities import validate_profile
        validate_profile(profile)
        if (profile['model']!=identity.get('model') or profile['provider']!=identity.get('provider')
                or profile['capability_sha256']!=identity.get('capability_sha256')):
            raise RecoveryRequired('Adapter context profile identity mismatch')
        snapshot=profile['capability_snapshot']
    if configuration and configuration.get('role_policy',{}).get('schema') in ('rea.role-policy/2','rea.role-policy/3'):
        p=configuration['role_policy'];profile=p['profiles'][p['roles'][role]['profile']]
        from rea_model_capabilities import validate_profile
        validate_profile(profile)
        if profile['model']!=identity.get('model') or profile['provider']!=identity.get('provider'):
            raise RecoveryRequired('Selected context profile differs from assigned adapter')
        snapshot=profile['capability_snapshot']
    if not snapshot:snapshot=identity.get('sdk',{}).get('snapshot',{}).get('info',{})
    loaded=snapshot.get('loaded_context',snapshot.get('contextLength'))
    maximum=snapshot.get('max_context')
    if type(context) is not int or type(output) is not int or context<=output+POLICY['safety_bytes']:
        raise RecoveryRequired('Invalid selected adapter context/output budget')
    if loaded is not None and (type(loaded) is not int or loaded<context):raise RecoveryRequired('Adapter exceeds loaded context')
    return dict(adapter_sha256=fingerprint(identity),client_context=context,loaded_context=loaded,
        declared_max_context=maximum,output_reservation=output,safety_bytes=POLICY['safety_bytes'],
        input_limit=context-output-POLICY['safety_bytes'],accounting='conservative serialized UTF-8 bytes; not exact tokens',
        reasoning_savings=0)


def messages(system,inputs):
    options=dict(ensure_ascii=False,sort_keys=True)
    if inputs.get('context_serialization')=='compact-json/1':options['separators']=(',',':')
    return [dict(role='system',content=system),dict(role='user',content=json.dumps(inputs,**options))]


def cost(system,inputs,schema):
    return len(json.dumps(messages(system,inputs)).encode())+len(json.dumps(schema).encode())


def shape(value):
    """Typed structural keys only; untrusted prose never supplies instructions."""
    symbols=set();arguments=set();modules=set()
    def visit(v):
        if isinstance(v,dict):
            for k,x in v.items():
                if k in ('procedure','address','rva','symbol','name') and isinstance(x,str):
                    try:symbols.add(procedure_identity(x))
                    except ValueError:pass
                if k in ('arguments','input') and isinstance(x,(list,int)):
                    arguments.add(fingerprint(x if isinstance(x,list) else [x]))
                if k in ('module','module_name') and isinstance(x,str):modules.add(x.casefold())
                visit(x)
        elif isinstance(v,list):
            for x in v:visit(x)
    visit(value)
    return symbols,arguments,modules


def rank(entries,contract,role,required,module,*,lifecycle=False):
    functions=contract.document['functions'] if contract else []
    symbols=set(contract.procedures) if contract else set();args={fingerprint(r['arguments']) for r in functions}
    ids={e['id']:e for e in entries}
    for e in entries:
        if any(type(p) is not int or p not in ids or p>=e['id'] for p in e['parents']):
            raise RecoveryRequired('Missing/noncausal/foreign evidence dependency')
    required=set(required)
    if not required<=set(ids):raise RecoveryRequired('Required evidence missing or belongs to another run/target')
    # Preserve the provenance/dependency closure of mandatory refs, including
    # authenticated Lab imports. Nested remote run IDs are not local authority.
    stack=list(required)
    while stack:
        e=ids[stack.pop()]
        if e['kind']==LOCAL_GHIDRA_DIAGNOSTIC:
            raise RecoveryRequired('Local Ghidra diagnostics cannot enter model context')
        for parent in e['parents']:
            if parent not in ids or parent>=e['id']:raise RecoveryRequired('Missing/noncausal evidence dependency')
            if parent not in required:required.add(parent);stack.append(parent)
    rows=[]
    for e in entries:
        if e['kind']==LOCAL_GHIDRA_DIAGNOSTIC:continue
        if e['kind'] in EXCLUDED and e['id'] not in required and not (lifecycle and (e['kind'] in LIFECYCLE or negative(e['payload']))):continue
        found,inputs,modules=shape(e['payload']);score=0;why=[]
        def add(n,reason):
            nonlocal score
            score+=n;why.append(reason)
        related=bool(found&symbols)
        if e['id'] in required:add(10000,'mandatory_or_dependency')
        if related:add(180,'task_function_or_address')
        if related and inputs&args:add(100,'task_arguments')
        if module.casefold() in modules:add(35,'target_module')
        if required.intersection(e['parents']):add(40,'task_dependency')
        if e['kind'] in ('claim_verdict','validation','semantic_differential','static_engine_comparison','debug_counterexample'):
            add((95 if role in ('critic','analyst-review') else 45) if related else 8,'validation_or_comparison')
        if e['kind'] in ('tool_failure','strategy_change','sandbox_refused','narrative_audit'):
            add((90 if role=='planner' else 65) if related else 5,'failure_or_strategy')
        if related and e['kind'] in ('tool_result','static_provider_observation','dynamic_observation'):add(50,'direct_observation')
        if related and isinstance(e['payload'],dict) and e['payload'].get('status') in ('refuted','contradicted','failed'):add(100,'negative_finding')
        rows.append(dict(entry=e,score=score,reasons=why or ['bounded_recent_context'],mandatory=e['id'] in required))
    # Stable ties prefer newer evidence; mandatory refs retain deterministic ID order.
    rows.sort(key=lambda r:(not r['mandatory'],-r['score'], -r['entry']['id']))
    return rows


LIFECYCLE={'plan','task_started','task_finished','task_completed','run_finished','task_replayed'}


def negative(value):
    if isinstance(value,dict):
        if value.get('ok') is False or value.get('decision_accepted') is False or value.get('isError') is True:return True
        if type(value.get('exit_code')) is int and value['exit_code']!=0:return True
        if any(isinstance(value.get(k),str) and value[k] in ('unknown','unresolved','failed','refuted','contradicted','negative','terminal_rejected','terminal_not_accepted','approval_required','insufficient') for k in ('status','state','assessment','kind','phase')):return True
        if value.get('error') or value.get('reason') and value.get('state')!='completed':return True
        return any(negative(v) for v in value.values())
    return isinstance(value,list) and any(negative(v) for v in value)


def lifecycle_filter(rows,entries,tasks):
    """Classify operational candidates, then protect causal/semantic connections.
    Names identify candidates only, never establish that a record is disposable.
    """
    byid={e['id']:e for e in entries};edges={i:set(e['parents']) for i,e in byid.items()}
    def refs(v):
        found=set()
        if isinstance(v,dict):
            for k,x in v.items():
                if k in ('evidence_ref','source_decision','receipt') and type(x) is int and x in byid:found.add(x)
                elif k in ('evidence_refs','proof_refs','tool_refs') and isinstance(x,list):found.update(i for i in x if type(i) is int and i in byid)
                elif k in ('task','task_id') and isinstance(x,str) and x in tasks and tasks[x]['receipt'] in byid:found.add(tasks[x]['receipt'])
                found.update(refs(x))
        elif isinstance(v,list):
            for x in v:found.update(refs(x))
        return found
    for i,e in byid.items():edges[i].update(refs(e['payload']))
    seeds={r['entry']['id'] for r in rows if r['entry']['kind'] not in LIFECYCLE or r['mandatory'] or r['score']>0 or negative(r['entry']['payload'])}
    # Undirected connectivity preserves both a required ancestor and a lifecycle
    # child carrying a receipt/dependency reference. No model text is executed.
    for i,parents in list(edges.items()):
        for p in list(parents):edges[p].add(i)
    protected=set(seeds);todo=list(seeds)
    while todo:
        for i in edges[todo.pop()]:
            if i not in protected:protected.add(i);todo.append(i)
    kept=[];audit=[]
    for row in rows:
        e=row['entry'];retain=e['id'] in protected
        if e['kind'] in LIFECYCLE:
            reason=('mandatory_or_semantic' if row['mandatory'] or row['score']>0 or negative(e['payload']) else 'causal_dependency_or_receipt_link') if retain else 'unlinked_operational_lifecycle'
            audit.append(dict(id=e['id'],kind=e['kind'],source_sha256=e['source_sha256'],kept=retain,reason=reason))
        if retain:kept.append(row)
    return kept,audit


def working_state(c,entries,selected):
    byid={e['id']:e for e in entries};state={k:[] for k in ('completed','open_questions','conflicts','rejected_hypotheses','next_tasks')}
    for row in selected:
        e=row['entry'];kind=e['kind'];p=e['payload'] if isinstance(e['payload'],dict) else {};ref=dict(evidence_refs=[e['id']])
        if kind=='claim_verdict' and p.get('status')=='refuted':state['rejected_hypotheses'].append(dict(ref,status='refuted',source_decision=p.get('source_decision')))
        if kind in ('static_engine_comparison','debug_counterexample') or (kind=='claim_verdict' and p.get('status')=='refuted'):
            state['conflicts'].append(dict(ref,status=p.get('status','requires_inspection'),independent_proof=False))
        if kind=='agent_decision' and p.get('decision',{}).get('assessment')=='insufficient':
            state['open_questions'].append(dict(ref,status='model_report_not_verified'))
        if kind=='tool_failure':state['open_questions'].append(dict(ref,status='tool_failure'))
    tasks=c.journal.tasks(c.run_id)
    for key,t in tasks.items():
        if t['state']=='completed' and t['receipt'] in byid:
            c.journal.receipt(c.run_id,key)  # existing integrity checks, no new verifier
            state['completed'].append(dict(task=key,spec_sha256=t['digest'],evidence_refs=[t['receipt']]))
        elif t['state']!='completed':
            state['next_tasks'].append(dict(task=key,state=t['state'],spec_sha256=t['digest'],status='journal_state_not_execution_evidence'))
    row=c.journal.run(c.run_id)
    state['remaining_budget']={k:max(0,v-row['consumed'][k]) for k,v in row['budgets'].items()}
    state['truncated']={k:len(v)>16 for k,v in state.items() if isinstance(v,list)}
    for k in state['truncated']:state[k]=state[k][:16]
    state['independent_evidence']=False
    return state


def build(loop,role,key,inputs,schema,required):
    if loop.context_policy.get('schema')=='rea.context-policy/3':return build_capacity(loop,role,key,inputs,schema,required)
    from rea_decision_repair import constrain_citations
    c=loop.coordinator;pol=policy(loop.context_policy)
    cfg=c.journal.run(c.run_id)['document']['configuration']['configuration']
    budget=budget_for(loop.model,role,cfg)
    entries=loop.master.store.read(c.run_id,loop.master.digest,provenance=True)
    modern=pol==POLICY
    ranked=rank(entries,loop.contract,role,required,loop.master.path.name,**({'lifecycle':True} if modern else {}))
    audit=[]
    if modern:ranked,audit=lifecycle_filter(ranked,entries,c.journal.tasks(c.run_id))
    mandatory=[r for r in ranked if r['mandatory']];others=[r for r in ranked if not r['mandatory']]
    base=copy.deepcopy(inputs);base['evidence']=[]
    def project(rows):
        result=copy.deepcopy(base)
        ids=[r['entry']['id'] for r in rows]
        try:result['evidence']=loop.snapshot(entries=entries,selection=ids)
        except (KeyError,TypeError,AttributeError) as exc:raise RecoveryRequired('Malformed context evidence projection') from exc
        # Policy uses exactly the existing bounded projector, not a text repair.
        sch=copy.deepcopy(schema);constrain_citations(sch,ids)
        return result,sch
    selected=list(mandatory);body,sch=project(selected)
    if cost(loop.policy,body,sch)>budget['input_limit']:raise RecoveryRequired('Mandatory context does not fit; nothing silently removed')
    for row in others:
        if len(selected)>=max(pol['max_evidence'],len(mandatory)):break
        candidate,cs=project(selected+[row])
        if cost(loop.policy,candidate,cs)<=budget['input_limit']:
            selected.append(row);body,sch=candidate,cs
    if not selected:raise RecoveryRequired('No admissible context evidence')
    projected={e['id']:e for e in body['evidence']}
    manifest=dict(schema=SCHEMA if modern else 'rea.context-manifest/1',policy=pol,role=role,run=c.run_id,target_sha256=loop.master.digest,
        task=key,task_contract_sha256=loop.contract.digest if loop.contract else None,
        high_water=max((e['id'] for e in entries),default=0),budget=budget,
        reservation=(dict(policy=c.model_request_budget,source='each serialized metered provider request')
            if c.model_request_budget else
            dict(model_calls=1,tokens=(4 if getattr(loop.model,'cloud',None) is not None else 2)*
                (budget['client_context']+budget['output_reservation']),source='existing decision issue checkpoint; not an extra reservation')),
        used_input_bytes=cost(loop.policy,body,sch),serialized_input_sha256=fingerprint(dict(messages=messages(loop.policy,body),schema=sch)),
        evidence=[dict(id=r['entry']['id'],source_sha256=r['entry']['source_sha256'],parents=r['entry']['parents'],
            score=r['score'],reasons=r['reasons'],mandatory=r['mandatory'],
            excerpt=dict(projector=getattr(loop,'projection_identity','LlmAnalysis.snapshot/1'),start=0,
                end=(len(json.dumps(projected[r['entry']['id']]['data_excerpt'],ensure_ascii=False,sort_keys=True,separators=(',',':')).encode())
                     if isinstance(projected[r['entry']['id']]['data_excerpt'],dict) else len(projected[r['entry']['id']]['data_excerpt'])),
                truncated=projected[r['entry']['id']]['truncated'],sha256=fingerprint(projected[r['entry']['id']]))) for r in selected],
        working_state=working_state(c,entries,selected))
    for row in manifest['evidence']:
        if isinstance(projected[row['id']]['data_excerpt'],dict):row['excerpt']['representation']='json-object/1'
    if modern:manifest['candidate_filter']=dict(schema='rea.lifecycle-filter/1',records=audit)
    manifest['working_sources']=[dict(id=i,source_sha256=next(e['source_sha256'] for e in entries if e['id']==i),
                                    parents=next(e['parents'] for e in entries if e['id']==i))
        for i in sorted({i for rows in manifest['working_state'].values() if isinstance(rows,list)
            for row in rows for i in row.get('evidence_refs',[])})]
    return dict(inputs=body,schema=sch,context_manifest=manifest,context_manifest_sha256=fingerprint(manifest))


def verify(loop,role,key,frozen):
    if loop.context_policy.get('schema')=='rea.context-policy/3':return verify_capacity(loop,role,key,frozen)
    """Validate persisted selection, NEVER rerank or incorporate newer evidence."""
    m=frozen.get('context_manifest');c=loop.coordinator
    if not isinstance(m,dict) or fingerprint(m)!=frozen.get('context_manifest_sha256'):raise RecoveryRequired('Context manifest integrity mismatch')
    cfg=c.journal.run(c.run_id)['document']['configuration']['configuration']
    expected_schema=SCHEMA if loop.context_policy==POLICY else 'rea.context-manifest/1'
    if (m['schema']!=expected_schema or m['policy']!=policy(loop.context_policy) or m['run']!=c.run_id or m['target_sha256']!=loop.master.digest
            or m['role']!=role or m['task']!=key or m['task_contract_sha256']!=(loop.contract.digest if loop.contract else None)
            or m['budget']!=budget_for(loop.model,role,cfg)):raise RecoveryRequired('Immutable context scope changed')
    entries=loop.master.store.read(c.run_id,loop.master.digest,through=m['high_water'],provenance=True);byid={e['id']:e for e in entries}
    for e in m['evidence']+m['working_sources']:
        if e['id'] not in byid or byid[e['id']]['source_sha256']!=e['source_sha256']:raise RecoveryRequired('Context source missing/changed/foreign')
    if any(row['parents']!=byid[row['id']]['parents'] for row in m['evidence']+m['working_sources']):raise RecoveryRequired('Context provenance parents changed')
    if frozen['inputs'].get('target_sha256')!=loop.master.digest or frozen['inputs'].get('role')!=role:
        raise RecoveryRequired('Frozen request scope differs from manifest')
    if loop.contract:
        task=frozen['inputs'].get('task_contract',{})
        if (task.get('document')!=loop.contract.document or task.get('sha256')!=loop.contract.digest
                or task.get('evidence_ref')!=loop.contract_ref):raise RecoveryRequired('Frozen TaskContract differs from context scope')
    ids=[e['id'] for e in m['evidence']]
    if any(e['excerpt']['projector']!=getattr(loop,'projection_identity','LlmAnalysis.snapshot/1') for e in m['evidence']):
        raise RecoveryRequired('Pinned context projector changed')
    # No algorithm re-execution: just re-project the pinned original source IDs.
    actual=loop.snapshot(entries=entries,selection=ids)
    if actual!=frozen['inputs']['evidence'] or len(set(ids))!=len(ids):raise RecoveryRequired('Frozen evidence excerpts changed')
    if any(fingerprint(e)!=row['excerpt']['sha256'] for e,row in zip(actual,m['evidence'])):raise RecoveryRequired('Excerpt hash mismatch')
    req=frozen['inputs'].get('decision_constraints',{}).get('required_evidence_refs',[])
    if not set(req)<=set(ids):raise RecoveryRequired('Required evidence lost from context')
    if (fingerprint(dict(messages=messages(loop.policy,frozen['inputs']),schema=frozen['schema']))!=m['serialized_input_sha256']
            or cost(loop.policy,frozen['inputs'],frozen['schema'])!=m['used_input_bytes']
            or m['used_input_bytes']>m['budget']['input_limit']):raise RecoveryRequired('Frozen context serialization/budget changed')
    return frozen


class CapacityRejected(Exception):
    """Known LOCAL rejection, never evidence that a sent request was lost."""
    def __init__(self,report):
        super().__init__(report['reason']);self.report=report


def encoded_view_bytes(value):
    # Same inner compact JSON + outer string escaping as messages()/cost().
    return len(json.dumps(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'))).encode())-2


def capacity_implementation():
    import hashlib
    root=Path(__file__).parent
    return fingerprint({n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in
        ('rea_context.py','rea_multistage.py','rea_task_contract.py','rea_llm_orchestration.py','rea_decision_repair.py')})


def capacity_base(inputs):
    names=('target_sha256','goal','role','instruction','context_serialization','task_contract',
        'phase_handoff','phase_handoff_sha256','decision_constraints','critic_scope')
    return {k:copy.deepcopy(inputs[k]) for k in names if k in inputs}


def capacity_marker_limits(role, ids):
    from rea_multistage import capacity_project

    # Each witness has the largest permitted decimal width. False is the
    # longer JSON boolean; the real operator seed uses True.
    witnesses = [
        dict(id=ids[0], kind='analysis_request', source_sha256='f'*64,
             payload=dict(source_and_oracle_withheld=False)),
        dict(id=ids[1], kind='task_contract', source_sha256='f'*64, payload={}),
    ]
    cards = capacity_project(witnesses, role)
    body = dict(context_serialization='compact-json/1', evidence=[])
    empty = cost('', body, {})
    limits = {
        card['kind']: cost('', dict(body, evidence=[card]), {}) - empty
        for card in cards
    }
    # The empty array already pays for both brackets. Inserting both cards
    # adds one comma, which the full evidence array allowance pays for.
    if cost('', dict(body, evidence=cards), {}) - empty != sum(limits.values()) + 1:
        raise RecoveryRequired('Marker serialization does not match the evidence array bound')
    return limits


def capacity_certificate(case, *, cloud_fixed_cost=None):
    """Pure symbolic byte bound, NOT fabricated evidence or an inference.

    Every schema-valid model string is included or source-referenced. Native
    analytic and audit groups have explicit capacity-admission envelopes; raw
    larger outputs stay stored, but cannot proceed to another inference.
    """
    from rea_llm_orchestration import decision_schema
    from rea_model_adapter import object_schema
    from rea_multistage import capacity_handoff,capacity_project,CAPACITY_POLICY as system,capacity_instruction,capacity_prompt_version
    from rea_claims import ABI, PE_METHOD
    from rea_narrative import attribution_version
    from rea_task_contract import TaskContract
    attribution_version(case)
    if isinstance(case.get('claim_validator'),dict) and case['claim_validator'].get('method')==PE_METHOD:
        raise RecoveryRequired('Capacity certificate supports only SysV AMD64 ELF scope')
    pol=policy(case['context_policy']);tc=TaskContract.parse(case['task_contract'],case['digest'])
    certificate_schema = case.get('capacity_certificate_schema', CAPACITY_CERTIFICATE_V1)
    prompt_version = capacity_prompt_version(case.get('multistage_prompt'))
    if certificate_schema not in (CAPACITY_CERTIFICATE_V1, CAPACITY_CERTIFICATE_V2):
        raise RecoveryRequired('Unsupported capacity certificate schema')
    if (pol['schema']!='rea.context-policy/3' or len(tc.procedures)!=6 or len(tc.document['functions'])!=3 or
            any(len(f['arguments'])!=1 for f in tc.document['functions'])):raise RecoveryRequired('Unsupported predictive scope')
    context=case['context'];output=case['output'];limit=context-output-pol['safety_bytes']
    if type(context) is not int or type(output) is not int or limit<=0:raise RecoveryRequired('Invalid predictive budget')
    maximum_id=case.get('evidence_id_limit',2**63-1)
    if type(maximum_id) is not int or not 32<=maximum_id<=2**63-1:raise RecoveryRequired('Invalid evidence ID envelope')
    # Distinct symbolic IDs must ALL have the maximum decimal width. Taking
    # 1024..993 would undercount several future four-digit IDs. These are size
    # witnesses, never real evidence IDs or schema values sent to a provider.
    symbolic_ceiling=10**len(str(maximum_id))-1
    ids=list(range(symbolic_ceiling,symbolic_ceiling-32,-1));proc=max((f['procedure'] for f in tc.document['functions']),key=len)
    longest=max(tc.procedures,key=len);arg=max((f['arguments'] for f in tc.document['functions']),key=lambda a:len(json.dumps(a)))
    agents=[]
    for j,role in enumerate(('planner','analyst','analyst-review')):
        # Planner has no analytical/validation refs: any nonempty claim set is
        # rejected by the existing claim-citation admission before continuation.
        claims=[] if role=='planner' else [dict(kind='function_return',abi=ABI,procedure=proc,arguments=arg,expected_return=-(2**31),evidence_refs=ids[:16]) for _ in range(3)]
        decision=dict(assessment='insufficient',actions=[dict(operation='ghidra_decompile',procedure=longest)]*6 if role=='planner' else [],
            claims=claims,evidence_refs=ids[:16],rationale='\U0001f642'*600,hypotheses=['\U0001f642'*240]*3,missing_requirements=['\U0001f642'*240]*4)
        agents.append(dict(id=ids[j],kind='agent_decision',source_sha256='f'*64,payload=dict(role=role,decision=decision)))
    observations=[]
    for j in range(3):
        observations.append(dict(id=ids[3+j],kind='binary_function_observation',source_sha256='f'*64,payload=dict(
            subject=dict(abi=ABI,procedure=proc,arguments=arg),status='unsupported',observed_return=-(2**31),
            scope='declared-ABI, single-input, enrolled bounded static direct calls; not execution or whole-program proof',reason='symbolic diagnostic')))
    comparisons=[]
    for j in range(6):
        source=agents[1+j//3];obs=observations[j%3]
        comparisons.append(dict(id=ids[6+j],kind='claim_verdict',source_sha256='f'*64,payload=dict(
            source_decision=source['id'],claim_index=j%3,claim=source['payload']['decision']['claims'][j%3],
            observation_ref=obs['id'],status='unsupported',observed_return=-(2**31),scope=obs['payload']['scope'])))
    schema=decision_schema(claim_abis=(ABI,));schema['properties']['actions'].update(maxItems=6,items=object_schema(dict(
        operation={'type':'string','enum':['ghidra_decompile']},procedure={'type':'string','enum':tc.procedures})))
    result=[]
    for role in ('planner','analyst','analyst-review','critic'):
        sch=tc.decision_schema(schema)
        if role!='planner':sch['properties']['actions']['maxItems']=0
        from rea_decision_repair import constrain_citations
        constrain_citations(sch,ids[:pol['max_evidence']])
        # Symbolic rows are NEVER published or offered as actual evidence.
        structured=capacity_project([*agents,*observations,*comparisons],role,role in pol['notes_inline_for'])
        roots=ids[16:26];hand=capacity_handoff(role,ids[0],ids[16:22],ids[3:12],ids[27:31])
        # Reaching these phases requires six admitted engine observations.
        # Missing/foreign native sources stop BEFORE inference (checked below).
        missing=['independent_verifier_conflict']
        from rea_operations import canonical
        missing += ['function_input_proof:'+canonical(f) for f in tc.document['functions']]
        body=dict(target_sha256=case['digest'],goal=case['goal'],role=role,instruction=capacity_instruction(role,prompt_version),
            context_serialization='compact-json/1',task_contract=dict(document=tc.document,sha256=tc.digest,evidence_ref=ids[-1]),
            phase_handoff=hand,phase_handoff_sha256='f'*64,decision_constraints=dict(allowed_actions=[] if role!='planner' else None,required_evidence_refs=roots),
            source_snapshot_sha256='f'*64,evidence=[])
        if role=='critic':body['critic_scope']=dict(assessment_scope='finite_task_contract',goal_verified=False,
            contract_coverage=dict(contract_sha256=tc.digest,satisfied=False,missing=missing))
        fixed=cost(system,body,sch) if cloud_fixed_cost is None else cloud_fixed_cost(system,body,sch)
        # Analytic/audit envelopes include their complete projected entry bytes.
        structured_bound=sum(encoded_view_bytes(v) for v in structured)
        marker_limits = capacity_marker_limits(role, ids) if certificate_schema == CAPACITY_CERTIFICATE_V2 else None
        marker_upper = sum(marker_limits.values()) if marker_limits is not None else 400
        separators = pol['max_evidence'] - 1
        analytic_envelope=pol['analytic_limit']
        if cloud_fixed_cost is not None:
            from rea_cloud_reference import analytic_limit
            analytic_envelope=analytic_limit(role)
        upper=fixed+structured_bound+analytic_envelope+pol['audit_limit']+marker_upper+separators
        phase=dict(role=role,fixed_bytes=fixed,structured_upper_bytes=structured_bound,
            analytic_envelope=analytic_envelope,audit_envelope=pol['audit_limit'],other_markers_upper=marker_upper,
            upper_input_bytes=upper,input_limit=limit,passed=upper<=limit)
        if marker_limits is not None:
            phase.update(marker_card_limits=marker_limits, evidence_array_separators_upper=separators)
        result.append(phase)
    return dict(schema=certificate_schema,case_sha256=fingerprint(case),implementation_sha256=capacity_implementation(),
        policy=pol,phases=result,passed=all(r['passed'] for r in result),
        guarantee='All schema-valid projected model decisions plus explicitly capacity-admitted analytic/audit groups; not guaranteed native output size or model correctness',
        planner_claim_continuation='nonempty claims rejected by existing analytical-ref admission',
        phase_precondition='All six task-bound Ghidra observations before Analysis/Review/Critic; missing sources reject locally',
        evidence_id_limit=maximum_id,symbolic_id_ceiling=symbolic_ceiling,symbolic=True,real_inference=0)


def local_closure(loop,entries):
    c=loop.coordinator;byid={e['id']:e for e in entries}
    for e in entries:
        if e['run']!=c.run_id or e['target']!=loop.master.digest or any(i not in byid or i>=e['id'] for i in e['parents']):raise RecoveryRequired('Foreign/noncausal local closure')
    pins=[dict(id=e['id'],kind=e['kind'],agent=e['agent'],parents=e['parents'],source_sha256=e['source_sha256']) for e in entries]
    completed=[]
    for key,t in c.journal.tasks(c.run_id).items():
        if t['state']=='completed' and t['receipt'] in byid:
            c.journal.receipt(c.run_id,key)
            completed.append(dict(task=key,receipt=t['receipt'],spec_sha256=t['digest']))
    return dict(sources=pins,completed_receipts=completed)


def capacity_visible(entries,inputs,required,contract_ref):
    byid={e['id']:e for e in entries};h=inputs['phase_handoff']
    visible=set(required)|{contract_ref}|set(h['validation_refs'])|set(h['audit_refs'])
    for i in list(visible):
        if i not in byid:raise RecoveryRequired('Visible source missing')
        e=byid[i]
        if e['kind']=='claim_verdict':visible.add(e['payload']['source_decision'])
        if e['kind']=='narrative_audit':visible.add(e['payload']['target_source'])
    if not visible<=set(byid):raise RecoveryRequired('Visible decision source missing')
    return [e for e in entries if e['id'] in visible]


def capacity_marker_sources_match(loop, role, rows):
    from rea_multistage import analysis_request_payload

    # Only the coordinator's checkpointed contract and (for Planner) seed
    # can contribute these kinds. Unselected journal rows still stay local.
    c = loop.coordinator
    expected = {'task_contract': ('task-contract', dict(
        document=loop.contract.document, contract_sha256=loop.contract.digest))}
    if role == 'planner':
        expected['analysis_request'] = ('multistage-request', analysis_request_payload(loop.contract))
    markers = [row for row in rows if row['kind'] in ('task_contract', 'analysis_request')]
    if len(markers) != len(expected) or {row['kind'] for row in markers} != set(expected):
        return False
    for row in markers:
        key, payload = expected[row['kind']]
        checkpoint = c.journal.load_checkpoint(c.run_id, key)
        if (checkpoint is None or type(checkpoint.get('result')) is not int or checkpoint['result'] != row['id'] or
                row['agent'] != 'operator' or row['parents'] or
                fingerprint(row['payload']) != fingerprint(payload)):
            return False
    return True


def exact_capacity_reason(body,schema,system,budget,pol,roots,upper,*,marker_limits=None):
    n=cost(system,body,schema)
    if marker_limits is not None:
        seen = set()
        for card in body['evidence']:
            kind = card['kind']
            if kind in marker_limits:
                if kind in seen or encoded_view_bytes(card) > marker_limits[kind]:
                    return n, 'marker_capacity'
                seen.add(kind)
    groups={k:sum(encoded_view_bytes(e) for e in body['evidence'] if e['kind']==k) for k in ('tool_result','narrative_audit')}
    reason=('citation_capacity' if len(roots)>16 else 'analytic_capacity' if groups['tool_result']>pol['analytic_limit'] else
        'audit_capacity' if groups['narrative_audit']>pol['audit_limit'] else 'visible_card_capacity' if len(body['evidence'])>pol['max_evidence'] else
        'exact_context_capacity' if n>budget['input_limit'] else 'predictive_bound_violation' if n>upper else None)
    return n,reason


def resolve_capacity_ref(loop,frozen,ident,selector):
    """Resolve only journal fields through the committed local snapshot."""
    m=frozen['context_manifest'];entries=loop.master.store.read(loop.master.run_id,loop.master.digest,through=m['high_water'],provenance=True)
    if fingerprint(local_closure(loop,entries))!=m['source_snapshot_sha256']:raise RecoveryRequired('Reference snapshot differs')
    row=next((e for e in entries if e['id']==ident),None)
    if row is None:raise RecoveryRequired('Referenced source missing/foreign')
    allowed=('payload','payload.decision','payload.reason','payload.findings','payload.decision.rationale',
        'payload.decision.hypotheses','payload.decision.missing_requirements','payload.decision.evidence_refs','payload.decision.claims/*/evidence_refs')
    if selector not in allowed:raise RecoveryRequired('Unsupported journal field selector')
    def follow(value,parts):
        if not parts:return copy.deepcopy(value)
        p,*rest=parts
        if p=='*':
            if not isinstance(value,list):raise RecoveryRequired('Reference wildcard is not an array')
            return [follow(v,rest) for v in value]
        if not isinstance(value,dict) or p not in value:raise RecoveryRequired('Required referenced field missing')
        return follow(value[p],rest)
    return follow(row,selector.replace('.','/').split('/'))


def build_capacity(loop,role,key,inputs,schema,required):
    c=loop.coordinator;cfg=loop.multistage;pol=policy(loop.context_policy)
    case=cfg.get('acceptance') or cfg.get('capacity_case')
    if not isinstance(case,dict):raise RecoveryRequired('Pinned capacity case missing')
    certificate=capacity_certificate(case)
    if case['goal']!=loop.goal or case['task_contract']!=loop.contract.document or case['context_policy']!=pol:raise RecoveryRequired('Capacity case scope mismatch')
    from rea_multistage import capacity_instruction,capacity_prompt_version
    if (case.get('multistage_prompt') != cfg.get('multistage_prompt') or
            inputs['instruction'] != capacity_instruction(role,capacity_prompt_version(case.get('multistage_prompt')))):
        raise RecoveryRequired('Capacity case or role instruction does not match the pinned prompt')
    if ('role_policy' in case and case['role_policy']!=cfg.get('role_policy') or
            'role_models' in case and case['role_models']!=cfg.get('role_models')):raise RecoveryRequired('Capacity role policy differs')
    entries=loop.master.store.read(c.run_id,loop.master.digest,provenance=True);closure=local_closure(loop,entries)
    body=capacity_base(inputs);body['source_snapshot_sha256']=fingerprint(closure)
    selected=capacity_visible(entries,inputs,required,loop.contract_ref)
    budget=budget_for(loop.model,role,cfg)
    if case['context']!=budget['client_context'] or case['output']!=budget['output_reservation']:raise RecoveryRequired('Capacity adapter budget differs')
    roots=inputs['decision_constraints']['required_evidence_refs']
    bound=next(p for p in certificate['phases'] if p['role']==role)
    marker_limits = bound.get('marker_card_limits')
    report=dict(schema='rea.context-admission/1',role=role,run_id=c.run_id,target_sha256=loop.master.digest,
        case_sha256=fingerprint(case),source_snapshot_sha256=fingerprint(closure),implementation_sha256=capacity_implementation(),
        input_limit=budget['input_limit'],predictive_passed=certificate['passed'],inference_issued=False,
        retryable=False,provider_response=None,usage=None)
    if marker_limits is not None and not capacity_marker_sources_match(loop, role, selected):
        raise CapacityRejected(dict(report, reason='marker_sources', exact_input_bytes=None))
    from rea_multistage import capacity_project
    from rea_decision_repair import constrain_citations
    body['evidence']=capacity_project(selected,role,role in pol['notes_inline_for'])
    sch=copy.deepcopy(schema);constrain_citations(sch,[e['id'] for e in selected])
    n,reason=exact_capacity_reason(body,sch,loop.policy,budget,pol,roots,bound['upper_input_bytes'],marker_limits=marker_limits)
    report['exact_input_bytes'] = n
    if not certificate['passed']:reason='predictive_capacity_unproven'
    if any(e['id']>certificate['evidence_id_limit'] for e in entries):reason='evidence_id_capacity'
    if role!='planner':
        tools=[e for e in selected if e['kind']=='tool_result']
        if len(tools)!=6 or {e['payload']['action']['procedure'] for e in tools}!=set(loop.contract.procedures):reason='missing_phase_observations'
        for e in tools:loop.contract.observation(e['payload']['action'],e['payload']['result'],loop.master.digest)
    if reason:raise CapacityRejected(dict(report,reason=reason))
    cloud_wire=None
    if 'cloud_reference' in cfg:
        try:cloud_wire=loop.model.expected(role).wire_identity(messages(loop.policy,body),sch)
        except RecoveryRequired as exc:
            raise CapacityRejected(dict(report,reason='cloud_wire_admission',diagnostic=str(exc))) from exc
    manifest=dict(schema=CAPACITY_SCHEMA,policy=pol,role=role,run=c.run_id,target_sha256=loop.master.digest,task=key,
        task_contract_sha256=loop.contract.digest,high_water=max(e['id'] for e in entries),budget=budget,
        used_input_bytes=n,serialized_input_sha256=fingerprint(dict(messages=messages(loop.policy,body),schema=sch)),
        local_closure=closure,source_snapshot_sha256=fingerprint(closure),capacity_certificate=certificate,
        required_citation_roots=list(roots),evidence=[dict(id=e['id'],source_sha256=e['source_sha256'],parents=e['parents'],
            view_sha256=fingerprint(v),projector=loop.projection_identity,
            source_selector='payload.decision' if e['kind']=='agent_decision' else 'payload',
            field_refs=capacity_field_refs(e,role in pol['notes_inline_for']),
            notes='inline_exact' if role in pol['notes_inline_for'] else 'reference_only_unverified') for e,v in zip(selected,body['evidence'])])
    if cloud_wire is not None:manifest['cloud_wire']=cloud_wire
    return dict(inputs=body,schema=sch,context_manifest=manifest,context_manifest_sha256=fingerprint(manifest))


def capacity_field_refs(entry,notes_inline):
    if entry['kind']!='agent_decision':return ['payload']
    d=entry['payload']['decision'];fields=['payload.decision.evidence_refs']
    if 'claims' in d:fields.append('payload.decision.claims/*/evidence_refs')
    if not notes_inline:fields += ['payload.decision.'+k for k in ('rationale','hypotheses','missing_requirements') if k in d]
    return fields


def verify_capacity(loop,role,key,frozen):
    m=frozen['context_manifest'];c=loop.coordinator
    if (fingerprint(m)!=frozen['context_manifest_sha256'] or m['schema']!=CAPACITY_SCHEMA or m['policy']!=loop.context_policy or
            m['run']!=c.run_id or m['target_sha256']!=loop.master.digest or m['role']!=role or m['task']!=key or
            m['task_contract_sha256']!=loop.contract.digest or m['budget']!=budget_for(loop.model,role,loop.multistage)):
        raise RecoveryRequired('Frozen capacity context identity changed')
    entries=loop.master.store.read(c.run_id,loop.master.digest,through=m['high_water'],provenance=True)
    if local_closure(loop,entries)!=m['local_closure']:raise RecoveryRequired('Frozen local provenance changed')
    if fingerprint(m['local_closure'])!=m['source_snapshot_sha256'] or frozen['inputs']['source_snapshot_sha256']!=m['source_snapshot_sha256']:raise RecoveryRequired('Snapshot reference hash mismatch')
    byid={e['id']:e for e in entries};ids=[e['id'] for e in m['evidence']]
    if len(ids)!=len(set(ids)) or not set(m['required_citation_roots'])<=set(ids):raise RecoveryRequired('Required roots missing')
    if frozen['inputs']['decision_constraints']['required_evidence_refs']!=m['required_citation_roots']:raise RecoveryRequired('Citation roots changed')
    from rea_multistage import capacity_project,verify_handoff,capacity_instruction,capacity_prompt_version
    actual=capacity_project([byid[i] for i in ids],role,role in m['policy']['notes_inline_for'])
    if actual!=frozen['inputs']['evidence'] or any(fingerprint(v)!=pin['view_sha256'] or byid[pin['id']]['source_sha256']!=pin['source_sha256'] or
            pin['projector']!=loop.projection_identity or pin['field_refs']!=capacity_field_refs(byid[pin['id']],role in m['policy']['notes_inline_for']) or
            pin['source_selector']!=('payload.decision' if byid[pin['id']]['kind']=='agent_decision' else 'payload')
            for v,pin in zip(actual,m['evidence'])):raise RecoveryRequired('Source/view reference differs')
    if frozen['inputs']['task_contract']['document']!=loop.contract.document or frozen['inputs']['target_sha256']!=loop.master.digest:raise RecoveryRequired('Frozen task changed')
    verify_handoff(loop,role,frozen)
    cert=m['capacity_certificate'];case=loop.multistage.get('acceptance') or loop.multistage.get('capacity_case')
    if (case.get('multistage_prompt') != loop.multistage.get('multistage_prompt') or
            frozen['inputs']['instruction'] != capacity_instruction(role,capacity_prompt_version(case.get('multistage_prompt')))):
        raise RecoveryRequired('Frozen role instruction does not match the pinned prompt')
    if not cert['passed'] or cert!=capacity_certificate(case):raise RecoveryRequired('Capacity certificate changed')
    if cert['schema'] == CAPACITY_CERTIFICATE_V2:
        selected = capacity_visible(entries, frozen['inputs'], m['required_citation_roots'], loop.contract_ref)
        bound = next(phase for phase in cert['phases'] if phase['role'] == role)
        _, reason = exact_capacity_reason(frozen['inputs'], frozen['schema'], loop.policy, m['budget'],
            m['policy'], m['required_citation_roots'], bound['upper_input_bytes'], marker_limits=bound['marker_card_limits'])
        if ([row['id'] for row in selected] != ids or not capacity_marker_sources_match(loop, role, selected) or
                any(row['id'] > cert['evidence_id_limit'] for row in entries) or reason):
            raise RecoveryRequired('Frozen marker sources or capacity differ')
    if (cost(loop.policy,frozen['inputs'],frozen['schema'])!=m['used_input_bytes'] or m['used_input_bytes']>m['budget']['input_limit'] or
            fingerprint(dict(messages=messages(loop.policy,frozen['inputs']),schema=frozen['schema']))!=m['serialized_input_sha256']):raise RecoveryRequired('Frozen serialization differs')
    from rea_claims import ABI, schema_claim_abis
    try:
        if schema_claim_abis(frozen['schema'])!=(ABI,):
            raise RecoveryRequired('Frozen capacity schema claim ABI mismatch')
    except ValueError as exc:
        raise RecoveryRequired('Frozen capacity schema claim ABI invalid') from exc
    if 'cloud_reference' in loop.multistage:
        if m.get('cloud_wire')!=loop.model.expected(role).wire_identity(messages(loop.policy,frozen['inputs']),frozen['schema']):
            raise RecoveryRequired('Frozen cloud wire identity differs')
    return frozen


def reject_capacity(loop,ctx,key,report,required):
    c=loop.coordinator;prefix='decision-response/'+key
    with c.journal.lock:
        issued=c.journal.db.execute("SELECT key FROM durable_checkpoints WHERE run=? AND key LIKE ?",(c.run_id,prefix+'/issued%')).fetchall()
    if issued:raise RecoveryRequired('Issued inference cannot become a capacity rejection')
    def publish():
        ident=ctx.publish('decision_admission_rejected',dict(report,decision_accepted=False,
            model_call_reservation=0,token_reservation=0,model_http_posts=0),required)
        return [None,ident]
    return c.once(prefix+'/admission-rejected',publish)


def recover_capacity_decision(master,invocation,row):
    c=master.coordinator;prefix='decision-response/'+row['id']
    saved=c.journal.load_checkpoint(c.run_id,prefix+'/admission-rejected')
    if saved is not None:
        result=saved['result'];records={r['id']:r for r in master.store.read(c.run_id,master.digest)};r=records.get(result[1])
        if (result[0] is not None or not r or r['kind']!='decision_admission_rejected' or
                r['payload'].get('inference_issued') is not False or r['payload'].get('retryable') is not False):
            raise RecoveryRequired('Invalid admission rejection checkpoint')
        with c.journal.lock:
            if c.journal.db.execute("SELECT 1 FROM durable_checkpoints WHERE run=? AND key LIKE ?",(c.run_id,prefix+'/issued%')).fetchone():
                raise RecoveryRequired('Admission and issued witnesses conflict')
        return dict(state='complete',result=result,evidence_refs=[*r['parents'],r['id']],reason='Known local admission rejection recovered; no inference')
    from rea_run_coordinator import local_read_recovery
    return local_read_recovery(master,invocation,row)
