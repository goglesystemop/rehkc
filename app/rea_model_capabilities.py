"""Read-only model declarations, distinct from wire support and inference proof.

No probes, credentials, load/unload, inference, model selection or new ledger.
Snapshots contain stable relevant metadata, not observation timestamps.
"""
import copy
import re
import time
from rea_operations import fingerprint

LOCAL_TRANSPORT='/v1/chat/completions'
OLLAMA_TRANSPORT='/api/chat'
CLOUD_TRANSPORT='existing ResponsesTransport /v1/responses'
GEMINI_TRANSPORT='https://generativelanguage.googleapis.com/v1beta/generateContent'
ANTIGRAVITY_TRANSPORT='mcp-stdio:official-antigravity-cli'
API_PROVIDER_TRANSPORT='openai_chat_completions'
LEGACY={'mode':'legacy','value':None}


def preference(value,*,admit=False):
    if not isinstance(value,dict) or set(value)!={'mode','value'}:raise ValueError('Invalid reasoning preference')
    mode=value['mode'];v=value['value']
    if mode not in ('legacy','provider_default','explicit') or (mode!='explicit' and v is not None) or (mode=='explicit' and (not isinstance(v,str) or not v or len(v)>64)):
        raise ValueError('Invalid reasoning preference')
    if admit and value!=LEGACY:raise ValueError('Reasoning control not enabled; only legacy wire behavior is admitted')
    return copy.deepcopy(value)


def declared_reasoning(raw):
    if raw is None:return dict(state='unknown',allowed_options=[],default=None)
    if not isinstance(raw,dict) or set(raw)!={'allowed_options','default'}:raise ValueError('Malformed reasoning metadata')
    options=raw['allowed_options'];default=raw['default']
    if (not isinstance(options,list) or not options or any(not isinstance(x,str) or not x or len(x)>64 for x in options)
            or len(set(options))!=len(options) or not isinstance(default,str) or default not in options):
        raise ValueError('Contradictory reasoning default/options')
    return dict(state='declared',allowed_options=sorted(options),default=default)


def local_snapshot(key,instance,quantization=None,maximum=None,reasoning=None,source='lmstudio.models'):
    if source not in ('lmstudio.models','legacy_profile'):raise ValueError('Unknown capability source')
    unknown_key=source=='legacy_profile' and key is None
    if (not unknown_key and (not isinstance(key,str) or not key)) or not isinstance(instance,dict) or not isinstance(instance.get('id'),str) or not instance['id']:
        raise ValueError('Model/instance identity missing')
    config=instance.get('config');context=config.get('context_length') if isinstance(config,dict) else None
    if type(context) is not int or context<4096:raise ValueError('Loaded context missing or unsupported')
    if maximum is not None and (type(maximum) is not int or maximum<context):raise ValueError('Contradictory maximum context')
    if quantization is not None:
        if (not isinstance(quantization,dict) or not isinstance(quantization.get('name'),str) or not quantization['name']
                or ('bits_per_weight' in quantization and (type(quantization['bits_per_weight']) not in (int,float) or quantization['bits_per_weight']<=0))):
            raise ValueError('Malformed quantization')
    return dict(schema='rea.model-capability/1',provider='lmstudio',transport=LOCAL_TRANSPORT,source=source,
        model_key=key,instance_id=instance['id'],runtime_config=copy.deepcopy(config),
        quantization=copy.deepcopy(quantization),loaded_context=context,max_context=maximum,
        declared_reasoning=declared_reasoning(reasoning),
        adapter=dict(mode='legacy',requested_reasoning='off',wire={'reasoning_effort':'none'},selectable_reasoning=[]),
        inference=dict(state='not_verified',reasoning_options=[]))


def cloud_snapshot(profile):
    return dict(schema='rea.model-capability/1',provider='chatgpt',transport=CLOUD_TRANSPORT,
        model=profile['model'],account=copy.deepcopy(profile['account']),
        declared_reasoning=declared_reasoning(None),
        adapter=dict(mode='legacy',requested_reasoning=None,wire={},selectable_reasoning=[]),
        inference=dict(state='not_verified',reasoning_options=[]))


def antigravity_snapshot(profile):
    snap = dict(schema='rea.model-capability/1',provider='antigravity',
        transport=ANTIGRAVITY_TRANSPORT,source='agy models',
        model=profile['model'],bridge_sha256=profile['bridge_sha256'],
        declared_reasoning=declared_reasoning(None),
        adapter=dict(mode='legacy',requested_reasoning=None,wire={'json_schema':True},
                     selectable_reasoning=[]),
        inference=dict(state='transport_smoke_test_only',reasoning_options=[]))
    if 'expected_account' in profile and profile['expected_account'] is not None:
        snap['expected_account'] = copy.deepcopy(profile['expected_account'])
    return snap


def ollama_snapshot(profile):
    return dict(schema='rea.model-capability/1',provider='ollama',transport=OLLAMA_TRANSPORT,
        source='ollama.tags',model=profile['model'],base=profile['base'],
        digest=profile.get('digest'),loaded_context=profile['context'],
        declared_reasoning=declared_reasoning(None),
        adapter=dict(mode='legacy',requested_reasoning='off',wire={'think':False},selectable_reasoning=[]),
        inference=dict(state='not_verified',reasoning_options=[]))


def gemini_snapshot(profile):
    return dict(schema='rea.model-capability/1',provider='gemini',transport=GEMINI_TRANSPORT,
        source='gemini.models',model=profile['model'],api_key_env=profile['api_key_env'],
        declared_reasoning=declared_reasoning(None),
        adapter=dict(mode='legacy',requested_reasoning=None,wire={'responseMimeType':'application/json'},selectable_reasoning=[]),
        inference=dict(state='not_verified',reasoning_options=[]))


def api_provider_snapshot(profile):
    allowed=list(profile.get('reasoning_allowed_efforts') or ())
    r_mode=profile.get('reasoning_mode')
    r_eff=profile.get('reasoning_effort')
    decl=(dict(state='declared',allowed_options=sorted(allowed),default=r_eff or allowed[0])
          if r_mode=='openai_reasoning_effort' and allowed else declared_reasoning(None))
    wire={'structured_output_mode':profile['structured_output_mode']}
    if r_eff is not None:
        wire['reasoning_effort']=r_eff
    if profile.get('temperature') is not None:
        wire['temperature']=float(profile['temperature'])
    return dict(
        schema='rea.model-capability/1',
        provider='api_provider',
        transport=API_PROVIDER_TRANSPORT,
        source='api_provider.registry',
        instance_id=profile['instance_id'],
        account_id=profile['account_id'],
        catalog_entry_id=profile['catalog_entry_id'],
        secret_ref_id=profile['secret_ref_id'],
        secret_ref_version=profile['secret_ref_version'],
        endpoint_binding_sha256=profile['endpoint_binding_sha256'],
        model=profile['model'],
        structured_output_mode=profile['structured_output_mode'],
        context=profile['context'],
        output_tokens=profile['output_tokens'],
        safety_reserve_tokens=profile['safety_reserve_tokens'],
        capability_provenance=copy.deepcopy(profile['capability_provenance']),
        pricing_provenance=(profile.get('pricing') or {}).get('pricing_provenance','unknown'),
        declared_reasoning=decl,
        adapter=dict(
            mode='legacy',
            requested_reasoning=r_eff,
            wire=wire,
            selectable_reasoning=[],
        ),
        inference=dict(state='not_verified',reasoning_options=[]),
    )


def enrich_profile(profile):
    p=copy.deepcopy(profile)
    if 'capability_snapshot' not in p:
        if p['provider']=='lmstudio':s=local_snapshot(None,p['runtime'],source='legacy_profile')
        elif p['provider']=='ollama':s=ollama_snapshot(p)
        elif p['provider']=='chatgpt':s=cloud_snapshot(p)
        elif p['provider']=='gemini':s=gemini_snapshot(p)
        elif p['provider']=='antigravity':s=antigravity_snapshot(p)
        elif p['provider']=='api_provider':s=api_provider_snapshot(p)
        else:raise ValueError('Unsupported capability provider')
        p.update(transport=s['transport'],capability_snapshot=s,capability_sha256=fingerprint(s))
    validate_profile(p)
    return p


def validate_profile(p):
    s=p.get('capability_snapshot')
    if not isinstance(s, dict):
        raise ValueError('Invalid capability_snapshot: expected a JSON object')
    digest=fingerprint(s)
    if digest!=p.get('capability_sha256'):raise ValueError('Capability snapshot hash mismatch')
    if p['provider']=='lmstudio':
        runtime=p.get('runtime')
        if not isinstance(runtime, dict) or p['model']!=runtime.get('id') or p['model']!=s.get('instance_id'):
            raise ValueError('Model/instance mismatch')
        d=s.get('declared_reasoning')
        if not isinstance(d, dict) or d.get('state') not in ('unknown','declared'):
            raise ValueError('Malformed reasoning metadata')
        raw=dict(allowed_options=d.get('allowed_options'),default=d.get('default')) if d['state']=='declared' else None
        expected=local_snapshot(s.get('model_key'),runtime,s.get('quantization'),s.get('max_context'),raw,s.get('source'))
        if p['context']!=min(expected['loaded_context'],16384):raise ValueError('Client context binding mismatch')
    elif p['provider']=='ollama':expected=ollama_snapshot(p)
    elif p['provider']=='chatgpt':expected=cloud_snapshot(p)
    elif p['provider']=='gemini':expected=gemini_snapshot(p)
    elif p['provider']=='antigravity':expected=antigravity_snapshot(p)
    elif p['provider']=='api_provider':expected=api_provider_snapshot(p)
    else:raise ValueError('Unsupported capability provider')
    if digest!=fingerprint(expected) or p.get('transport')!=expected['transport']:
        raise ValueError('Capability/provider/instance binding mismatch')


def adapter_key(profile,reasoning):
    """Future preference-sensitive sharing key; does not authorize a preference."""
    return fingerprint(dict(profile=profile,reasoning=preference(reasoning),version=2))


def decision_binding(profile,reasoning):
    validate_profile(profile)
    return dict(schema='rea.decision-binding/2',transport=profile['transport'],
                capability_sha256=profile['capability_sha256'],reasoning=preference(reasoning,admit=True))


def validate_binding(binding,transport):
    if (not isinstance(binding,dict) or set(binding)!={'schema','transport','capability_sha256','reasoning'}
            or binding['schema']!='rea.decision-binding/2' or binding['transport']!=transport
            or not isinstance(binding['capability_sha256'],str) or not re.fullmatch('[a-f0-9]{64}',binding['capability_sha256'])):
        raise ValueError('Invalid decision binding')
    preference(binding['reasoning'],admit=True)


def discover(data):
    """Inventory includes unloaded and invalid entries; only valid loaded ones selectable."""
    if not isinstance(data,dict) or not isinstance(data.get('models'),list):raise ValueError('Invalid model catalogue')
    inventory=[];entries=[];seen=set()
    for model in data['models']:
        if not isinstance(model,dict):raise ValueError('Invalid model entry')
        if model.get('type') in ('embedding','embeddings'):continue
        item=dict(model_key=model.get('key'),quantization=copy.deepcopy(model.get('quantization')),
                  max_context=model.get('max_context_length'),instances=[],selectable=False)
        try:
            if not isinstance(item['model_key'],str) or not item['model_key']:raise ValueError('Model key missing')
            raw=model.get('capabilities',{}).get('reasoning')
            item['declared_reasoning']=declared_reasoning(raw)
            instances=model.get('loaded_instances',[])
            if not isinstance(instances,list):raise ValueError('Invalid loaded instances')
            candidates=[]
            for instance in instances:
                s=local_snapshot(item['model_key'],instance,item['quantization'],item['max_context'],raw)
                if s['instance_id'] in seen:raise ValueError('Ambiguous duplicate loaded instance')
                seen.add(s['instance_id']);item['instances'].append(s)
                candidates.append(s)
            entries.extend(candidates);item['selectable']=bool(candidates)
        except (ValueError,TypeError,KeyError,AttributeError) as exc:item['error']=str(exc)
        inventory.append(item)
    # A duplicate instance invalidates all aliases, not only the last entry.
    # Also count raw IDs: the duplicate may have been rejected before append.
    raw_ids=[i.get('id') for m in data['models'] if isinstance(m,dict) and isinstance(m.get('loaded_instances',[]),list)
             for i in m.get('loaded_instances',[]) if isinstance(i,dict)]
    duplicates={i for i in raw_ids if raw_ids.count(i)>1}
    entries=[s for s in entries if s['instance_id'] not in duplicates]
    for item in inventory:
        if any(s['instance_id'] in duplicates for s in item['instances']):item.update(selectable=False,error='Ambiguous duplicate loaded instance')
    return dict(observed_at=time.time(),models=inventory,snapshots=entries)


# Opt-in scoped assurances extend this catalogue; they never mutate metadata,
# old receipts, routing, or a model's declared capability snapshot.
ASSURANCE_SCOPE='rea.assurance-scope/1'
GUARANTEES=('structured_decision','thinking_delivery','reasoning_budget_delivery',
            'thinking_enforcement','hard_reasoning_cap','durable_receipt','receipt_reuse')


def assurance_scope(target,configuration):
    from rea_task_contract import TaskContract
    adapter=configuration['adapter'];admission=configuration['admission_identity']
    contract=TaskContract.parse(configuration['task_contract'],target)
    if not all(isinstance(adapter.get(k),str) and adapter[k] for k in ('provider','model','transport')):
        raise ValueError('Assurance model identity missing')
    if admission.get('task_contract_sha256')!=contract.digest or admission.get('decision_schema_sha256')!=configuration['schema_sha256']:
        raise ValueError('Assurance task/schema identity mismatch')
    # SDK identity already contains instance, quantization, load config, SDK and
    # server artifact versions. Other transports must pin an equally explicit
    # environment; absence is unknown, not inherited from the model name.
    if adapter.get('sdk'):
        environment=dict(instance=adapter['sdk']['snapshot']['info']['instanceReference'],
            sdk=adapter['sdk']['sdk'],runtime=adapter['server'])
    else:environment=configuration['assurance_environment']
    if set(environment)!={'instance','sdk','runtime'} or not isinstance(environment['instance'],str) or not environment['instance']:
        raise ValueError('Incomplete assurance environment')
    result=dict(schema=ASSURANCE_SCOPE,target_sha256=target,task_contract_sha256=contract.digest,
        role=admission['role'],model_identity=copy.deepcopy(adapter),environment=copy.deepcopy(environment),
        configuration=dict(messages_sha256=configuration['messages_sha256'],schema_sha256=configuration['schema_sha256'],
                           admission_sha256=fingerprint(admission)))
    validate_assurance_scope(result)
    return result


def validate_assurance_scope(scope):
    if not isinstance(scope,dict) or set(scope)!={'schema','target_sha256','task_contract_sha256','role','model_identity','environment','configuration'} or scope['schema']!=ASSURANCE_SCOPE:
        raise ValueError('Invalid assurance scope')
    if scope['role'] not in ('planner','analyst','analyst-review','critic','semantic','critic-final'):raise ValueError('Unknown assurance role')
    if not isinstance(scope['configuration'],dict):raise ValueError('Invalid inference configuration scope')
    for value in (scope['target_sha256'],scope['task_contract_sha256'],*scope['configuration'].values()):
        if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{64}',value):raise ValueError('Unpinned assurance hash')
    if set(scope['configuration'])!={'messages_sha256','schema_sha256','admission_sha256'}:raise ValueError('Invalid inference configuration scope')
    if not isinstance(scope['model_identity'],dict) or not all(scope['model_identity'].get(k) for k in ('provider','model','transport')):raise ValueError('Missing model binding')
    env=scope['environment']
    if not isinstance(env,dict) or set(env)!={'instance','sdk','runtime'} or not isinstance(env['instance'],str) or not env['instance']:
        raise ValueError('Missing environment binding')
    runtime=env['runtime'];sdk=env['sdk']
    if (not isinstance(runtime,dict) or not isinstance(runtime.get('version'),str) or not runtime['version']
            or not isinstance(runtime.get('artifacts'),dict) or not runtime['artifacts']
            or any(not isinstance(k,str) or not k or not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v) for k,v in runtime['artifacts'].items())):
        raise ValueError('Runtime version/artifact identity missing')
    if sdk is not None and (not isinstance(sdk,dict) or not isinstance(sdk.get('version'),str) or not sdk['version']
            or any(not isinstance(sdk.get(k),str) or not re.fullmatch('[a-f0-9]{64}',sdk[k]) for k in ('entry_sha256','package_sha256'))):
        raise ValueError('SDK version/artifact identity missing')


def read_assurance(proof):
    """Read-only /2 receipt inspection, never accept caller-written 'verified'.

    The only facts granted are reconstructed from the existing journal and pure
    authoritative validators. No independent enforcement verifier exists yet.
    """
    import json,hashlib
    from pathlib import Path
    from rea_operations import OperationRegistry
    from rea_quality_routing import register_routing_operations
    from rehkc_reference_state import _reader,_evidence
    from rea_task_contract import TaskContract
    from rea_decision_repair import constrain_citations,validate_decision
    if (not isinstance(proof,dict) or set(proof)!={'state','run','receipt'} or not _absolute_path(proof['state'])
            or not isinstance(proof['run'],str) or not re.fullmatch('[a-f0-9]{32}',proof['run']) or type(proof['receipt']) is not int or proof['receipt']<1):
        raise ValueError('Invalid assurance evidence selector')
    with _reader(proof['state']) as db:
        tables=dict(db.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view')"))
        if any(tables.get(name)!='table' for name in ('durable_runs','durable_tasks','evidence')):
            raise ValueError('Assurance source requires real journal tables')
        run=db.execute('SELECT * FROM durable_runs WHERE id=?',(proof['run'],)).fetchone()
        if run is None:raise ValueError('Assurance source run missing')
        pinned=json.loads(run['document'])['configuration'];cfg=pinned['configuration']
        if fingerprint(pinned)!=run['config']:raise ValueError('Assurance run config hash mismatch')
        receipt=_evidence(db,run,proof['receipt'])
        tasks=db.execute('SELECT * FROM durable_tasks WHERE run=? AND receipt=?',(run['id'],proof['receipt'])).fetchall()
        if len(tasks)!=1:raise ValueError('Ambiguous assurance receipt')
        task=tasks[0];spec=json.loads(task['spec']);params=spec['invocation']['parameters']
        if cfg.get('role_policy',{}).get('guarantees',{}).get('schema')=='rea.role-guarantees/2':
            role=params['profile'];contract=cfg['role_policy']['guarantees']['roles'][role]
            cfg=dict(cfg,adapter=cfg['role_models']['assignments'][role]['model'],admission_identity=cfg['role_admissions'][role],
                **{k:v for k,v in contract['scope']['configuration'].items() if k!='admission_sha256'})
            if assurance_scope(run['target'],cfg)!=contract['scope']:raise ValueError('Phased receipt scope differs from pinned role policy')
        scope=assurance_scope(run['target'],cfg)
        if (task['state']!='completed' or fingerprint(spec)!=task['digest'] or receipt['kind']!='operation_receipt'
                or receipt['payload']['task']!=task['id'] or receipt['payload']['spec_digest']!=task['digest']
                or receipt['parents']!=receipt['payload']['evidence_refs'] or spec['invocation']['operation']!='routing.inference.v2'
                or params['profile']!=scope['role'] or params['model_identity']!=fingerprint(cfg['adapter']) or params['admission']!=fingerprint(cfg['admission_identity'])):
            raise ValueError('Assurance operation binding mismatch')
        parents=[_evidence(db,run,ref) for ref in receipt['parents']]
        terminals=[p for p in parents if p['kind']=='inference_terminal_v2' and p['payload'].get('binding')==params]
        outcomes=[p for p in parents if p['kind']=='inference_outcome_v2' and p['payload'].get('binding')==params]
        if len(terminals)!=1 or len(outcomes)!=1:raise ValueError('Validated terminal/outcome chain missing')
        terminal=terminals[0]['payload']['terminal'];outcome=outcomes[0]['payload']['outcome']
        if (not terminals[0]['id']<outcomes[0]['id']<receipt['id'] or outcome!=receipt['payload']['result']
                or outcome.get('schema')!='rea.inference-outcome/2' or outcome['terminal']!=terminal or terminal['model']!=cfg['adapter']['model'] or terminal['schema']!='rea.inference-outcome/2'):
            raise ValueError('Conflicting assurance witnesses')
        from rea_usage_measurement import reasoning_measurement
        usage=terminal['usage']
        if (any(type(usage.get(k)) is not int or usage[k]<0 for k in ('input_tokens','output_tokens','total_tokens'))
                or usage['input_tokens']+usage['output_tokens']!=usage['total_tokens']):raise ValueError('Invalid terminal usage')
        exact,_=reasoning_measurement(terminal)
        if exact is not None and (type(exact) is not int or not 0<=exact<=usage['output_tokens']):raise ValueError('Invalid exact reasoning usage')
        status={g:'not_verified' for g in GUARANTEES};status['durable_receipt']='verified'
        registry=OperationRegistry();register_routing_operations(registry,receipt_version=2)
        reuse=spec['operation']==registry.manifest['routing.inference.v2'] and pinned['registry'].get('routing.inference.v2')==spec['operation']
        if reuse:status['receipt_reuse']='verified'
        provenance=terminal.get('provenance',{});requested=provenance.get('requested_configuration');supplied=provenance.get('supplied_configuration')
        observations=[p for p in parents if p['kind']=='model_provider_event']
        committed=[p for p in observations if p['payload'].get('phase')=='sdk_submission_committed']
        invoked=[p for p in observations if p['payload'].get('phase')=='public_invocation_started']
        handoff=False;options=None
        if requested is not None or supplied is not None:
            if requested!=supplied or not isinstance(supplied,dict):raise ValueError('Conflicting requested/supplied settings')
            arguments=supplied['arguments'];options=arguments['options']
            if (supplied.get('request_sha256')!=terminal.get('request_sha256') or supplied.get('model')!=scope['model_identity']['model']
                    or supplied.get('instance')!=scope['environment']['instance'] or fingerprint(arguments['messages'])!=cfg['messages_sha256']
                    or fingerprint(options['structured']['jsonSchema'])!=cfg['schema_sha256']):raise ValueError('Inference setting identity mismatch')
            if len(committed)!=1 or len(invoked)!=1:raise ValueError('Durable submission/invocation chain missing')
            if (not committed[0]['id']<invoked[0]['id']<terminals[0]['id'] or committed[0]['payload'].get('submission_intent')!=supplied
                    or committed[0]['payload'].get('requested_configuration')!=requested):raise ValueError('Invalid durable handoff order or content')
            if provenance.get('supplied_status')!='public_result_returned':raise ValueError('Public handoff not completed')
            handoff=True;requested_reasoning=scope['model_identity'].get('reasoning_requested',{})
            if (options.get('maxTokens')!=scope['model_identity'].get('output_token_limit')
                    or type(options.get('enableThinking')) is not bool or options['enableThinking']!=requested_reasoning.get('enableThinking')
                    or type(options.get('reasoningBudget')) is not int or options['reasoningBudget']!=requested_reasoning.get('reasoningBudget')):
                raise ValueError('Supplied settings conflict with immutable request')
            if type(options.get('enableThinking')) is bool and options['enableThinking']==requested_reasoning.get('enableThinking'):
                status['thinking_delivery']='verified'
            if type(options.get('reasoningBudget')) is int and options['reasoningBudget']==requested_reasoning.get('reasoningBudget'):
                status['reasoning_budget_delivery']='verified'
        accepted=outcome.get('ok') is True and outcome.get('decision_accepted') is True and outcome.get('status')=='decision_accepted'
        if outcome.get('ok') is not accepted or outcome.get('decision_accepted') is not accepted:raise ValueError('Conflicting decision acceptance flags')
        local_validation=False
        authoritative=options['structured']['jsonSchema'] if options is not None else cfg.get('authoritative_schema')
        if authoritative is not None and fingerprint(authoritative)!=cfg['schema_sha256']:raise ValueError('Authoritative schema pin changed')
        if accepted and authoritative is not None and outcome.get('acceptance_scope')=='caller_admission':
            response=outcome['response'];aid=cfg['admission_identity'];schema=copy.deepcopy(authoritative)
            if (response['transport']!=cfg['adapter'] or response['model']!=terminal['model'] or response.get('usage')!=usage
                    or response.get('provenance',{}).get('terminal_receipt')!=terminal):raise ValueError('Accepted response identity mismatch')
            refs=aid['required_refs']
            for ref in refs:
                if ref>=terminals[0]['id']:raise ValueError('Noncausal admission evidence')
                _evidence(db,run,ref)
            constrain_citations(schema,refs)
            validate_decision(response['value'],schema,refs,aid['allowed_actions'],TaskContract.parse(cfg['task_contract'],run['target']))
            local_validation=True;status['structured_decision']='verified'
        # No attestation verifier is registered here. Provider flags, estimates,
        # JSON success and even a fake 'verified' field never grant enforcement.
        sdk_experiment=str(scope['model_identity'].get('transport','')).startswith('lmstudio.sdk2')
        production_blocked=sdk_experiment or scope['model_identity'].get('production_admission')=='blocked' or provenance.get('production_admission')=='blocked'
        result=dict(schema='rea.capability-assurance/1',scope=scope,guarantees=status,production_blocked=production_blocked,
            layers=dict(declared=dict(state='metadata_only',snapshot=copy.deepcopy(cfg.get('experiment',{}).get('profile',{}).get('capability_snapshot'))),
                requested=dict(state='immutable_run',configuration=copy.deepcopy(scope['configuration'])),sdk_supplied=handoff,
                terminal='provider_observed',enforcement='not_verified',
                local_validation={k:local_validation for k in ('authoritative_schema','citation','task_contract','admission')}),
            source=dict(run=run['id'],receipt=receipt['id'],terminal=terminals[0]['id'],outcome=outcomes[0]['id'],
                config_sha256=run['config'],spec_sha256=task['digest'],witnesses_sha256=fingerprint([receipt,*parents]),
                validation_implementation_sha256=fingerprint({f.__name__:hashlib.sha256(Path(f.__code__.co_filename).read_bytes()).hexdigest() for f in (validate_decision,TaskContract.parse.__func__)}),
                replay_scope='Existing completed /2 receipt reuse protocol, not a new-run or whole-workflow replay observation'))
        return result


def _absolute_path(value):
    from pathlib import Path
    return isinstance(value,str) and Path(value).is_absolute()


def assess_guarantees(scope,requirements,proofs):
    import sqlite3
    validate_assurance_scope(scope)
    if (not isinstance(requirements,list) or any(not isinstance(g,str) or g not in GUARANTEES for g in requirements) or len(requirements)!=len(set(requirements))
            or not isinstance(proofs,list) or not 1<=len(proofs)<=16):raise ValueError('Invalid guarantee requirements/proofs')
    matched=[];failures=[]
    for pinned in proofs:
        if not isinstance(pinned,dict) or set(pinned)!={'selector','sha256'}:raise ValueError('Pinned assurance proof required')
        try:
            report=read_assurance(pinned['selector'])
            if fingerprint(report)!=pinned['sha256']:raise ValueError('Assurance proof snapshot changed')
            if report['scope']!=scope:raise ValueError('Assurance scope mismatch')
            matched.append(report)
        except (ValueError,KeyError,TypeError,AttributeError,IndexError,OSError,sqlite3.Error) as exc:failures.append(type(exc).__name__+': '+str(exc))
    # Malformed/conflicting selected evidence is not silently ignored even if
    # another proof would otherwise satisfy the requested guarantees.
    available={g:any(p['guarantees'][g]=='verified' for p in matched) for g in GUARANTEES}
    missing=[g for g in requirements if not available[g]]
    return dict(schema='rea.assurance-admission/1',matched=not failures and not missing,goal_verified=False,requirements=copy.deepcopy(requirements),
        missing=missing,failures=failures,scope_sha256=fingerprint(scope),
        guarantees={g:'verified' if available[g] else 'not_verified' for g in GUARANTEES},
        production_blocked=not matched or any(p['production_blocked'] for p in matched),
        sources=[p['source'] for p in matched])


# Lifecycle placement is trusted code, not model-selected policy. In particular,
# past structured/delivery success can never pre-certify this generation.
ASSURANCE_PHASES=dict(pre_dispatch=('thinking_enforcement','hard_reasoning_cap'),
    handoff=('thinking_delivery','reasoning_budget_delivery'),
    post_terminal=('structured_decision','durable_receipt','receipt_reuse'))


def pre_dispatch_assurance(meter,messages,schema,binding,save):
    """New /3 execution lane; future handoff/terminal facts remain pending."""
    from rea_role_policy import assured_admission
    from rea_task_store import RecoveryRequired
    # selected()/assured_admission already compared actual request with the
    # immutable scope. Repeat here at the last local boundary before preparation.
    aid,_=assured_admission(meter.assurance_models,meter.profile['id'],messages,schema)
    if fingerprint(aid)!=binding['admission']:raise RecoveryRequired('Assurance admission binding changed')
    role=meter.profile['id'];contract=meter.assurance_models.assured_policy['guarantees']['roles'][role]
    req=contract['requires'];pre=[r for r in req if r in ASSURANCE_PHASES['pre_dispatch']]
    proofs=contract['proofs']
    review=assess_guarantees(contract['scope'],pre,proofs) if proofs else None
    if (pre and review is None) or (review is not None and not review['matched']):
        from rea_inference import InferenceNotSent
        save('pre_dispatch',dict(phase='pre_dispatch',scope=contract['scope'],requirements=req,
            status='rejected_before_provider',historical_review=review,
            missing=pre if review is None else review['missing']))
        raise InferenceNotSent('Pre-dispatch assurance requirements lack scoped verified evidence')
    sdk=str(meter.identity.get('transport','')).startswith('lmstudio.sdk2')
    expected=None
    if sdk:
        # Public SDK serialization is local only. No model lookup/load or I/O.
        expected=meter.adapter.submission(meter.adapter.serialize(messages,schema))
    elif any(r in req for r in ASSURANCE_PHASES['handoff']):
        from rea_inference import InferenceNotSent
        raise InferenceNotSent('Assigned transport has no verified handoff protocol')
    return save('pre_dispatch',dict(phase='pre_dispatch',scope=contract['scope'],requirements=req,
        historical_review=review,submission_sha256=fingerprint(expected) if expected else None,
        sdk_request=expected['request_sha256'] if expected else None,
        pending=[r for r in req if r not in ASSURANCE_PHASES['pre_dispatch']],
        production_admission='blocked' if sdk else 'existing_policy',server_configuration='not_verified',budget_enforcement='not_verified'))


def handoff_assurance(event,pre,save):
    from rea_inference import InferenceUnresolved
    intent=event.get('submission_intent')
    if (pre['submission_sha256'] is None or fingerprint(intent)!=pre['submission_sha256']
            or event.get('requested_configuration')!=intent or event.get('supplied_status')!='prepared_not_invoked'):
        raise InferenceUnresolved('Handoff does not match immutable SDK submission; ACK forbidden')
    return save('handoff',dict(phase='handoff',scope=pre['scope'],submission_sha256=pre['submission_sha256'],
        sdk_request=pre['sdk_request'],status='durably_prepared_before_ack',
        server_configuration='not_verified',budget_enforcement='not_verified'))


def terminal_assurance(event,pre,handoff):
    from rea_inference import InferenceUnresolved
    if pre['sdk_request'] is None:return
    terminal=event['terminal_receipt'];p=terminal.get('provenance',{})
    if (handoff is None or terminal.get('request_sha256')!=pre['sdk_request']
            or fingerprint(p.get('requested_configuration'))!=pre['submission_sha256']
            or p.get('requested_configuration')!=p.get('supplied_configuration')
            or p.get('server_configuration',{}).get('status')!='not_verified'
            or p.get('budget_enforcement',{}).get('status')!='not_verified'):
        raise InferenceUnresolved('Terminal not bound to this handoff; no outcome acceptance')


def post_terminal_assurance(meter,binding,saved):
    """Inspect only THIS completed /2 receipt, after its atomic finish commit.

    The /3 control checkpoint wraps /2, it does not replace or reinterpret it.
    A crash before this checkpoint reuses the same receipt, never the provider.
    """
    import time
    from rea_task_store import RecoveryRequired
    c=meter.parent;key='inference-v2/'+binding['request']+'/assurance/post_terminal'
    def review():
        task=c.journal.tasks(c.run_id)['routing-v2/'+binding['request']]
        if task['state']!='completed' or c.journal.receipt(c.run_id,'routing-v2/'+binding['request'])!=saved:
            raise RecoveryRequired('Post-terminal receipt mismatch')
        contract=meter.assurance_models.assured_policy['guarantees']['roles'][meter.profile['id']]
        prefix='inference-v2/'+binding['request']+'/assurance/'
        pre=c.journal.load_checkpoint(c.run_id,prefix+'pre_dispatch')
        if pre is None or pre['result']['binding']!=binding or pre['result']['scope']!=contract['scope']:
            raise RecoveryRequired('Missing or mismatched current pre-dispatch witness')
        if saved.get('terminal') is not None and pre['result'].get('sdk_request') is not None:
            handoff=c.journal.load_checkpoint(c.run_id,prefix+'handoff')
            if handoff is None or handoff['result']['binding']!=binding or handoff['result']['scope']!=contract['scope']:
                raise RecoveryRequired('Missing or mismatched current handoff witness')
        if saved.get('terminal') is None:
            report=None;status='not_sent';missing=list(contract['requires'])
        else:
            path=c.journal.db.execute('PRAGMA database_list').fetchone()[2]
            report=read_assurance(dict(state=path,run=c.run_id,receipt=task['receipt']))
            if report['scope']!=contract['scope']:raise RecoveryRequired('Post-terminal scope changed')
            status=saved['status'];missing=[r for r in contract['requires'] if report['guarantees'][r]!='verified']
        result=dict(schema='rea.assurance-phase/3',phase='post_terminal',binding=binding,validated_at_ns=time.time_ns(),
            scope=contract['scope'],status=status,receipt=task['receipt'],report=report,missing=missing,
            requirements_satisfied=not missing and saved.get('ok') is True,goal_verified=False)
        ident=c.master.record('role-assurances','inference_assurance_phase_v3',result,parents=[task['receipt']])
        return dict(result,evidence_ref=ident)
    result=c.once(key,review)
    if saved.get('ok') and not result['requirements_satisfied']:
        raise RecoveryRequired('Post-terminal assurance requirements not met')
    return result
