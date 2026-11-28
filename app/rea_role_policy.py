"""Operator role configuration; no model evaluation, automatic inference or authority grants."""
import copy,json,re
from pathlib import Path
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired
from rea_role_models import RoleModels

LEGACY_SCHEMA='rea.role-policy/1'
SCHEMA='rea.role-policy/2'
ASSURED_SCHEMA='rea.role-policy/3'
ROLES=('planner','analyst','analyst-review','critic','semantic','critic-final')
ACTIVE_STATIC_ROLES=('planner','analyst','analyst-review','critic')
OPTIONAL_LEGACY_ROLES=('semantic','critic-final')
ACTIVE_FALLBACK_ROLES=ACTIVE_STATIC_ROLES
CLOUD_PROVIDERS=frozenset(('chatgpt','gemini','antigravity','api_provider'))
API_PROVIDERS=frozenset(('api_provider',))
LOCAL_PROVIDERS=frozenset(('lmstudio','ollama'))
AUTHORITY={'mode':'existing-static-authority','full_intervention':False}
NATIVE_DISPATCH_LIMIT=2
NATIVE_DISPATCH_MIN=1
NATIVE_DISPATCH_MAX=4
NATIVE_DISPATCH_DEFAULT=NATIVE_DISPATCH_LIMIT


def validate_native_dispatch_limit(value):
    """Validate operator-configured read-only local static native dispatch budget (strict int 1..4)."""
    if type(value) is not int or not NATIVE_DISPATCH_MIN <= value <= NATIVE_DISPATCH_MAX:
        raise ValueError(
            f'Geçersiz yerel statik araç çağrı bütçesi ({value!r}): '
            f'yalnız {NATIVE_DISPATCH_MIN}–{NATIVE_DISPATCH_MAX} arası tam sayı desteklenir.'
        )
    return value


def _admit_role_lab_intervention(coordinator, ctx, action, config):
    '''Only a signed role decision on the pinned remote LAB may bypass the 2-dispatch cap or run LAB tools.'''
    policy=config.get('role_policy')
    selection=config.get('lab_selection')
    identity=getattr(ctx,'operation_identity',None)
    source=getattr(ctx,'decision_evidence',None)
    if (not isinstance(policy,dict) or policy.get('schema')!=SCHEMA
            or policy.get('authority')!={'mode':AUTHORITY['mode'],'full_intervention':True}
            or not isinstance(selection,dict) or not isinstance(identity,dict)
            or type(source) is not int or identity.get('run')!=coordinator.run_id
            or policy.get('target_sha256')!=coordinator.master.digest):
        return None
    lab=(selection.get('worker') or {}).get('machine_id')
    if not isinstance(lab,str) or not lab or lab=='local' or identity.get('machine')!=lab:
        return None
    # The claimed model action must be the SAME operation and parameters that
    # RunCoordinator admitted for this exact task, not merely a cited decision.
    task=coordinator.journal.tasks(coordinator.run_id).get(identity.get('task'))
    spec=task.get('spec',{}).get('invocation',{}) if isinstance(task,dict) else {}
    if (spec.get('operation')!='analysis.'+action['operation']
            or spec.get('parameters')!={k:v for k,v in action.items() if k!='operation'}
            or spec.get('machine')!=lab
            or source not in spec.get('evidence_refs', ())):
        return None
    decisions=[r for r in ctx.evidence('agent_decision') if r['id']==source]
    if len(decisions)!=1:return None
    decision=decisions[0]['payload']
    role=decision.get('role')
    # The claimed role must be the evidence AUTHOR, not only a payload field.
    if decisions[0].get('agent')!=role:return None
    row=policy.get('roles',{}).get(role) if isinstance(role,str) else None
    if (not isinstance(row,dict) or row.get('full_intervention') is not True
            or not isinstance(decision.get('decision'),dict)
            or action not in decision['decision'].get('actions',[])):
        return None
    key='lab-full-intervention-admission/'+fingerprint(dict(
        task=identity.get('task'),idempotency_key=identity.get('idempotency_key')))
    return coordinator.once(key,lambda:dict(
        schema='rea.lab-role-intervention/1',operator_authorized=True,
        role=role,decision_evidence=source,target_sha256=coordinator.master.digest,
        lab_machine_id=lab,action=action,identity=identity,policy_sha256=fingerprint(policy)))


def require_role_lab_intervention(coordinator, ctx, action):
    """Mandatory admission gate for expanded selected-LAB terminal/filesystem/tool operations."""
    config=coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
    grant=_admit_role_lab_intervention(coordinator,ctx,action,config)
    if not grant:
        raise RecoveryRequired(
            'LAB tool operation requires explicit operator LAB geniş (full_intervention) grant '
            'for the executing role on the selected remote LAB')
    return grant


def require_role_gui_discover(coordinator, ctx, action):
    """Separate read-only discovery grant for x64dbg_gui_discover on the selected remote LAB.

    Does NOT require LAB geniş (full_intervention), because discovery is strictly read-only
    and never launches or mutates processes. Still enforces selected remote LAB binding,
    target SHA256, authored accepted decision, and explicit task parent citation.
    """
    config=coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
    selection=config.get('lab_selection')
    policy=config.get('role_policy')
    identity=getattr(ctx,'operation_identity',None)
    source=getattr(ctx,'decision_evidence',None)
    lab=(selection.get('worker') or {}).get('machine_id') if isinstance(selection,dict) else None
    if (not isinstance(selection,dict) or not isinstance(identity,dict)
            or type(source) is not int or identity.get('run')!=coordinator.run_id
            or not isinstance(lab,str) or not lab or lab=='local' or identity.get('machine')!=lab):
        raise RecoveryRequired('x64dbg GUI discovery requires an enrolled selected remote LAB')
    if isinstance(policy,dict) and policy.get('target_sha256')!=coordinator.master.digest:
        raise RecoveryRequired('Role policy target changed for x64dbg GUI discovery')
    task=coordinator.journal.tasks(coordinator.run_id).get(identity.get('task'))
    spec=task.get('spec',{}).get('invocation',{}) if isinstance(task,dict) else {}
    if (spec.get('operation')!='analysis.'+action['operation']
            or spec.get('parameters')!={k:v for k,v in action.items() if k!='operation'}
            or spec.get('machine')!=lab
            or source not in spec.get('evidence_refs', ())):
        raise RecoveryRequired('x64dbg GUI discovery task invocation does not match cited decision')
    decisions=[r for r in ctx.evidence('agent_decision') if r['id']==source]
    if len(decisions)!=1:
        raise RecoveryRequired('Missing accepted agent_decision for x64dbg GUI discovery')
    decision=decisions[0]['payload']
    role=decision.get('role')
    if (not isinstance(role,str) or decisions[0].get('agent')!=role
            or not isinstance(decision.get('decision'),dict)
            or action not in decision['decision'].get('actions',[])):
        raise RecoveryRequired('x64dbg GUI discovery decision author or action mismatch')
    full_flag=bool(
        isinstance(policy,dict) and policy.get('schema')==SCHEMA
        and isinstance(policy.get('roles',{}).get(role),dict)
        and policy['roles'][role].get('full_intervention') is True
    )
    key='lab-gui-discover-admission/'+fingerprint(dict(
        task=identity.get('task'),idempotency_key=identity.get('idempotency_key')))
    return coordinator.once(key,lambda:dict(
        schema='rea.lab-gui-discover-grant/1',operator_authorized=True,
        read_only=True,full_intervention=full_flag,
        role=role,decision_evidence=source,target_sha256=coordinator.master.digest,
        lab_machine_id=lab,action=action,identity=identity,
        policy_sha256=fingerprint(policy) if isinstance(policy,dict) else None))


def admit_native(coordinator,ctx,action):
    """Reserve a dispatch on the existing atomic journal, before external I/O.

    Only the opt-in role workflow pins this limit. Unknown attempts keep their
    reservation; neither a new process nor resume resets the native budget.
    """
    from rea_lab_tools import LAB_TOOL_OPERATIONS
    from rea_lab_x64dbg_gui import X64DBG_GUI_DISCOVER_OP, X64DBG_GUI_SESSION_OPS
    config=coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
    limit=config.get('native_dispatch_limit')
    if action['operation'] in LAB_TOOL_OPERATIONS or action['operation'] in X64DBG_GUI_SESSION_OPS:
        return require_role_lab_intervention(coordinator,ctx,action)
    if action['operation']==X64DBG_GUI_DISCOVER_OP:
        return require_role_gui_discover(coordinator,ctx,action)
    if action['operation'] in ('headers','strings'):return
    if _admit_role_lab_intervention(coordinator,ctx,action,config):return
    if limit is None:return
    maximum=6 if config.get('workflow')=='ankare.interprocedural/1' else 4
    if type(limit) is not int or not 1<=limit<=maximum:raise RecoveryRequired('Invalid pinned native dispatch budget')
    identity=ctx.operation_identity
    if not identity or identity['run']!=coordinator.run_id:raise RecoveryRequired('Native dispatch identity missing')
    key='native-dispatch-admission/'+fingerprint(dict(task=identity['task'],key=identity['idempotency_key']))
    def reserve():
        from rea_task_store import BudgetExhausted
        count=coordinator.journal.db.execute("SELECT count(*) FROM durable_checkpoints WHERE run=? AND key LIKE 'native-dispatch-admission/%'",(coordinator.run_id,)).fetchone()[0]
        if count>=limit:raise BudgetExhausted('Pinned native dispatch budget exhausted')
        return dict(ordinal=count+1,limit=limit,action=action,target=coordinator.master.digest,identity=identity)
    return coordinator.once(key,reserve)


def discover_local_models(base):
    from rea_model_adapter import LocalModelAdapter
    from rea_model_capabilities import discover
    client=LocalModelAdapter('lmstudio',base,'catalog-only')
    data=client.request('/api/v1/models',None,timeout=10)
    return discover(data)


def local_catalog(base):
    from rea_model_capabilities import validate_profile
    inventory=discover_local_models(base)
    result=[]
    for s in inventory['snapshots']:
        instance=dict(id=s['instance_id'],config=s['runtime_config'])
        p=dict(provider='lmstudio',base=base,model=s['instance_id'],context=min(s['loaded_context'],16384),runtime=instance,
               transport=s['transport'],capability_snapshot=s,capability_sha256=fingerprint(s))
        validate_profile(p)
        result.append(dict(id=fingerprint(p),label=s['instance_id']+' — yüklü; reasoning yalnız metadata',profile=p))
    return result


def ollama_running_models(base='http://127.0.0.1:11434', *, check=lambda:None):
    """Read currently loaded/running Ollama models via /api/ps without loading or inferring."""
    from rea_model_adapter import LocalModelAdapter
    client=LocalModelAdapter('ollama',base,'catalog-only')
    check()
    data=client.request('/api/ps',None,timeout=10)
    models=data.get('models') if isinstance(data,dict) else None
    if not isinstance(models,list):return set()
    names=set()
    for row in models:
        if not isinstance(row,dict):continue
        for key in ('name','model'):
            val=row.get(key)
            if isinstance(val,str) and val.strip():names.add(val.strip())
    return names


def ollama_catalog(base='http://127.0.0.1:11434', *, check=lambda:None):
    """Read installed Ollama model metadata via /api/tags and running state via /api/ps."""
    from rea_model_adapter import LocalModelAdapter
    from rea_model_capabilities import enrich_profile
    client=LocalModelAdapter('ollama',base,'catalog-only')
    check()
    data=client.request('/api/tags',None,timeout=10)
    models=data.get('models') if isinstance(data,dict) else None
    if not isinstance(models,list):raise ValueError('Geçersiz Ollama model kataloğu')
    check()
    try:running=ollama_running_models(base,check=check)
    except Exception:running=set()
    check()
    result=[]
    for row in models:
        if not isinstance(row,dict):continue
        name=row.get('name') or row.get('model')
        if not isinstance(name,str) or not name.strip():continue
        ctx=16384
        details=row.get('details') if isinstance(row.get('details'),dict) else {}
        if type(details.get('context_length')) is int and details['context_length']>=4096:
            ctx=min(details['context_length'],16384)
        p=enrich_profile(dict(provider='ollama',base=base,model=name,context=ctx,digest=row.get('digest')))
        is_running=name in running
        quant=details.get('quantization_level') if isinstance(details.get('quantization_level'),str) and details.get('quantization_level').strip() else None
        param_size=details.get('parameter_size') if isinstance(details.get('parameter_size'),str) and details.get('parameter_size').strip() else None
        status='bellekte hazır' if is_running else 'kurulu; bellekte yüklü değil'
        q_part=f'{quant} · ' if quant else ''
        result.append(dict(
            id=fingerprint(p),
            label=f'{name} — Ollama ({q_part}{status})',
            profile=p,
            running=is_running,
            metadata=dict(quantization=quant,parameter_size=param_size,
                          max_context=details['context_length'] if type(details.get('context_length')) is int else None,
                          running=is_running),
        ))
    return result


def chatgpt_catalog(auth_directory=None, *, check=lambda:None):
    """Read live authenticated ChatGPT OAuth models without exposing credentials."""
    from rea_chatgpt import ChatGPTStore, AUTH_DIR
    from rea_model_capabilities import enrich_profile
    directory=Path(auth_directory) if auth_directory is not None else Path(AUTH_DIR)
    store=ChatGPTStore(directory)
    check()
    binding=store.binding()
    models=store.models(binding,check=check)
    result=[]
    for row in models:
        slug=row['slug']
        p=enrich_profile(dict(provider='chatgpt',base=None,model=slug,context=32768,
                              account=binding,auth_directory=str(directory.resolve()),proof=None))
        result.append(dict(id=fingerprint(p),label=slug+' — ChatGPT OAuth (hesap doğrulandı)',profile=p))
    return result


def gemini_catalog(api_key_env='GEMINI_API_KEY'):
    """Read live Gemini REST API models when an explicit API key env var is configured."""
    from rea_gemini_adapter import gemini_catalog as _fetch
    from rea_model_capabilities import enrich_profile
    models=_fetch(api_key_env)
    result=[]
    for row in models:
        ctx=row.get('input_token_limit')
        budget=min(int(ctx),128000) if isinstance(ctx,int) and ctx>=4096 else 65536
        p=enrich_profile(dict(provider='gemini',base=None,model=row['slug'],context=budget,api_key_env=api_key_env))
        result.append(dict(id=fingerprint(p),label=row['slug']+' — Gemini REST API ('+api_key_env+')',profile=p))
    return result


_AGY_EFFORT_SUFFIXES = ('-xhigh', '-high', '-medium', '-low', '-max')


def parse_antigravity_model_meta(slug, label=None):
    """Derive honest non-fabricated family & catalog effort metadata strictly from agy model slug/label."""
    s = str(slug or '')
    if s.startswith('gemini-'):
        family = 'gemini'
    elif s.startswith('claude-'):
        family = 'claude'
    elif s.startswith('gpt-'):
        family = 'gpt-oss'
    else:
        family = 'other'
    effort = None
    for suf in _AGY_EFFORT_SUFFIXES:
        if s.endswith(suf):
            effort = suf[1:]
            break
    is_orch = 'orchestrator' in s
    return dict(
        slug=s,
        display_label=str(label).strip() if isinstance(label, str) and label.strip() else s,
        family=family,
        catalog_effort=effort,
        is_orchestrator=is_orch,
        actual_model_verified=False,
    )


def summarize_antigravity_catalog_counts(source):
    """Dynamically compute disjoint Antigravity catalog category counts summing cleanly to total.

    Accepts:
    - a list/tuple of catalog entry dicts (each with `metadata` or `profile.model`)
    - a mapping containing `model_details`, `models`, or precomputed count keys
      (`models_count`, `gemini_models_count`, `claude_models_count`, `gpt_models_count`,
      `orchestrator_models_count`, `other_models_count`).
    Never hardcodes any fixed catalog total.
    """
    gemini_n = 0
    claude_n = 0
    gpt_n = 0
    orch_n = 0
    other_n = 0

    def _tally_meta(meta):
        nonlocal gemini_n, claude_n, gpt_n, orch_n, other_n
        if not isinstance(meta, dict):
            other_n += 1
            return
        if meta.get('is_orchestrator'):
            orch_n += 1
        elif meta.get('family') == 'gemini':
            gemini_n += 1
        elif meta.get('family') == 'claude':
            claude_n += 1
        elif meta.get('family') == 'gpt-oss':
            gpt_n += 1
        else:
            other_n += 1

    if isinstance(source, (list, tuple)):
        for entry in source:
            if not isinstance(entry, dict):
                other_n += 1
                continue
            meta = entry.get('metadata') if isinstance(entry.get('metadata'), dict) else None
            if meta is None:
                slug = (entry.get('profile') or {}).get('model') if isinstance(entry.get('profile'), dict) else entry.get('slug')
                meta = parse_antigravity_model_meta(slug) if isinstance(slug, str) and slug else None
            _tally_meta(meta)
        total = gemini_n + claude_n + gpt_n + orch_n + other_n
        return dict(
            total=total,
            gemini=gemini_n,
            claude=claude_n,
            gpt_oss=gpt_n,
            orchestrator=orch_n,
            other=other_n,
        )

    if isinstance(source, dict):
        details = source.get('model_details')
        if isinstance(details, dict) and details:
            for slug, meta in details.items():
                if isinstance(meta, dict) and ('family' in meta or 'is_orchestrator' in meta):
                    _tally_meta(meta)
                else:
                    _tally_meta(parse_antigravity_model_meta(slug))
            total = gemini_n + claude_n + gpt_n + orch_n + other_n
            return dict(
                total=total,
                gemini=gemini_n,
                claude=claude_n,
                gpt_oss=gpt_n,
                orchestrator=orch_n,
                other=other_n,
            )
        models_map = source.get('models')
        if isinstance(models_map, dict) and models_map:
            for slug, lbl in models_map.items():
                _tally_meta(parse_antigravity_model_meta(slug, lbl))
            total = gemini_n + claude_n + gpt_n + orch_n + other_n
            return dict(
                total=total,
                gemini=gemini_n,
                claude=claude_n,
                gpt_oss=gpt_n,
                orchestrator=orch_n,
                other=other_n,
            )
        # Reconcile from count fields when raw model list is absent (e.g. archived/partial state)
        raw_total = source.get('models_count') if isinstance(source.get('models_count'), int) and source.get('models_count') >= 0 else None
        g_v = source.get('gemini_models_count') if isinstance(source.get('gemini_models_count'), int) and source.get('gemini_models_count') >= 0 else 0
        c_v = source.get('claude_models_count') if isinstance(source.get('claude_models_count'), int) and source.get('claude_models_count') >= 0 else 0
        p_v = source.get('gpt_models_count') if isinstance(source.get('gpt_models_count'), int) and source.get('gpt_models_count') >= 0 else 0
        o_v = source.get('orchestrator_models_count') if isinstance(source.get('orchestrator_models_count'), int) and source.get('orchestrator_models_count') >= 0 else 0
        u_v = source.get('other_models_count') if isinstance(source.get('other_models_count'), int) and source.get('other_models_count') >= 0 else 0
        known_sum = g_v + c_v + p_v + o_v + u_v
        if raw_total is None:
            raw_total = known_sum
        elif raw_total > known_sum:
            u_v += (raw_total - known_sum)
        return dict(
            total=raw_total,
            gemini=g_v,
            claude=c_v,
            gpt_oss=p_v,
            orchestrator=o_v,
            other=u_v,
        )

    return dict(total=0, gemini=0, claude=0, gpt_oss=0, orchestrator=0, other=0)


def format_antigravity_catalog_counts(source, *, compact=False):
    """Format Antigravity catalog total + dynamic category breakdown reconciling exactly to total."""
    c = (
        source
        if isinstance(source, dict) and {'total', 'gemini', 'claude', 'gpt_oss', 'orchestrator', 'other'} <= set(source)
        else summarize_antigravity_catalog_counts(source)
    )
    total = int(c['total'])
    if total == 0:
        return '0 model'
    if compact:
        parts = []
        if c['gemini']:
            parts.append(f"{c['gemini']}G")
        if c['claude']:
            parts.append(f"{c['claude']}C")
        if c['gpt_oss']:
            parts.append(f"{c['gpt_oss']}GPT")
        if c['orchestrator']:
            parts.append(f"{c['orchestrator']}Orch")
        if c['other']:
            parts.append(f"{c['other']}Diğer")
        return f"{total} model: {'/'.join(parts)}" if parts else f'{total} model'
    parts = []
    if c['gemini']:
        parts.append(f"{c['gemini']} Gemini")
    if c['claude']:
        parts.append(f"{c['claude']} Claude")
    if c['gpt_oss']:
        parts.append(f"{c['gpt_oss']} GPT-OSS")
    if c['orchestrator']:
        parts.append(f"{c['orchestrator']} Orchestrator")
    if c['other']:
        parts.append(f"{c['other']} Diğer/Bilinmeyen")
    return f"{total} model ({', '.join(parts)})" if parts else f'{total} model'


def antigravity_catalog(bridge_path=None, *, expected_account=None):
    """Read official CLI model catalogue via the local MCP tool, no inference.

    When `expected_account` is supplied (standard production path), pins `V5_BRIDGE`
    and embeds the validated masked/hashed `expected_account` binding into every profile.
    """
    from rea_antigravity_adapter import (
        ACCOUNT_VERIFIED_BRIDGE,
        DEFAULT_BRIDGE,
        bridge_digest,
        is_account_verifying_bridge,
        list_models,
        trusted_bridge,
    )
    from rea_antigravity_accounts import expected_account_binding, format_account_display
    from rea_model_capabilities import enrich_profile

    binding = expected_account_binding(expected_account) if expected_account is not None else None
    if bridge_path is None:
        chosen_bridge = ACCOUNT_VERIFIED_BRIDGE if binding is not None else DEFAULT_BRIDGE
    else:
        chosen_bridge = bridge_path
    path = trusted_bridge(chosen_bridge)
    if binding is not None and not is_account_verifying_bridge(path):
        raise ValueError("Antigravity expected_account doğrulaması için v5 köprüsü gereklidir")
    if binding is None and is_account_verifying_bridge(path):
        raise ValueError("Antigravity v5 kataloğu için açık expected_account seçimi gereklidir")
    digest = bridge_digest(path)
    raw_models = list_models(path)

    def _sort_key(item):
        slug, _lbl = item
        meta = parse_antigravity_model_meta(slug, _lbl)
        if meta['is_orchestrator']:
            grp = 3
        elif meta['family'] == 'gemini':
            grp = 0
        elif meta['family'] == 'claude':
            grp = 1
        elif meta['family'] == 'gpt-oss':
            grp = 2
        else:
            grp = 4
        return (grp, slug)

    result = []
    acct_tag = f" · hesap={format_account_display(binding)}" if binding is not None else " · HESAP SEÇİLMEDİ (sevk engelli)"
    for model, label in sorted(raw_models.items(), key=_sort_key):
        meta = parse_antigravity_model_meta(model, label)
        profile = dict(
            provider='antigravity', base=None, model=model, context=32768,
            bridge_path=str(path), bridge_sha256=digest,
        )
        if binding is not None:
            profile['expected_account'] = copy.deepcopy(binding)
        profile = enrich_profile(profile)
        fam_tag = meta['family'].upper() if not meta['is_orchestrator'] else 'ORCHESTRATOR'
        result.append(dict(
            id=fingerprint(profile),
            label=f"{label} [{fam_tag} · {model}{acct_tag}] — Antigravity CLI; model kimliği bağımsız doğrulanmadı",
            profile=profile,
            metadata=meta,
        ))
    return result


def api_provider_catalog(registry_dir=None, *, registry=None, safety_reserve_tokens=512, include_inadmissible=False):
    """Read-only enumeration of configured dynamic API provider role candidates (zero network, zero secrets)."""
    from rea_api_provider_runtime import api_provider_catalog as _enumerate
    return _enumerate(
        registry_dir=registry_dir,
        registry=registry,
        safety_reserve_tokens=safety_reserve_tokens,
        include_inadmissible=include_inadmissible,
    )


def cloud_proof(path,auth_directory,run_id=None,evidence_id=None):
    """Read-only integrity-checked successful inference receipt, not cached model/list."""
    from rehkc_reference_state import _reader,_evidence
    from rea_chatgpt import ChatGPTStore
    store=ChatGPTStore(auth_directory)
    # Atomic credential replacement + protected open permits a read-only snapshot;
    # do not call summary/token/binding here (no lock/chmod/refresh/UI mutation).
    account_document=store._read()
    found=[]
    with _reader(path) as db:
        for run in db.execute('SELECT * FROM durable_runs'):
            if run_id and run['id']!=run_id:continue
            if fingerprint(json.loads(run['document'])['configuration'])!=run['config']:raise ValueError('Cloud run configuration digest mismatch')
            for row in db.execute("SELECT id FROM evidence WHERE run=? AND kind='routing_inference_receipt'",(run['id'],)):
                if evidence_id is not None and row[0]!=evidence_id:continue
                e=_evidence(db,run,row[0]);p=e['payload'];r=p.get('result',{})
                if not r.get('ok'):continue
                response=r['response'];identity=response['transport'];provenance=response.get('provenance',{})
                if (identity.get('provider')!='chatgpt' or provenance.get('terminal_event')!='response.completed'
                        or not provenance.get('response_id') or response['model']!=identity['model']
                        or provenance.get('actual_model')!=response['model']):continue
                binding=store._binding(account_document,identity['account']['account_id'])
                if identity['account']!=binding or provenance.get('account')!=binding:continue
                receipt=None
                for t in db.execute("SELECT * FROM durable_tasks WHERE run=? AND state='completed'",(run['id'],)):
                    if not t['receipt']:continue
                    candidate=_evidence(db,run,t['receipt'])
                    if (candidate['kind']=='operation_receipt' and e['id'] in candidate['parents'] and candidate['payload']['result']==r
                            and candidate['payload']['task']==t['id'] and candidate['payload']['spec_digest']==t['digest']
                            and fingerprint(json.loads(t['spec']))==t['digest']):
                        receipt=candidate;break
                if receipt is None:continue
                proof=dict(state=str(Path(path).resolve()),run_id=run['id'],evidence_id=e['id'],receipt_id=receipt['id'],
                    response_sha256=fingerprint(response))
                profile=dict(provider='chatgpt',base=None,model=response['model'],context=16384,
                    account=binding,auth_directory=str(Path(auth_directory).resolve()),proof=proof)
                found.append(dict(id=fingerprint(profile),label=response['model']+' — OAuth inference doğrulandı',profile=profile))
    if not found:raise ValueError('Seçili hesap için doğrulanmış cloud inference receipt bulunamadı')
    return found


def _validate_profile_entry(profile, *, modern=True, transfer=None):
    if not isinstance(profile,dict):raise ValueError('Missing selected model profile')
    prov=profile.get('provider')
    model=profile.get('model')
    context=profile.get('context')
    if not isinstance(model, str) or not model.strip() or '\0' in model:
        raise ValueError('Invalid profile model identifier')
    if type(context) is not int or (prov != 'api_provider' and context < 4096):
        raise ValueError('Invalid profile context budget')
    if prov=='lmstudio':
        from rea_model_adapter import LocalModelAdapter
        fields={'provider','base','model','context','runtime'}
        if modern:fields|={'transport','capability_snapshot','capability_sha256'}
        if set(profile)!=fields:raise ValueError('Invalid local profile')
        if not isinstance(profile['base'], str):raise ValueError('Invalid local profile base')
        LocalModelAdapter('lmstudio',profile['base'],model,context=context)
        runtime = profile['runtime']
        if not isinstance(runtime, dict) or runtime.get('id') != profile['model']:
            raise ValueError('Local runtime identity missing')
        if 'config' in runtime:
            config=runtime['config']
            if (not isinstance(config, dict) or
                    ('context_length' in config and
                     (type(config['context_length']) is not int or config['context_length'] < 4096))):
                raise ValueError('Invalid local runtime config/context_length')
    elif prov=='ollama':
        from rea_model_adapter import LocalModelAdapter
        fields={'provider','base','model','context','digest'}
        if modern:fields|={'transport','capability_snapshot','capability_sha256'}
        if set(profile)!=fields:raise ValueError('Invalid Ollama profile')
        if not isinstance(profile['base'], str):raise ValueError('Invalid Ollama profile base')
        if profile['digest'] is not None and not isinstance(profile['digest'], str):
            raise ValueError('Invalid Ollama profile digest')
        LocalModelAdapter('ollama',profile['base'],model,context=context)
    elif prov=='chatgpt':
        fields={'provider','base','model','context','account','auth_directory','proof'}
        if modern:fields|={'transport','capability_snapshot','capability_sha256'}
        if set(profile)!=fields:raise ValueError('Invalid cloud profile')
        auth_dir=profile['auth_directory']
        if (profile['base'] is not None or not isinstance(auth_dir, str) or '\0' in auth_dir
                or not Path(auth_dir).is_absolute() or context > 128000):
            raise ValueError('Invalid OAuth profile')
        account=profile['account']
        account_text=('account_id','client_id','issuer','resource','host_id','subject_sha256','plan_type')
        if (not isinstance(account, dict) or 'account_id' not in account
                or any(not isinstance(account[key], str) or not account[key].strip()
                       for key in account_text if key in account)
                or ('plan_enabled' in account and type(account['plan_enabled']) is not bool)):
            raise ValueError('Invalid OAuth account binding')
        proof=profile['proof']
        if proof is not None and (
            not isinstance(proof, dict)
            or any(not isinstance(proof.get(key), str) or not proof[key].strip() or '\0' in proof[key]
                   for key in ('state','run_id'))
            or type(proof.get('evidence_id')) is not int or proof['evidence_id'] < 1
            or ('receipt_id' in proof and (type(proof['receipt_id']) is not int or proof['receipt_id'] < 1))
            or ('response_sha256' in proof and not isinstance(proof['response_sha256'], str))
        ):
            raise ValueError('Invalid OAuth proof')
        if transfer is not None and (not transfer['allow_goal'] or not transfer['allow_task_scope']):
            raise ValueError('Cloud goal/task/schema transfer not authorized')
    elif prov=='gemini':
        fields={'provider','base','model','context','api_key_env'}
        if modern:fields|={'transport','capability_snapshot','capability_sha256'}
        if (set(profile)!=fields or profile['base'] is not None or context > 1048576
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', model)
                or not isinstance(profile['api_key_env'], str)
                or not re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', profile['api_key_env'])):
            raise ValueError('Invalid Gemini profile')
        if transfer is not None and (not transfer['allow_goal'] or not transfer['allow_task_scope']):
            raise ValueError('Gemini cloud transfer requires explicit scope grant')
    elif prov=='antigravity':
        fields={'provider','base','model','context','bridge_path','bridge_sha256'}
        has_expected='expected_account' in profile
        if has_expected:
            fields.add('expected_account')
        if modern:fields|={'transport','capability_snapshot','capability_sha256'}
        if set(profile)!=fields or profile['base'] is not None or context > 32768 or len(model) > 120:
            raise ValueError('Invalid Antigravity profile')
        from rea_antigravity_adapter import trusted_bridge, bridge_digest, is_account_verifying_bridge
        bridge_path=profile['bridge_path']
        if not isinstance(bridge_path, str) or '\0' in bridge_path or not Path(bridge_path).is_absolute():
            raise ValueError('Invalid Antigravity bridge path')
        if not isinstance(profile['bridge_sha256'], str):
            raise ValueError('Invalid Antigravity bridge digest')
        try:
            resolved_bridge=trusted_bridge(bridge_path)
            digest=bridge_digest(resolved_bridge)
        except RecoveryRequired:
            raise
        except (OSError, RuntimeError) as exc:
            raise ValueError('Pinned Antigravity MCP bridge unavailable or changed') from exc
        if str(resolved_bridge)!=bridge_path or profile['bridge_sha256']!=digest:
            raise ValueError('Pinned Antigravity MCP bridge unavailable or changed')
        if is_account_verifying_bridge(resolved_bridge):
            if not has_expected or profile['expected_account'] is None:
                raise ValueError('Antigravity v5 profili açık expected_account bağlaması gerektirir (sessiz hesap varsayımı kapalı)')
            from rea_antigravity_accounts import validate_expected_account_binding
            validate_expected_account_binding(profile['expected_account'])
        elif has_expected and profile['expected_account'] is not None:
            raise ValueError('Antigravity expected_account doğrulaması v5 köprüsü gerektirir; eski köprü desteklemez')
        if transfer is not None and (not transfer['allow_goal'] or not transfer['allow_task_scope']):
            raise ValueError('Antigravity cloud transfer requires explicit scope grant')
    elif prov=='api_provider':
        from rea_api_provider_runtime import validate_api_provider_profile
        validate_api_provider_profile(profile,modern=modern,transfer=transfer)
    else:raise ValueError('Unverified provider; Codex CLI disabled')
    if modern:
        from rea_model_capabilities import validate_profile
        validate_profile(profile)


MAX_FALLBACK_BENCH=3


def _fallback_profile_ids(fb):
    if not isinstance(fb,dict):return []
    if 'profiles' in fb:
        return list(fb['profiles']) if isinstance(fb['profiles'],list) else []
    if fb.get('profile') is not None:
        return [fb['profile']]
    return []


def _per_role_fallback_map(fb):
    if not isinstance(fb,dict) or 'per_role' not in fb:return {}
    raw=fb.get('per_role')
    if not isinstance(raw,dict):return {}
    return {k:list(v) for k,v in raw.items() if isinstance(k,str) and isinstance(v,list)}


def validate_policy(document,target=None,*,required_roles=None):
    if not isinstance(document, dict):
        raise ValueError('Invalid role policy: expected a JSON object')
    try:
        p=copy.deepcopy(document)
    except RecursionError as exc:
        raise ValueError('Role policy nesting is too deep') from exc
    allowed_keys={'schema','target_sha256','roles','profiles','authority','transfer'}
    if 'fallback' in p:allowed_keys.add('fallback')
    if set(p)!=allowed_keys or p['schema'] not in (LEGACY_SCHEMA,SCHEMA):
        raise ValueError('Invalid role policy')
    roles=p['roles']
    profiles=p['profiles']
    if not isinstance(roles, dict):
        raise ValueError('roles: expected a JSON object')
    if not isinstance(profiles, dict):
        raise ValueError('profiles: expected a JSON object')
    if not 1 <= len(profiles) <= 64 or any(not isinstance(pid, str) or not pid.strip() for pid in profiles):
        raise ValueError('profiles: expected 1 to 64 named profiles')
    fb_ids=[]
    per_role_fb={}
    per_role_ids=[]
    auto_fb=False
    if 'fallback' in p:
        fb=p['fallback']
        if not isinstance(fb,dict) or type(fb.get('auto_fallback')) is not bool:
            raise ValueError('Invalid fallback configuration')
        auto_fb=bool(fb['auto_fallback'])
        if 'profiles' in fb or 'per_role' in fb:
            allowed_fb={'auto_fallback'}
            if 'profiles' in fb:allowed_fb.add('profiles')
            if 'per_role' in fb:allowed_fb.add('per_role')
            if 'allow_ollama_load' in fb:
                if type(fb['allow_ollama_load']) is not bool:raise ValueError('Invalid Ollama load authorization flag')
                allowed_fb.add('allow_ollama_load')
            if set(fb)!=allowed_fb:
                raise ValueError('Invalid ordered fallback bench configuration')
            if 'profiles' in fb:
                if not isinstance(fb['profiles'],list):
                    raise ValueError('Invalid ordered fallback bench configuration')
                if len(fb['profiles'])>MAX_FALLBACK_BENCH:
                    raise ValueError(f'En fazla {MAX_FALLBACK_BENCH} sıralı yedek model seçilebilir')
                if any(not isinstance(pid,str) or pid not in profiles for pid in fb['profiles']):
                    raise ValueError('Fallback profile not in policy profiles')
                if len(fb['profiles'])!=len(set(fb['profiles'])):
                    raise ValueError('Yedek listesinde aynı model birden fazla kez seçilemez')
                fb_ids=list(fb['profiles'])
            if 'per_role' in fb:
                raw_pr=fb['per_role']
                if not isinstance(raw_pr,dict):
                    raise ValueError('Invalid per-role fallback configuration')
                for r_name,r_list in raw_pr.items():
                    if r_name not in ACTIVE_FALLBACK_ROLES:
                        raise ValueError(f'Rol bazlı yedek yalnız aktif 4 karar rolü için tanımlanabilir: {r_name}')
                    if not isinstance(r_list,list):
                        raise ValueError(f'Geçersiz rol yedek listesi: {r_name}')
                    if len(r_list)>MAX_FALLBACK_BENCH:
                        raise ValueError(f'{r_name}: en fazla {MAX_FALLBACK_BENCH} sıralı yedek seçilebilir')
                    if any(not isinstance(pid,str) or pid not in profiles for pid in r_list):
                        raise ValueError(f'{r_name}: yedek profili politika profillerinde bulunamadı')
                    if len(r_list)!=len(set(r_list)):
                        raise ValueError(f'{r_name}: aynı model birden fazla yedek sırasında seçilemez')
                    per_role_fb[r_name]=list(r_list)
                    per_role_ids.extend(r_list)
            if auto_fb and not fb_ids and not any(per_role_fb.values()):
                raise ValueError('Auto fallback requires at least one explicitly selected backup profile')
        else:
            allowed_fb={'auto_fallback','profile'}
            if 'allow_ollama_load' in fb:
                if type(fb['allow_ollama_load']) is not bool:raise ValueError('Invalid Ollama load authorization flag')
                allowed_fb.add('allow_ollama_load')
            if set(fb)!=allowed_fb:
                raise ValueError('Invalid fallback configuration')
            if fb['profile'] is not None and (not isinstance(fb['profile'], str) or fb['profile'] not in profiles):
                raise ValueError('Fallback profile not in policy profiles')
            if auto_fb and fb['profile'] is None:
                raise ValueError('Auto fallback requires an explicitly selected fallback profile')
            if fb['profile'] is not None:fb_ids=[fb['profile']]
    from rea_cloud_adapter import CloudConsent
    grant=p.get('authority')
    if (not isinstance(grant,dict) or set(grant)!=set(AUTHORITY)
            or grant.get('mode')!=AUTHORITY['mode']
            or type(grant.get('full_intervention')) is not bool
            or (p['schema']==LEGACY_SCHEMA and grant['full_intervention'])):
        raise ValueError('Unsupported role authority/transfer')
    if not isinstance(p['transfer'], dict) or any(type(v) is not bool for v in p['transfer'].values()):
        raise ValueError('Unsupported role transfer grants')
    if set(p['transfer'])!={'allow_goal','allow_excerpts','allow_task_scope'}:raise ValueError('Invalid transfer grants')
    CloudConsent(p['target_sha256'],**p['transfer'])
    if target is not None and p['target_sha256']!=target:raise RecoveryRequired('Role policy target changed')
    req_roles=set(ACTIVE_STATIC_ROLES) if required_roles is None else set(required_roles)
    role_keys=set(roles)
    if not role_keys.issubset(ROLES) or not req_roles.issubset(role_keys):
        raise ValueError('Explicit bindings required for all decision roles')
    modern=p['schema']==SCHEMA
    calls_by_profile={}
    for role,row in roles.items():
        if not isinstance(row, dict) or set(row)!={'profile','mode','locked','reasoning','calls','full_intervention','rule'}:
            raise ValueError(f'roles.{role}: invalid role row')
        pid=row['profile']
        if not isinstance(pid, str) or pid not in profiles:
            raise ValueError(f'roles.{role}.profile: expected a named policy profile')
        if modern:
            from rea_model_capabilities import preference
            preference(row['reasoning'],admit=True)
        if (row['mode'] not in ('default','manual') or type(row['locked']) is not bool or (not modern and row['reasoning'] is not None)
                or type(row['full_intervention']) is not bool
                or (not modern and row['full_intervention'])
                or type(row['calls']) is not int or not 1<=row['calls']<=24):
            raise ValueError('Unverified reasoning, authority or call budget')
        if row['rule']!=('manual-pinned' if row['mode']=='manual' else 'current-local-form-model'):
            raise ValueError('Unknown automatic assignment rule')
        calls_by_profile[pid]=calls_by_profile.get(pid,0)+row['calls']
    fallback_ids=set(fb_ids)|set(per_role_ids)
    referenced_profiles=calls_by_profile.keys() | fallback_ids
    if modern and set(profiles) != referenced_profiles:
        raise ValueError('Unbound capability profiles are not part of a v2 role policy')
    for pid,profile in profiles.items():
        transfer=p['transfer'] if pid in calls_by_profile or (auto_fb and pid in fallback_ids) else None
        _validate_profile_entry(profile,modern=modern,transfer=transfer)
        if profile['provider']=='chatgpt' and calls_by_profile.get(pid,0)>12:
            raise ValueError('Shared OAuth adapter limit is 12 calls; lower selected role budgets')
    if grant['full_intervention']!=any(v['full_intervention'] for v in roles.values()):
        raise ValueError('Full LAB intervention grant must match explicit role switches')
    if sum(calls_by_profile.values())>24:raise ValueError('Shared maximum 24 model calls exceeded')
    return p


def build_role_adapter(profile, target, transfer, *, modern=True, reasoning=None, max_calls=24,
                       connection_test_only=False, connection_test_mode=False,
                       connection_test_max_output_tokens=None, allow_disabled_for_roles_test_only=False):
    from rea_model_adapter import LocalModelAdapter
    from rea_cloud_adapter import ChatGPTModelAdapter,CloudConsent
    from rea_model_capabilities import decision_binding,enrich_profile,LEGACY
    _validate_profile_entry(profile,modern=modern,transfer=transfer)
    binding=decision_binding(profile,reasoning if reasoning is not None else LEGACY) if modern else None
    prov=profile['provider']
    if prov=='lmstudio':
        return LocalModelAdapter('lmstudio',profile['base'],profile['model'],max_calls=max_calls,context=profile['context'],output_tokens=1024,decision_binding=binding)
    if prov=='ollama':
        return LocalModelAdapter('ollama',profile['base'],profile['model'],max_calls=max_calls,context=profile['context'],output_tokens=1024,decision_binding=binding)
    if prov=='gemini':
        from rea_gemini_adapter import GeminiApiAdapter
        return GeminiApiAdapter(profile['model'],CloudConsent(target,**transfer),api_key_env=profile['api_key_env'],
                                context=profile['context'],max_calls=max_calls,decision_binding=binding)
    if prov=='antigravity':
        from rea_antigravity_adapter import AntigravityMcpAdapter
        return AntigravityMcpAdapter(
            profile['model'],CloudConsent(target,**transfer),
            bridge_path=profile['bridge_path'],expected_digest=profile['bridge_sha256'],
            max_calls=max_calls,context=profile['context'],decision_binding=binding,
            expected_account=profile.get('expected_account'))
    if prov=='api_provider':
        from rea_api_provider_runtime import build_api_provider_adapter
        if (connection_test_mode or connection_test_only) and max_calls != 1:
            raise ValueError('connection_test_mode requires max_calls=1')
        return build_api_provider_adapter(
            profile,target,transfer,decision_binding=binding,
            max_calls=max_calls,
            connection_test_only=connection_test_only,
            connection_test_mode=connection_test_mode,
            connection_test_max_output_tokens=connection_test_max_output_tokens,
            allow_disabled_for_roles_test_only=allow_disabled_for_roles_test_only,
        )
    from rea_chatgpt import ChatGPTStore
    proof=profile['proof']
    if proof is not None:
        proofs=cloud_proof(proof['state'],profile['auth_directory'],proof['run_id'],proof['evidence_id'])
        if not any((enrich_profile(x['profile']) if modern else x['profile'])==profile for x in proofs):
            raise RecoveryRequired('Cloud proof or account identity changed')
    adapter=ChatGPTModelAdapter(profile['model'],CloudConsent(target,**transfer),store=ChatGPTStore(profile['auth_directory']),
        account_id=profile['account']['account_id'],max_calls=12,context=profile['context'],decision_binding=binding)
    if adapter.account_binding!=profile['account']:raise RecoveryRequired('Cloud binding changed')
    return adapter


def test_model_connection(profile, *, target_sha256=None, transfer=None, allow_ollama_load=False,
                          allow_disabled_for_roles_test_only=False, check=lambda: None):
    """Real bounded readiness + structured-output check before starting analysis (no auto-load)."""
    from rea_model_adapter import object_schema
    from rea_model_capabilities import enrich_profile
    from rea_openai_compatible_adapter import CONNECTION_TEST_MAX_OUTPUT_TOKENS
    p=enrich_profile(profile) if 'capability_snapshot' not in profile else copy.deepcopy(profile)
    prov=p['provider']
    is_api_probe=(prov=='api_provider')
    sha=('0'*64) if is_api_probe else (target_sha256 or ('0'*64))
    if is_api_probe and (
        not isinstance(transfer, dict)
        or transfer.get('allow_goal') is not True
        or transfer.get('allow_task_scope') is not True
    ):
        return dict(ok=False, provider=prov, model=p['model'], state='blocked',
                    reason='Cloud goal/task/schema transfer not authorized', actual_model_verified=False)
    grant=transfer or dict(allow_goal=True,allow_excerpts=False,allow_task_scope=True)
    role_waiver=bool(allow_disabled_for_roles_test_only and is_api_probe)
    adapter=build_role_adapter(
        p,sha,grant,modern=True,
        max_calls=1 if is_api_probe else 24,
        connection_test_mode=is_api_probe,
        connection_test_max_output_tokens=CONNECTION_TEST_MAX_OUTPUT_TOKENS if is_api_probe else None,
        allow_disabled_for_roles_test_only=role_waiver,
    )
    schema=object_schema({'ready':{'type':'boolean'}})
    msgs=[{'role':'system','content':'Return JSON with ready=true. No tools.'},
          {'role':'user','content':json.dumps(dict(target_sha256=sha,goal='Connection readiness test',
              role='planner',instruction='Return ready=true.',evidence=[]))}]
    try:
        check()
        if is_api_probe or prov in ('chatgpt','gemini','antigravity'):
            prep=adapter.prepare(check=check)
        elif prov=='ollama':
            tags=adapter.request('/api/tags',None,timeout=10)['models']
            if not any(x.get('name')==p['model'] or x.get('model')==p['model'] for x in tags):
                return dict(ok=False,provider=prov,model=p['model'],state='not_installed',
                            reason='Ollama modeli kurulu değil (otomatik indirme kapalı): '+p['model'])
            check()
            running=ollama_running_models(p['base'])
            if p['model'] not in running and not allow_ollama_load:
                return dict(ok=False,provider=prov,model=p['model'],state='not_loaded',
                            reason='Ollama modeli bellekte çalışır durumda değil (/api/ps); otomatik yükleme kapalı.')
            prep=dict(state='running' if p['model'] in running else 'installed_load_authorized')
        else:
            current=local_catalog(p['base'])
            if not any(x['profile']['model']==p['model'] for x in current):
                return dict(ok=False,provider=prov,model=p['model'],state='not_loaded',
                            reason='LM Studio modeli yüklü değil (otomatik yükleme kapalı): '+p['model'])
            prep=dict(state='loaded')
        res=adapter.complete(msgs,schema,timeout=45,check=check)
        ok=res.get('value')=={'ready':True}
        out=dict(ok=ok,provider=prov,model=res.get('model',p['model']),state='verified' if ok else 'invalid_output',
                 elapsed=res.get('elapsed'),usage=res.get('usage') or {},prepare=prep)
        if is_api_probe:
            out['actual_model_verified']=False
            out['connection_test_mode']=True
            out['connection_test_only']=role_waiver
            out['allow_disabled_for_roles_test_only']=role_waiver
            out['enabled_for_roles_unchanged']=True
            out['wire_max_tokens']=adapter._wire_max_output_tokens
            out['probe_reasoning_effort']=adapter._probe_reasoning_effort
            out['receipt']=copy.deepcopy(adapter.last_receipt) if adapter.last_receipt is not None else None
        return out
    except Exception as exc:
        out_err=dict(ok=False,provider=prov,model=p['model'],state='failed',
                     error_type=type(exc).__name__,reason=str(exc)[:300],
                     provenance=getattr(exc,'provenance',None),
                     actual_model_verified=False if is_api_probe else None,
                     connection_test_mode=True if is_api_probe else None,
                     connection_test_only=role_waiver if is_api_probe else None,
                     allow_disabled_for_roles_test_only=role_waiver if is_api_probe else None)
        if is_api_probe:
            out_err['enabled_for_roles_unchanged']=True
            out_err['wire_max_tokens']=adapter._wire_max_output_tokens
            out_err['probe_reasoning_effort']=adapter._probe_reasoning_effort
            out_err['receipt']=copy.deepcopy(adapter.last_receipt) if adapter.last_receipt is not None else None
        return out_err


def reassign_role_model(state_path, run_id, role, new_profile, *, reason='operator_reassignment'):
    """Record an operator-authorized model reassignment for an unstarted or paused role."""
    from datetime import datetime, timezone
    from rea_orchestrator import EvidenceStore
    from rea_task_store import TaskStore, owner_alive
    from rea_model_capabilities import enrich_profile
    if role not in ROLES:raise ValueError('Unknown decision role: '+str(role))
    if not isinstance(reason,str) or not 1<=len(reason.strip())<=240:raise ValueError('Invalid reassignment reason')
    store=EvidenceStore(state_path)
    store.run_limits=getattr(store,'run_limits',{})
    store.run_limits[run_id]=(4096,64*1024**2)
    try:
        journal=TaskStore(store)
        run=journal.run(run_id)
        if run['state'] in ('completed','cancelled'):raise RecoveryRequired('Tamamlanmış veya iptal edilmiş RUN içinde model değiştirilemez')
        cfg=run['document']['configuration']['configuration']
        policy=cfg.get('role_policy')
        if not policy:raise RecoveryRequired('Bu RUN rol bazlı politika kullanmıyor')
        policy=validate_policy(policy,run['target'])
        def _matching_role_tasks(task_map):
            matched=[]
            for k,t in task_map.items():
                if k==role or k.startswith(f'decision/{role}/'):
                    matched.append(t)
                elif k.startswith('routing-call/') or k.startswith('routing-v2/'):
                    prof=((t.get('spec') or {}).get('invocation') or {}).get('parameters',{}).get('profile')
                    if prof==role or (isinstance(prof,str) and prof.startswith(f'{role}-fallback-')):
                        matched.append(t)
            return matched
        tasks=journal.tasks(run_id)
        role_tasks=_matching_role_tasks(tasks)
        if any(t['state']=='running' for t in role_tasks) and run['owner'] and owner_alive(run['owner']) is not False:
            raise RecoveryRequired(f'{role} rolü şu an çalışıyor; değiştirmek için önce görevi duraklatın')
        modern=policy['schema']==SCHEMA
        normalized=enrich_profile(new_profile) if modern and 'capability_snapshot' not in new_profile else copy.deepcopy(new_profile)
        _validate_profile_entry(normalized,modern=modern,transfer=policy['transfer'])
        if normalized['provider']=='chatgpt':
            from rea_chatgpt import ChatGPTStore
            store_cg=ChatGPTStore(normalized['auth_directory'])
            store_cg.assert_binding(normalized['account'])
        existing_cp=journal.load_checkpoint(run_id,'role-overrides')
        overrides=copy.deepcopy(existing_cp['result']) if existing_cp else {}
        prev_entry=overrides.get(role)
        previous_profile=prev_entry['profile'] if prev_entry else policy['profiles'][policy['roles'][role]['profile']]
        ts=datetime.now(timezone.utc).isoformat()
        event_payload=dict(
            schema='rea.role-reassignment/1',
            run_id=run_id,
            role=role,
            timestamp_utc=ts,
            previous_model=dict(
                provider=previous_profile['provider'],
                model=previous_profile['model'],
                base=previous_profile.get('base'),
                transport=previous_profile.get('transport'),
                context=previous_profile.get('context'),
                capability_sha256=previous_profile.get('capability_sha256'),
                profile_sha256=fingerprint(previous_profile),
                **({'expected_account': copy.deepcopy(previous_profile['expected_account'])}
                   if previous_profile.get('expected_account') is not None else {}),
                **({k: previous_profile[k] for k in ('instance_id','account_id','secret_ref_id','secret_ref_version','endpoint_binding_sha256','structured_output_mode') if k in previous_profile}
                   if previous_profile.get('provider') == 'api_provider' else {}),
            ),
            new_model=dict(
                provider=normalized['provider'],
                model=normalized['model'],
                base=normalized.get('base'),
                transport=normalized.get('transport'),
                context=normalized.get('context'),
                capability_sha256=normalized.get('capability_sha256'),
                profile_sha256=fingerprint(normalized),
                **({'expected_account': copy.deepcopy(normalized['expected_account'])}
                   if normalized.get('expected_account') is not None else {}),
                **({k: normalized[k] for k in ('instance_id','account_id','secret_ref_id','secret_ref_version','endpoint_binding_sha256','structured_output_mode') if k in normalized}
                   if normalized.get('provider') == 'api_provider' else {}),
            ),
            reason=reason.strip(),
            operator_authorized=True,
            role_started=bool(role_tasks),
        )
        with journal.transaction():
            fresh_run=journal.run(run_id)
            if fresh_run['state'] in ('completed','cancelled'):
                raise RecoveryRequired('Tamamlanmış veya iptal edilmiş RUN içinde model değiştirilemez')
            fresh_role_tasks=_matching_role_tasks(journal.tasks(run_id))
            if any(t['state']=='running' for t in fresh_role_tasks) and fresh_run['owner'] and owner_alive(fresh_run['owner']) is not False:
                raise RecoveryRequired(f'{role} rolü şu an çalışıyor; değiştirmek için önce görevi duraklatın')
            ev_id=store.append(run_id,run['target'],'operator','role_model_reassignment',event_payload)
            overrides[role]=dict(profile=normalized,timestamp_utc=ts,reason=reason.strip(),evidence_ref=ev_id)
            last_rev=journal.db.execute(
                'SELECT COALESCE(MAX(revision), 0) FROM durable_checkpoints WHERE run=? AND key=?',
                (run_id,'role-overrides'),
            ).fetchone()[0]
            rev=last_rev+1
            payload=dict(run=run_id,target=run['target'],config=run['config'],key='role-overrides',
                         revision=rev,state=dict(result=overrides))
            from rea_operations import canonical
            journal.db.execute('INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)',
                               (run_id,'role-overrides',rev,canonical(payload),fingerprint(payload)))
            journal._event(run_id,None,'role_model_reassigned',dict(role=role,evidence_ref=ev_id,
                previous=event_payload['previous_model'],new=event_payload['new_model'],timestamp_utc=ts))
        return dict(evidence_ref=ev_id,override=overrides[role],event=event_payload)
    finally:
        store.close()


def make_roles(document,target):
    p=validate_policy(document,target);cache={};assignments={}
    modern=p['schema']==SCHEMA
    for role,row in p['roles'].items():
        profile=p['profiles'][row['profile']]
        from rea_model_capabilities import adapter_key
        key=adapter_key(profile,row['reasoning']) if modern else row['profile']
        if key not in cache:
            cache[key]=build_role_adapter(profile,target,p['transfer'],modern=modern,reasoning=row['reasoning'])
        assignments[role]=(role,cache[key])
    fallback_adapters=[]
    fallback_profiles=[]
    per_role_adapters={}
    per_role_profiles={}
    per_role_preferences={}
    fb=p.get('fallback') or {}
    allow_ollama_load=bool(fb.get('allow_ollama_load',False))
    raw_per_role=_per_role_fallback_map(fb)
    for r_name,r_ids in raw_per_role.items():
        per_role_preferences[r_name]=[
            dict(provider=p['profiles'][pid]['provider'],model=p['profiles'][pid]['model'],profile_id=pid)
            for pid in r_ids if pid in p['profiles']
        ]
    if fb.get('auto_fallback'):
        fb_cache={}
        def _get_fb_adapter(pid):
            fb_profile=p['profiles'][pid]
            if pid not in fb_cache:
                fb_cache[pid]=build_role_adapter(fb_profile,target,p['transfer'],modern=modern)
            return fb_cache[pid],fb_profile
        for fb_id in _fallback_profile_ids(fb):
            fb_adapter,fb_profile=_get_fb_adapter(fb_id)
            fallback_adapters.append(fb_adapter)
            fallback_profiles.append(fb_profile)
        for r_name,r_ids in raw_per_role.items():
            if not r_ids:continue
            r_ad,r_pr=[],[]
            for pid in r_ids:
                fb_adapter,fb_profile=_get_fb_adapter(pid)
                r_ad.append(fb_adapter)
                r_pr.append(fb_profile)
            per_role_adapters[r_name]=r_ad
            per_role_profiles[r_name]=r_pr
    has_active_fb=bool(fb.get('auto_fallback') and (fallback_adapters or any(per_role_adapters.values())))
    roles=RoleModels(assignments,{role:r['calls'] for role,r in p['roles'].items()},
                     policy=p,fallback=dict(auto_fallback=has_active_fb,
                                            adapters=fallback_adapters,
                                            adapter=fallback_adapters[0] if fallback_adapters else None,
                                            profiles=fallback_profiles,
                                            per_role_adapters=per_role_adapters,
                                            per_role_profiles=per_role_profiles,
                                            per_role_preferences=per_role_preferences))
    def prepare(adapter,profile,check):
        import inspect
        from rea_inference import ModelUnavailable
        check()
        selected=next((p['profiles'][row['profile']] for role,row in p['roles'].items() if assignments[role][1] is adapter),None)
        if selected is None:
            # Dynamically reassigned or fallback adapter: resolve from active overrides or bench
            selected=roles.profile_for(adapter)
        if selected is None:
            raise RecoveryRequired('Active adapter has no verified operator profile')
        if selected['provider']=='antigravity':
            from rea_antigravity_adapter import _binding_check
            with _binding_check(check):
                res=adapter.prepare(check=check) if 'check' in inspect.signature(adapter.prepare).parameters else adapter.prepare()
            check()
            return res
        if selected['provider'] in ('chatgpt','gemini','api_provider'):
            res=adapter.prepare(check=check) if 'check' in inspect.signature(adapter.prepare).parameters else adapter.prepare()
            check()
            return res
        if selected['provider']=='ollama':
            tags=adapter.request('/api/tags',None,check,10)['models']
            if not any(x.get('name')==selected['model'] or x.get('model')==selected['model'] for x in tags):
                raise ModelUnavailable('Installed Ollama model missing; no auto-download')
            running=ollama_running_models(selected['base'])
            if selected['model'] not in running and not allow_ollama_load:
                raise ModelUnavailable('Ollama model is not loaded in memory (/api/ps); auto-load disabled')
            return dict(state='running_ollama_model' if selected['model'] in running else 'installed_ollama_model_load_authorized',
                        model=selected['model'])
        current=local_catalog(selected['base'])
        if modern:
            from rea_model_capabilities import enrich_profile
            current=[dict(x,profile=enrich_profile(x['profile'])) for x in current]
        else:
            current=[dict(x,profile={k:v for k,v in x['profile'].items() if k in ('provider','base','model','context','runtime')}) for x in current]
        if not any(x['profile']==selected for x in current):raise ModelUnavailable('Loaded model runtime/config/capability changed; no auto-load')
        return dict(state='pinned_loaded_model',model=selected['model'])
    return roles,prepare


def validate_guarantees(document,policy=None,*,execution_bindings=None):
    """Optional /3 section; /1 and /2 documents and UI remain byte-compatible."""
    from rea_model_capabilities import validate_assurance_scope,GUARANTEES
    phased=isinstance(document,dict) and document.get('schema')=='rea.role-guarantees/2'
    if (not isinstance(document,dict) or set(document)!={'schema','roles'} or document['schema'] not in ('rea.role-guarantees/1','rea.role-guarantees/2')
            or not isinstance(document['roles'],dict) or not document['roles'] or not set(document['roles'])<=set(ROLES)):
        raise ValueError('Invalid role guarantee section')
    for role,contract in document['roles'].items():
        if not isinstance(contract,dict) or set(contract)!={'scope','requires','proofs'}:raise ValueError('Invalid role guarantee contract')
        validate_assurance_scope(contract['scope'])
        req=contract['requires'];proofs=contract['proofs']
        if (contract['scope']['role']!=role or not isinstance(req,list) or any(not isinstance(x,str) or x not in GUARANTEES for x in req)
                or len(req)!=len(set(req)) or not isinstance(proofs,list) or not (0 if phased else 1)<=len(proofs)<=16):raise ValueError('Invalid guarantee requirements')
        if policy is not None:
            profile=policy['profiles'][policy['roles'][role]['profile']];identity=contract['scope']['model_identity']
            fields=('provider','model') if phased and execution_bindings is not None else ('provider','model','transport')
            if contract['scope']['target_sha256']!=policy['target_sha256'] or any(identity.get(k)!=profile.get(k) for k in fields):
                raise RecoveryRequired('Role/guarantee model or target binding mismatch; SDK transport not routed')
            if phased and execution_bindings is not None and execution_bindings.get(role)!=identity:
                raise RecoveryRequired('Actual assigned adapter differs from assurance scope')
        for proof in proofs:
            if (not isinstance(proof,dict) or set(proof)!={'selector','sha256'} or not isinstance(proof['sha256'],str)
                    or len(proof['sha256'])!=64 or any(c not in '0123456789abcdef' for c in proof['sha256'])):
                raise ValueError('Pinned evidence selector/hash required')
    return copy.deepcopy(document)


def validate_assured_policy(document,target=None,*,execution_bindings=None):
    """Explicit /3 review or opt-in execution. Normal UI/factory reject /3,
    preventing an unaware editor from silently dropping guarantee requirements.
    """
    p=copy.deepcopy(document)
    if (not isinstance(p,dict) or set(p)!={'schema','target_sha256','roles','profiles','authority','transfer','guarantees'}
            or p['schema']!=ASSURED_SCHEMA):raise ValueError('Invalid assured role policy')
    base={k:v for k,v in p.items() if k!='guarantees'};base['schema']=SCHEMA
    validate_policy(base,target);validate_guarantees(p['guarantees'],p,execution_bindings=execution_bindings)
    if p['guarantees']['schema']=='rea.role-guarantees/2' and execution_bindings is None:
        raise RecoveryRequired('Phase-aware /3 requires explicit execution bindings; no downgrade')
    return p


def admit_guarantees(contract,*,production=True):
    """Offline admission only; source receipts are never modified or executed."""
    from rea_model_capabilities import assess_guarantees
    validate_guarantees(dict(schema='rea.role-guarantees/1',roles={contract['scope']['role']:contract}))
    review=assess_guarantees(contract['scope'],contract['requires'],contract['proofs'])
    if not review['matched'] or (production and review['production_blocked']):
        error=RecoveryRequired('Role guarantee admission denied: '+(','.join(review['missing']) or 'invalid evidence / existing production block'))
        error.assurance=review
        raise error
    return review


def bind_assured_roles(models,coordinator):
    """Explicit /3 lane only. Does not register an SDK adapter in make_roles."""
    cfg=coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
    p=validate_assured_policy(cfg.get('role_policy'),coordinator.master.digest,
        execution_bindings={r:a.identity for r,(_,a) in models.assignments.items()})
    if p['guarantees']['schema']!='rea.role-guarantees/2' or set(p['guarantees']['roles'])!=set(models.assignments):
        raise RecoveryRequired('Every executing role requires a phased assurance contract')
    mode=cfg.get('assurance_mode')
    if mode not in ('production','experimental_decision_only'):raise RecoveryRequired('Explicit assurance execution mode required')
    for role,(group,adapter) in models.assignments.items():
        row=p['roles'][role];profile=p['profiles'][row['profile']]
        if adapter.identity.get('receipt_schema')!='rea.inference-outcome/2':
            raise RecoveryRequired('Phase-aware /3 requires the existing /2 receipt protocol')
        if models.limits[group]!=row['calls']:raise RecoveryRequired('Assured role call limit differs from policy')
        if str(adapter.identity.get('transport','')).startswith('lmstudio.sdk2'):
            from rea_sdk_public_experiment import PublicSDKExperiment
            if (type(adapter) is not PublicSDKExperiment or adapter.pin['profile']!=profile or mode!='experimental_decision_only'
                    or adapter.public_policy['mode']!='experimental_decision_only'):
                raise RecoveryRequired('SDK production admission remains blocked')
        elif adapter.identity.get('production_admission')=='blocked':raise RecoveryRequired('Provider production admission blocked')
    return p


def assured_admission(models,role,messages,schema):
    """Use the same authoritative validator, with immutable causal refs/intent."""
    from rea_model_capabilities import assurance_scope
    from rea_task_contract import TaskContract
    from rea_decision_repair import constrain_citations,validate_decision
    c=models.coordinator;cfg=c.journal.run(c.run_id)['document']['configuration']['configuration']
    if cfg.get('role_policy')!=models.assured_policy:raise RecoveryRequired('Pinned assurance policy changed')
    aid=copy.deepcopy(cfg['role_admissions'][role])
    actual=dict(cfg,adapter=models.expected(role).identity,admission_identity=aid,
        messages_sha256=fingerprint(messages),schema_sha256=fingerprint(schema))
    scope=assurance_scope(c.master.digest,actual)
    expected=models.assured_policy['guarantees']['roles'][role]['scope']
    if scope!=expected:raise RecoveryRequired('Phase-aware immutable request scope changed')
    body=json.loads(messages[1]['content']);task=TaskContract.parse(cfg['task_contract'],c.master.digest)
    requested=body.get('task_contract',{})
    if (body.get('role')!=scope['role'] or body.get('target_sha256')!=c.master.digest
            or requested.get('document')!=task.document or requested.get('sha256')!=task.digest):
        raise RecoveryRequired('Request role, target or TaskContract differs from admission')
    refs=aid['required_refs'];visible={e['id'] for e in c.master.store.read(c.run_id,c.master.digest)}
    if (not isinstance(refs,list) or any(type(r) is not int or r not in visible for r in refs)
            or len(refs)!=len(set(refs))):raise RecoveryRequired('Missing or foreign admission evidence')
    if aid!=phase_admission_identity(role,task,refs,aid['allowed_actions'],schema):
        raise RecoveryRequired('Authoritative admission implementation identity changed')
    constraints=body.get('decision_constraints',{})
    if constraints!=dict(allowed_actions=aid['allowed_actions'],required_evidence_refs=refs):
        raise RecoveryRequired('Request decision constraints differ from immutable admission')
    constrained=copy.deepcopy(schema);constrain_citations(constrained,refs)
    def accept(value):validate_decision(value,constrained,refs,aid['allowed_actions'],task)
    return aid,accept


def phase_admission_identity(role,contract,refs,allowed_actions,schema):
    """Fingerprint the existing pure validators, never model-supplied code."""
    import hashlib
    from rea_decision_repair import validate_decision
    from rea_task_contract import TaskContract
    return dict(schema='rea.role-admission/3',role=role,task_contract_sha256=contract.digest,
        required_refs=list(refs),allowed_actions=copy.deepcopy(allowed_actions),decision_schema_sha256=fingerprint(schema),
        implementation_sha256=fingerprint({f.__name__:hashlib.sha256(Path(f.__code__.co_filename).read_bytes()).hexdigest()
            for f in (validate_decision,TaskContract.parse.__func__)}))


def admit_pinned_guarantees(coordinator,role,scope,*,production=True):
    """Bind the guard to the existing immutable RunCoordinator configuration."""
    from rea_model_capabilities import validate_assurance_scope
    validate_assurance_scope(scope);coordinator.master.check()
    row=coordinator.journal.run(coordinator.run_id);pinned=row['document']['configuration']
    if fingerprint(pinned)!=row['config']:raise RecoveryRequired('Assurance run config changed')
    policy=pinned['configuration'].get('role_policy')
    policy=validate_assured_policy(policy,coordinator.master.digest)
    if policy['schema']!=ASSURED_SCHEMA:raise RecoveryRequired('No opt-in role guarantee contract pinned')
    contract=policy['guarantees']['roles'].get(role)
    if not contract or contract['scope']!=scope:raise RecoveryRequired('Role guarantee scope changed')
    from rea_task_contract import TaskContract
    current=pinned['configuration'].get('task_contract')
    if current is None or TaskContract.parse(current,coordinator.master.digest).digest!=scope['task_contract_sha256']:
        raise RecoveryRequired('Role guarantee TaskContract differs from current task')
    # Existing once checkpoint pins proof/review and makes completed review replay
    # independent of a fresh catalogue, model call or proof-file availability.
    key='role-guarantees/'+fingerprint(dict(role=role,contract=contract,production=production))
    return coordinator.once(key,lambda:admit_guarantees(contract,production=production))


def inspect_provider_health(*, lmstudio_base='http://127.0.0.1:1234', lmstudio_state=None,
                            ollama_base='http://127.0.0.1:11434', auth_directory=None,
                            api_key_env='GEMINI_API_KEY', transfer=None,
                            antigravity_state=None, antigravity_expected_account=None,
                            api_provider_registry=None, api_provider_registry_dir=None):
    """Pure read-only provider capability & authorization health summary.

    Zero network calls, zero billable inference, zero token refreshes, zero secret/PII dumps,
    and zero reading of ~/.codex or browser credentials.
    """
    import os
    import time as _time
    from rea_antigravity_adapter import (
        ACCOUNT_VERIFIED_BRIDGE,
        ACCOUNT_VERIFIED_BRIDGE_SHA256,
        ACCOUNT_VERIFIED_BRIDGE_VERSION,
        BRIDGE_SHA256,
        DEFAULT_BRIDGE,
        MCP_TRANSPORT,
        bridge_digest,
    )
    from rea_antigravity_accounts import expected_account_binding, format_account_display
    from rea_chatgpt import AUTH_DIR, ChatGPTStore, ISSUER, PLAN_SCOPES, RESOURCE
    from rea_codex_intervention import probe_codex_gateway_status
    from rea_gemini_adapter import GEMINI_TRANSPORT

    ct = transfer if isinstance(transfer, dict) else {}
    cloud_consent_ok = bool(ct.get('allow_goal') and ct.get('allow_task_scope'))
    providers = {}

    # 1. LM Studio (local loopback)
    lms = lmstudio_state if isinstance(lmstudio_state, dict) else {}
    lm_status = lms.get('status') or 'unverified'
    lm_models = list(lms.get('models') or ())
    providers['lmstudio'] = dict(
        provider='lmstudio',
        kind='local',
        endpoint=lmstudio_base,
        transport='/v1/chat/completions',
        auth_mode='local_no_credentials',
        available=(lm_status == 'loaded'),
        state=lm_status,
        loaded_models_count=len(lm_models),
        thinking_wire_verified=False,
        thinking_note="Kapalı (wire: reasoning_effort='none')",
        onboarding=(
            'LM Studio sunucusu çalışıyor ve yüklü modeller hazır.'
            if lm_status == 'loaded' else
            'Yerel LM Studio sunucusunda (loopback HTTP) bir model yükleyip kataloğu yenileyin; otomatik model yüklenmez.'
        ),
    )

    # 2. Ollama (local loopback; policy preserves code support without auto-load)
    providers['ollama'] = dict(
        provider='ollama',
        kind='local',
        endpoint=ollama_base,
        transport='/api/chat',
        auth_mode='local_no_credentials',
        available=None,
        state='local_optional_unprobed',
        thinking_wire_verified=False,
        thinking_note='Kapalı (wire: think=false)',
        onboarding='Yerel Ollama isteğe bağlıdır; otomatik indirme/yükleme kapalıdır.',
    )

    # 3. ChatGPT OAuth (AnkaRe own private store ONLY; read-only snapshot, zero secrets/email!)
    cg_dir = Path(auth_directory) if auth_directory is not None else Path(AUTH_DIR)
    cg_info = dict(
        provider='chatgpt',
        kind='cloud',
        endpoint=RESOURCE + '/responses',
        issuer=ISSUER,
        transport='existing ResponsesTransport /v1/responses',
        auth_mode='existing_chatgpt_oauth',
        auth_directory=str(cg_dir),
        configured=False,
        available=False,
        state='blocked_not_signed_in',
        account_sha256=None,
        client_id_suffix=None,
        plan_scopes_present=False,
        token_unexpired=False,
        has_refresh_token=False,
        cloud_consent_ok=cloud_consent_ok,
        thinking_wire_verified=False,
        thinking_note='Desteklenmiyor (doğrulanmış rol wire parametresi yok)',
        onboarding=(
            'AnkaRe içinde resmî "Continue with ChatGPT" akışıyla giriş yapın. '
            'Tarayıcı çerezleri, T3 oturumu veya ~/.codex asla okunmaz.'
        ),
    )
    try:
        store = ChatGPTStore(cg_dir)
        if store.path.exists():
            data = store._read()
            active_id = data.get('active')
            acct = (data.get('accounts') or {}).get(active_id) if active_id else None
            if isinstance(acct, dict) and acct.get('access_token'):
                cg_info['configured'] = True
                scopes = set(acct.get('scopes') or ())
                plan_ok = PLAN_SCOPES <= scopes
                cg_info['plan_scopes_present'] = plan_ok
                exp = acct.get('expires_at', 0)
                unexpired = isinstance(exp, (int, float)) and exp > _time.time() + 60
                cg_info['token_unexpired'] = unexpired
                cg_info['has_refresh_token'] = bool(acct.get('refresh_token'))
                cid = str(acct.get('client_id') or '')
                cg_info['client_id_suffix'] = cid[-8:] if len(cid) >= 8 else None
                if plan_ok:
                    try:
                        binding = store._binding(data, active_id)
                        cg_info['account_sha256'] = fingerprint(binding)
                    except Exception:
                        pass
                    if unexpired:
                        cg_info['state'] = 'ready_oauth_consent_needed' if not cloud_consent_ok else 'ready_oauth_untested'
                        cg_info['available'] = True
                        cg_info['onboarding'] = (
                            'AnkaRe ChatGPT OAuth hesabı mevcut (token süresi geçerli). '
                            + ('Bulut aktarım izinlerini (amaç + kapsam) açarak kullanabilirsiniz.'
                               if not cloud_consent_ok else 'Katalog yenileyip isteğe bağlı bağlantı testi yapabilirsiniz.')
                        )
                    elif cg_info['has_refresh_token']:
                        cg_info['state'] = 'token_expired_refresh_required'
                        cg_info['available'] = False
                        cg_info['onboarding'] = (
                            'AnkaRe ChatGPT OAuth erişim jetonunun süresi dolmuş; yenileme yalnız operatör katalog yenileme veya '
                            'açık bulut görevi başlattığında yapılır (salt-okunur sağlık kontrolünde yenileme yapılmaz).'
                        )
                    else:
                        cg_info['state'] = 'blocked_session_expired'
                        cg_info['onboarding'] = 'ChatGPT OAuth oturumu sona ermiş; yeniden giriş yapın.'
                else:
                    cg_info['state'] = 'blocked_missing_plan_scopes'
                    cg_info['onboarding'] = 'ChatGPT plan kapsam izinleri (resource.invoke / chatgpt.tokens.use.direct) eksik; yeniden giriş yapıp izin verin.'
    except Exception as exc:
        cg_info['state'] = 'blocked_store_error'
        cg_info['onboarding'] = 'AnkaRe ChatGPT kimlik deposu doğrulanamadı: ' + type(exc).__name__
    providers['chatgpt'] = cg_info

    # 4. Gemini Direct REST API (boolean env check ONLY; never prints/logs key!)
    key_set = bool(isinstance(api_key_env, str) and api_key_env and os.environ.get(api_key_env, '').strip())
    providers['gemini'] = dict(
        provider='gemini',
        kind='cloud',
        endpoint=GEMINI_TRANSPORT,
        transport=GEMINI_TRANSPORT,
        auth_mode='env_api_key:' + str(api_key_env),
        api_key_env=str(api_key_env),
        configured=key_set,
        available=key_set,
        state=('ready_api_key_untested' if (key_set and cloud_consent_ok)
               else 'ready_api_key_consent_needed' if key_set
               else 'blocked_missing_api_key'),
        cloud_consent_ok=cloud_consent_ok,
        thinking_wire_verified=False,
        thinking_note='Desteklenmiyor (model-bazlı thinkingConfig doğrulaması yok)',
        onboarding=(
            f'{api_key_env} tanımlı (değer gizlenir). '
            + ('Bulut aktarım izinleri açıldığında katalog listelenebilir.' if not cloud_consent_ok else 'Katalog listelemeye hazır.')
            if key_set else
            f'{api_key_env} ortam değişkeni tanımlı değil — doğrudan Gemini REST API ENGELLİ. '
            'Google AI / Antigravity tüketici aboneliği veya T3 Code oturumu ayrı Gemini API anahtarı yerine geçmez.'
        ),
    )

    # 5. Antigravity MCP Bridge (pinned v5 account-verifying bridge; v4 preserved untouched; NO spawn here!)
    bridge_ok = False
    actual_sha = None
    try:
        actual_sha = bridge_digest(ACCOUNT_VERIFIED_BRIDGE)
        bridge_ok = (actual_sha == ACCOUNT_VERIFIED_BRIDGE_SHA256)
    except Exception:
        bridge_ok = False
    v4_ok = False
    v4_sha = None
    try:
        v4_sha = bridge_digest(DEFAULT_BRIDGE)
        v4_ok = (v4_sha == BRIDGE_SHA256)
    except Exception:
        v4_ok = False
    agy_path = Path.home() / '.gemini' / 'bin' / 'agy'
    cli_ok = bool(agy_path.is_file() and os.access(agy_path, os.X_OK))
    ag_state_obs = antigravity_state if isinstance(antigravity_state, dict) else {}
    ag_obs_status = ag_state_obs.get('status')
    exp_binding = None
    if antigravity_expected_account is not None:
        try:
            exp_binding = expected_account_binding(antigravity_expected_account)
        except Exception:
            exp_binding = None
    obs_acct_verified = bool(ag_state_obs.get('account_verified'))
    obs_acct_status = ag_state_obs.get('account_status') or ('unprobed' if not ag_obs_status else 'unverified')
    obs_acct_sha = ag_state_obs.get('account_sha256')
    obs_acct_masked = ag_state_obs.get('account_masked')
    obs_attestation = ag_state_obs.get('account_identity_attestation') or ('cli_invocation_log_observed' if obs_acct_verified else 'unverified')
    acct_match = None
    if exp_binding is not None and obs_acct_verified and obs_acct_sha:
        acct_match = (obs_acct_sha == exp_binding['account_sha256'])
    elif ag_obs_status == 'account_mismatch':
        acct_match = False

    parent_ssh = any(k in os.environ for k in ('SSH_CONNECTION', 'SSH_CLIENT', 'SSH_TTY'))
    parent_host_session = any(
        k == 'GEMINI_HOME' or k.startswith(('ANTIGRAVITY_', 'AGY_', 'T3_', 'T3CODE_'))
        for k in os.environ
    )
    if not bridge_ok:
        ag_avail = False
        ag_state = 'blocked_bridge_unverified'
        ag_onboarding = 'Hash-sabitli Antigravity v5 MCP köprüsü doğrulanamadı — ENGELLİ.'
    elif not cli_ok:
        ag_avail = False
        ag_state = 'blocked_cli_missing'
        ag_onboarding = 'Resmî Antigravity CLI (~/.gemini/bin/agy) bulunamadı veya çalıştırılamıyor — ENGELLİ.'
    elif ag_obs_status == 'auth_required':
        ag_avail = False
        ag_state = 'blocked_cli_auth_required'
        ag_onboarding = (
            'Bağımsız agy CLI oturumu açılmamış. Resmi agy oturumunu açıp seçtiğiniz Google '
            'hesabıyla giriş yapın ve yeniden doğrulayın (T3 Code oturumu, tarayıcı çerezi veya ~/.codex asla okunmaz).'
        )
    elif ag_obs_status == 'quota_exhausted':
        ag_avail = False
        ag_state = 'blocked_quota_429'
        ag_onboarding = 'Antigravity CLI HTTP 429 RESOURCE_EXHAUSTED kota sınırına ulaştı; otomatik geçiş kapalıdır.'
    elif ag_obs_status in ('error', 'cli_error', 'timeout'):
        ag_avail = False
        ag_state = 'blocked_cli_error'
        ag_onboarding = (
            f"Antigravity CLI katalog/sağlık kontrolü başarısız ({ag_state_obs.get('error') or ag_obs_status}). "
            'Bağımsız ~/.gemini/bin/agy oturumunu ve ağı kontrol edin.'
        )
    elif ag_obs_status in ('account_conflicting',) or obs_acct_status == 'conflicting_identity':
        ag_avail = False
        ag_state = 'blocked_account_conflicting'
        ag_onboarding = (
            'Aktif agy CLI çağrı günlüğünde çelişkili hesap kimlikleri gözlendi — ENGELLİ (fail-closed). '
            'Oturumu temizleyip yeniden doğrulayın.'
        )
    elif ag_obs_status == 'account_unverified' or (ag_obs_status in ('loaded', 'ready') and not obs_acct_verified):
        ag_avail = False
        ag_state = 'blocked_account_unverified'
        ag_onboarding = (
            'agy CLI oturumu authenticated=true dönse de aktif hesap kimliği taze çağrı günlüğünden doğrulanamadı — '
            'ENGELLİ (fail-closed). "Aktif CLI oturumunu doğrula (0 çağrı)" ile yeniden kontrol edin.'
        )
    elif ag_obs_status == 'account_mismatch' or acct_match is False:
        ag_avail = False
        ag_state = 'blocked_account_mismatch'
        exp_txt = format_account_display(exp_binding) if exp_binding else '(seçilmedi)'
        obs_txt = f"{obs_acct_masked} (#{str(obs_acct_sha or '')[:10]})" if obs_acct_masked else 'bilinmiyor'
        ag_onboarding = (
            f'HESAP UYUŞMAZLIĞI (ENGELLİ): Beklenen={exp_txt} != Fiili aktif agy CLI={obs_txt}. '
            'Resmi agy CLI çoklu-hesap API sunmaz; resmi oturum terminalinde `/logout` + seçilen hesapla '
            'giriş yapıp yeniden doğrulayın.'
        )
    elif exp_binding is None:
        ag_avail = False
        ag_state = 'blocked_expected_account_not_selected'
        ag_onboarding = (
            'Antigravity için beklenen hesap henüz açıkça seçilmedi — canlı sevk ENGELLİ (sessiz varsayılan hesap atanmaz). '
            'GUI üzerinden normal/GOG hesabınızı tanımlayıp açıkça seçin ve aktif CLI oturumunu doğrulayın.'
        )
    elif ag_obs_status in ('loaded', 'ready') and obs_acct_verified and acct_match is True:
        ag_avail = True
        ag_state = 'ready_cli_consent_needed' if not cloud_consent_ok else 'ready_cli_catalog_verified'
        tot_n = ag_state_obs.get('models_count')
        ver_txt = f" v{ag_state_obs['cli_version']}" if ag_state_obs.get('cli_version') else ''
        ag_counts_obs = summarize_antigravity_catalog_counts(ag_state_obs) if isinstance(tot_n, int) else None
        cnt_txt = f" ({format_antigravity_catalog_counts(ag_counts_obs)})" if ag_counts_obs is not None else ''
        ag_onboarding = (
            f'Resmî agy CLI{ver_txt} aktif hesabı doğrulandı ({format_account_display(exp_binding)}){cnt_txt}. '
            + ('Bulut aktarım izinlerini (amaç + kapsam) açarak rollere atayabilirsiniz. '
               if not cloud_consent_ok else 'Rol ve Yardımcı Mühendis seçimine hazır. ')
            + 'Hesap kanıtı: cli_invocation_log_observed (kriptografik değil); actual_model_verified=False.'
        )
    else:
        ag_avail = False
        ag_state = 'unverified_cli_probe_required'
        ag_onboarding = (
            f'Beklenen hesap seçili ({format_account_display(exp_binding)}), ancak aktif agy CLI oturumu henüz '
            'doğrulanmadı. "Aktif CLI oturumunu doğrula (0 çağrı)" ile taze oturum doğrulaması yapın '
            '(resmi agy CLI tek küresel oturum kullanır; otomatik hesap değiştirme yoktur).'
        )
    has_ag_counts = isinstance(ag_state_obs.get('models_count'), int) or isinstance(ag_state_obs.get('model_details'), dict) or isinstance(ag_state_obs.get('models'), dict)
    ag_cat_counts = summarize_antigravity_catalog_counts(ag_state_obs) if has_ag_counts else None
    providers['antigravity'] = dict(
        provider='antigravity',
        kind='cloud',
        endpoint='local-official-antigravity-cli',
        transport=MCP_TRANSPORT,
        auth_mode='existing_antigravity_login',
        configured=bool(bridge_ok and cli_ok),
        available=ag_avail,
        bridge_version=ACCOUNT_VERIFIED_BRIDGE_VERSION,
        bridge_pinned=bridge_ok,
        bridge_sha256=actual_sha[:12] if actual_sha else None,
        legacy_bridge_v4_pinned=v4_ok,
        legacy_bridge_v4_sha256=v4_sha[:12] if v4_sha else None,
        cli_path=str(agy_path),
        cli_present=cli_ok,
        cli_version=ag_state_obs.get('cli_version'),
        env_isolation='sanitized_allowlist',
        parent_ssh_env_detected=parent_ssh,
        parent_host_session_env_detected=parent_host_session,
        models_count=ag_cat_counts['total'] if ag_cat_counts is not None else ag_state_obs.get('models_count'),
        gemini_models_count=ag_cat_counts['gemini'] if ag_cat_counts is not None else ag_state_obs.get('gemini_models_count'),
        claude_models_count=ag_cat_counts['claude'] if ag_cat_counts is not None else ag_state_obs.get('claude_models_count'),
        gpt_models_count=ag_cat_counts['gpt_oss'] if ag_cat_counts is not None else ag_state_obs.get('gpt_models_count'),
        orchestrator_models_count=ag_cat_counts['orchestrator'] if ag_cat_counts is not None else ag_state_obs.get('orchestrator_models_count'),
        other_models_count=ag_cat_counts['other'] if ag_cat_counts is not None else ag_state_obs.get('other_models_count'),
        catalog_category_counts=ag_cat_counts,
        expected_account_selected=exp_binding is not None,
        expected_account_label=(exp_binding.get('label') if exp_binding else None),
        expected_account_masked=(exp_binding.get('masked_email') if exp_binding else None),
        expected_account_sha256=(exp_binding.get('account_sha256') if exp_binding else None),
        observed_account_masked=obs_acct_masked,
        observed_account_sha256=obs_acct_sha,
        account_status=obs_acct_status,
        account_verified=obs_acct_verified,
        account_match=acct_match,
        account_identity_attestation=obs_attestation,
        account_cryptographically_attested=False,
        cli_multi_account_api_supported=False,
        atomic_cli_account_binding=False,
        attested_model=None,
        actual_model_verified=False,
        cloud_consent_ok=cloud_consent_ok,
        state=ag_state,
        thinking_wire_verified=False,
        thinking_note='Katalog model ekleri (low/medium/high/xhigh); ayrı doğrulanmış wire parametresi yok',
        onboarding=ag_onboarding,
    )

    # 6. Codex / Bican Gateway (always honest Stage 5B-2 unavailable!)
    codex = probe_codex_gateway_status()
    providers['codex_bican'] = dict(
        provider='codex_bican',
        kind='gateway',
        available=bool(codex.get('gateway_available')),
        state=codex.get('status'),
        credentials_read=False,
        thinking_wire_verified=False,
        onboarding=codex.get('reason'),
    )
    # 7. Dynamic API Providers (strictly read-only when explicitly provided; zero network, zero keyring)
    if api_provider_registry is not None or api_provider_registry_dir is not None:
        try:
            from rea_api_provider_registry import ApiProviderRegistry
            from rea_api_provider_runtime import inspect_api_provider_diagnostics
            reg = (
                api_provider_registry
                if api_provider_registry is not None
                else ApiProviderRegistry(directory=Path(api_provider_registry_dir))
            )
            diag = inspect_api_provider_diagnostics(reg)
            admissible_n = diag['admissible_role_models']
            avail = admissible_n > 0
            st = (
                'ready_api_provider_models_available' if (avail and cloud_consent_ok)
                else 'ready_api_provider_consent_needed' if avail
                else 'no_admissible_api_provider_models'
            )
            providers['api_provider'] = dict(
                provider='api_provider',
                kind='cloud',
                transport='openai_chat_completions',
                auth_mode='bound_bearer_api_key_ref',
                configured=diag['instances_total'] > 0 and diag['accounts_total'] > 0,
                available=avail,
                state=st,
                cloud_consent_ok=cloud_consent_ok,
                instances_total=diag['instances_total'],
                accounts_total=diag['accounts_total'],
                admissible_models_count=admissible_n,
                reconciliation_clean=diag['reconciliation']['all_clean'],
                reconciliation_uncertain_count=diag['reconciliation']['uncertain_count'],
                attested_model=None,
                actual_model_verified=False,
                thinking_wire_verified=False,
                thinking_note='Yalnız açık model yeteneği tanımlıysa reasoning_effort gönderilir; tahmin edilmez',
                onboarding=(
                    f"{admissible_n} doğrulanmış/onaylı dinamik API modeli rol seçimine hazır."
                    if avail else
                    'Henüz rol seçimine uygun doğrulanmış dinamik API modeli yok; Ayarlar > API Sağlayıcıları bölümünden yapılandırın.'
                ),
            )
        except Exception as exc:
            providers['api_provider'] = dict(
                provider='api_provider',
                kind='cloud',
                transport='openai_chat_completions',
                auth_mode='bound_bearer_api_key_ref',
                configured=False,
                available=False,
                state='blocked_registry_error',
                cloud_consent_ok=cloud_consent_ok,
                attested_model=None,
                actual_model_verified=False,
                thinking_wire_verified=False,
                onboarding='Dinamik API sağlayıcı kaydı okunamadı: ' + type(exc).__name__,
            )
    else:
        providers['api_provider'] = dict(
            provider='api_provider',
            kind='cloud',
            transport='openai_chat_completions',
            auth_mode='bound_bearer_api_key_ref',
            configured=False,
            available=False,
            state='registry_not_specified_read_only',
            cloud_consent_ok=cloud_consent_ok,
            attested_model=None,
            actual_model_verified=False,
            thinking_wire_verified=False,
            onboarding='Dinamik API sağlayıcıları salt-okunur tanılaması için açık kayıt dizini verilmelidir.',
        )
    return dict(
        schema='rea.provider-health/1',
        secret_leaks=False,
        billable_calls_made=0,
        cloud_consent_ok=cloud_consent_ok,
        providers=providers,
    )


def profile_capability_summary(profile, *, entry_metadata=None, transfer=None, allow_ollama_load=False):
    """Build honest capability/quantization/context/thinking readout for operator GUI & validation."""
    if not isinstance(profile, dict):
        msg = 'Kullanılabilir model seçilmedi'
        finding = dict(severity='error', code='no_model_selected', message=msg)
        return dict(
            supported=False, provider='—', model='—',
            model_family=None, catalog_effort=None,
            actual_model_verified=None, attested_model=None,
            quantization='—',
            context=None, max_context=None, loaded_context=None, context_editable=False,
            endpoint_identity='—', account_identity='—', is_cloud=False,
            wire_contract='—',
            thinking_status='kapalı (model seçilmedi)',
            thinking_label='Kapalı (model yok)',
            thinking_reason='Model seçilmeden Thinking yeteneği değerlendirilemez.',
            thinking_supported=False,
            inference_state='not_verified',
            warnings=[msg],
            findings=[finding],
            blocking_issues=[msg],
            advisory_warnings=[],
        )
    prov = str(profile.get('provider') or '')
    model = str(profile.get('model') or '')
    snap = profile.get('capability_snapshot') if isinstance(profile.get('capability_snapshot'), dict) else {}
    meta = entry_metadata if isinstance(entry_metadata, dict) else {}
    invalid_meta = [
        key for key, expected in (('quantization', str), ('display_label', str), ('max_context', int), ('running', bool))
        if meta.get(key) is not None and type(meta[key]) is not expected
    ]
    if entry_metadata is not None and not isinstance(entry_metadata, dict):
        invalid_meta.append('metadata')
    if invalid_meta:
        meta = {}
    warnings = []
    identity_invalid = False
    # Safe endpoint / account identity (never leaks secrets or raw PII).
    if prov in ('lmstudio', 'ollama'):
        endpoint_identity = str(profile.get('base') or '—')
        account_identity = 'yerel (kimlik bilgisi yok)'
        wire_contract = '/v1/chat/completions (json_schema)' if prov == 'lmstudio' else '/api/chat (format=schema)'
    elif prov == 'chatgpt':
        acct = profile.get('account') if isinstance(profile.get('account'), dict) else {}
        acct_hash = '—'
        if acct:
            try:
                acct_hash = fingerprint(acct)[:12]
            except (TypeError, ValueError):
                identity_invalid = True
        cid = str(acct.get('client_id') or '')
        cid_tail = f'…{cid[-6:]}' if len(cid) >= 6 else ''
        endpoint_identity = 'https://api.openai.com/v1/responses'
        account_identity = f'OAuth hesap#{acct_hash}{cid_tail} (token gizli)'
        wire_contract = 'Responses SSE /v1/responses (submit_decision)'
    elif prov == 'gemini':
        env_key = str(profile.get('api_key_env') or 'GEMINI_API_KEY')
        endpoint_identity = 'https://generativelanguage.googleapis.com/v1beta/generateContent'
        account_identity = f'env:{env_key} (değer gizli)'
        wire_contract = 'Gemini REST generateContent (responseSchema)'
    elif prov == 'antigravity':
        bsha = str(profile.get('bridge_sha256') or '')[:12]
        endpoint_identity = 'mcp-stdio:official-antigravity-cli'
        exp_acct = profile.get('expected_account')
        if isinstance(exp_acct, dict) and exp_acct.get('account_sha256'):
            from rea_antigravity_accounts import format_account_display
            account_identity = (
                f"beklenen:{format_account_display(exp_acct)} · köprü#{bsha} "
                '(hesap: cli_invocation_log · model bağımsız doğrulanmaz)'
            )
        else:
            account_identity = f'ESKİ PROFİL (beklenen hesap yok!) · köprü#{bsha}'
        wire_contract = 'MCP stdio JSON-RPC (json-schema · SSH/T3 izole)'
    elif prov == 'api_provider':
        endpoint_identity = str(profile.get('base') or '—')
        inst_id = str(profile.get('instance_id') or '—')
        acct_id = str(profile.get('account_id') or '—')
        sec_id = str(profile.get('secret_ref_id') or '—')
        sec_ver = profile.get('secret_ref_version')
        account_identity = (
            f'instance={inst_id} · account={acct_id} · secret={sec_id}:v{sec_ver} '
            '(anahtar gizli · kriptografik model kanıtı yok)'
        )
        so_mode = str(profile.get('structured_output_mode') or 'unknown')
        wire_contract = f'OpenAI-Compatible Chat Completions ({so_mode} · tools=None)'
    else:
        endpoint_identity = '—'
        account_identity = 'desteklenmiyor'
        wire_contract = '—'
    # Quantization readout (never fabricated).
    q_snap = snap.get('quantization') if isinstance(snap.get('quantization'), dict) else None
    if q_snap and q_snap.get('name'):
        bpw = q_snap.get('bits_per_weight')
        quant = f"{q_snap['name']} ({bpw} bpw)" if bpw is not None else str(q_snap['name'])
    elif meta.get('quantization'):
        quant = str(meta['quantization'])
    elif prov in ('chatgpt', 'gemini', 'antigravity', 'api_provider'):
        quant = 'bulut (sağlayıcı gizli)'
    else:
        quant = 'bilinmiyor'
    ctx = profile.get('context')
    max_ctx = snap.get('max_context') or meta.get('max_context') or snap.get('loaded_context') or ctx
    context_editable = prov == 'ollama'
    decl_r = snap.get('declared_reasoning') if isinstance(snap.get('declared_reasoning'), dict) else {}
    options = decl_r.get('allowed_options')
    reasoning_options_invalid = decl_r.get('state') == 'declared' and (
        not isinstance(options, (list, tuple)) or any(not isinstance(option, str) for option in options)
    )
    snap_adapter = snap.get('adapter') if isinstance(snap.get('adapter'), dict) else {}
    raw_sel = snap_adapter.get('selectable_reasoning')
    selectable = raw_sel if isinstance(raw_sel, (list, tuple)) else []
    thinking_supported = bool(selectable)
    ag_meta = parse_antigravity_model_meta(model, meta.get('display_label')) if prov == 'antigravity' else None
    if selectable:
        thinking_status = 'seçilebilir: ' + ','.join(str(x) for x in selectable)
        thinking_label = 'Seçilebilir'
        thinking_reason = 'Sağlayıcı adaptörü doğrulanmış Thinking parametrelerini destekler.'
    elif prov == 'antigravity' and ag_meta and ag_meta.get('catalog_effort'):
        eff = ag_meta['catalog_effort']
        thinking_status = f'katalog eki: {eff} (ek wire yok; doğrulanmadı)'
        thinking_label = f'Katalog: {eff} (ek wire yok)'
        thinking_reason = (
            f"Antigravity model kimliği ({model}) katalog effort düzeyini ({eff}) içerir; "
            'AnkaRe ek doğrulanmamış --effort parametresi göndermez ve sunucu içi Thinking '
            'uygulaması CLI tarafından bağımsız doğrulanmaz.'
        )
    elif decl_r.get('state') == 'declared' and options and not reasoning_options_invalid:
        opts_txt = ','.join(options)
        thinking_status = f"wire: off (bildirilen: {opts_txt}; doğrulanmadı)"
        thinking_label = 'Kapalı (wire: off)'
        thinking_reason = (
            f"Model metadata seçenekleri ({opts_txt}) bildiriyor; ancak {prov} adaptörü "
            f"/v1/chat/completions üzerinde reasoning_effort='none' sabit gönderir ve "
            'Thinking kontrolü bağımsız doğrulanmadığı için kapalıdır.'
        )
    elif prov == 'lmstudio':
        thinking_status = 'wire: off / doğrulanmadı'
        thinking_label = 'Kapalı (wire: off)'
        thinking_reason = (
            "LM Studio adaptörü reasoning_effort='none' sabit gönderir; "
            'doğrulanmamış Thinking/effort belirteci gönderilmez.'
        )
    elif prov == 'ollama':
        thinking_status = 'wire: off / think=false'
        thinking_label = 'Kapalı (think=false)'
        thinking_reason = (
            'Ollama adaptörü /api/chat üzerinde think=false sabit gönderir; '
            'doğrulanmış model-bazlı Thinking kontrolü bu sürümde kapalıdır.'
        )
    else:
        thinking_status = 'wire: off / doğrulanmadı'
        thinking_label = 'Desteklenmiyor'
        thinking_reason = (
            f'{prov or "Sağlayıcı"} adaptöründe doğrulanmış istek-bazlı Thinking parametresi yoktur; '
            'tahmini effort parametresi gönderilmez.'
        )
    snap_inf = snap.get('inference') if isinstance(snap.get('inference'), dict) else {}
    inf_state = snap_inf.get('state') or 'not_verified'
    is_cloud = prov in ('chatgpt', 'gemini', 'antigravity', 'api_provider')
    findings = []

    def _add_finding(severity, code, message):
        findings.append(dict(severity=severity, code=code, message=message))

    if identity_invalid:
        _add_finding('error', 'invalid_account_identity', 'Hesap kimliği geçersiz')
    if invalid_meta:
        _add_finding('error', 'invalid_catalog_metadata', 'Geçersiz katalog bilgisi: ' + ', '.join(invalid_meta))
    if reasoning_options_invalid:
        _add_finding('error', 'invalid_reasoning_options', 'Thinking seçenekleri bir metin listesi olmalıdır')
    if prov not in ('lmstudio', 'ollama', 'chatgpt', 'gemini', 'antigravity', 'api_provider'):
        _add_finding('error', 'unsupported_provider', f'Desteklenmeyen sağlayıcı ({prov}); Codex CLI kapalı')
    if is_cloud and isinstance(transfer, dict):
        if transfer.get('allow_goal') is not True or transfer.get('allow_task_scope') is not True:
            _add_finding('error', 'cloud_transfer_consent_denied', 'Bulut veri aktarım izni KAPALI (amaç + kapsam izni gerekli)')
    if prov == 'api_provider':
        pricing_obj = profile.get('pricing') if isinstance(profile.get('pricing'), dict) else {}
        pricing_prov = pricing_obj.get('pricing_provenance') or 'unknown'
        if pricing_prov == 'unknown':
            _add_finding('warn', 'api_provider_pricing_unknown', 'API sağlayıcı birim fiyatı bilinmiyor (maliyet null kalır, ücretsiz varsayılmaz)')
        _add_finding('warn', 'api_provider_weights_unverified', 'Harici OpenAI-uyumlu API: gerçek sunucu ağırlığı bağımsız doğrulanmaz')
    if prov == 'ollama' and meta.get('running') is False and not allow_ollama_load:
        _add_finding('warn', 'ollama_model_not_loaded', 'Ollama modeli RAM’de yüklü değil (otomatik yükleme kapalı)')
    if prov == 'lmstudio' and isinstance(snap.get('loaded_context'), int) and isinstance(ctx, int) and ctx > snap['loaded_context']:
        _add_finding('error', 'context_exceeds_loaded_limit', f"Bağlam ({ctx}) yüklü örnek sınırını ({snap['loaded_context']}) aşıyor")
    if prov == 'antigravity':
        if not isinstance(profile.get('expected_account'), dict) or not profile['expected_account'].get('account_sha256'):
            _add_finding('error', 'antigravity_expected_account_missing', 'Antigravity beklenen hesap seçilmedi / eski profil (v4) — canlı sevk engelli')
        _add_finding('warn', 'antigravity_model_identity_unverified', 'Antigravity CLI: gerçek model kimliği bağımsız doğrulanmaz')

    warnings = [f['message'] for f in findings]
    blocking_issues = [f['message'] for f in findings if f['severity'] == 'error']
    advisory_warnings = [f['message'] for f in findings if f['severity'] == 'warn']
    return dict(
        supported=not blocking_issues,
        provider=prov,
        model=model,
        model_family=ag_meta['family'] if ag_meta else None,
        catalog_effort=ag_meta['catalog_effort'] if ag_meta else None,
        actual_model_verified=False if prov in ('antigravity', 'api_provider') else None,
        attested_model=None,
        quantization=quant,
        context=ctx,
        max_context=max_ctx,
        loaded_context=snap.get('loaded_context'),
        context_editable=context_editable,
        endpoint_identity=endpoint_identity,
        account_identity=account_identity,
        is_cloud=is_cloud,
        wire_contract=wire_contract,
        thinking_status=thinking_status,
        thinking_label=thinking_label,
        thinking_reason=thinking_reason,
        thinking_supported=thinking_supported,
        inference_state=inf_state,
        warnings=warnings,
        findings=findings,
        blocking_issues=blocking_issues,
        advisory_warnings=advisory_warnings,
    )


def evaluate_role_map_diagnostics(document, *, target_sha256=None, lab_context=None,
                                  catalog_metadata=None, codex_intervention=None):
    """Shared typed role/profile map diagnostics separating blocking errors from advisory warnings.

    Fail-closed invariant:
    - Any policy validation exception, missing/invalid active role, denied cloud consent,
      revoked/disabled provider/account/model, unsupported LAB combination, or unknown error
      is classified strictly as `severity='error'` (`blocking_issues`).
    - Explicitly typed non-blocking informational uncertainties (e.g. unverified remote model
      weights or unknown unit pricing) are preserved verbatim with `severity='warn'`
      (`advisory_warnings`) without blocking Apply/Tamam or run admission.
    """
    findings = []
    blocking_issues = []
    advisory_warnings = []
    role_summaries = {}

    def _record(severity, code, role, message):
        formatted = f'[{role}] {message}' if role else message
        entry = dict(severity=severity, code=code, role=role, message=formatted, raw_message=message)
        if not any(f['severity'] == severity and f['message'] == formatted for f in findings):
            findings.append(entry)
        if severity == 'error':
            if formatted not in blocking_issues:
                blocking_issues.append(formatted)
        else:
            if formatted not in advisory_warnings:
                advisory_warnings.append(formatted)

    if not isinstance(document, dict):
        _record('error', 'invalid_policy_document', None, 'Rol politikası geçerli bir JSON nesnesi olmalıdır.')
        return dict(
            ok=False,
            blocking_issues=blocking_issues,
            advisory_warnings=advisory_warnings,
            findings=findings,
            role_summaries=role_summaries,
        )
    try:
        validated = validate_policy(document, target=target_sha256)
    except (ValueError, RecoveryRequired) as exc:
        _record('error', 'policy_validation_failed', None, str(exc))
        validated = document
    raw_roles = validated.get('roles')
    if raw_roles is not None and not isinstance(raw_roles, dict):
        _record('error', 'invalid_roles_section', None, 'Rol bölümü (roles) geçerli bir JSON nesnesi olmalıdır.')
    roles_map = raw_roles if isinstance(raw_roles, dict) else {}

    raw_profiles = validated.get('profiles')
    if raw_profiles is not None and not isinstance(raw_profiles, dict):
        _record('error', 'invalid_profiles_section', None, 'Profil bölümü (profiles) geçerli bir JSON nesnesi olmalıdır.')
    profiles_map = raw_profiles if isinstance(raw_profiles, dict) else {}

    raw_transfer = validated.get('transfer')
    if raw_transfer is not None and not isinstance(raw_transfer, dict):
        _record('error', 'invalid_transfer_section', None, 'Veri aktarım izni bölümü (transfer) geçerli bir JSON nesnesi olmalıdır.')
    transfer = raw_transfer if isinstance(raw_transfer, dict) else {}

    fb = validated.get('fallback') if isinstance(validated.get('fallback'), dict) else {}
    allow_ollama_load = fb.get('allow_ollama_load') is True
    meta_map = catalog_metadata if isinstance(catalog_metadata, dict) else {}
    if catalog_metadata is not None and not isinstance(catalog_metadata, dict):
        _record('error', 'invalid_catalog_metadata', None, 'catalog_metadata: expected a JSON object')
    has_lab = isinstance(lab_context, dict)
    if lab_context is not None and not has_lab:
        _record('error', 'invalid_lab_context', None, 'lab_context: expected a JSON object')
    gos = lab_context.get('guest_os') if has_lab else None
    if gos is not None and (not isinstance(gos, dict) or
                            ('family' in gos and not isinstance(gos['family'], str))):
        _record('error', 'invalid_lab_context', None, 'lab_context.guest_os: invalid guest OS metadata')
    is_linux_lab = isinstance(gos, dict) and gos.get('family') == 'linux'

    # Reject unknown role names explicitly (fail-closed)
    for rk in roles_map:
        if rk not in ROLES:
            _record('error', 'unknown_role_entry', str(rk), f'Tanınmayan karar rolü: {rk}')

    def _append_summary_error(summary_obj, code, message):
        summary_obj.setdefault('findings', []).append(dict(severity='error', code=code, message=message))
        summary_obj.setdefault('warnings', []).append(message)
        summary_obj.setdefault('blocking_issues', []).append(message)
        summary_obj['supported'] = False

    # Inspect all 4 active static roles PLUS any optional legacy roles that are explicitly present
    roles_to_inspect = list(ACTIVE_STATIC_ROLES) + [r for r in OPTIONAL_LEGACY_ROLES if r in roles_map]
    for role in roles_to_inspect:
        is_optional = role in OPTIONAL_LEGACY_ROLES
        raw_row = roles_map.get(role)
        row_valid = isinstance(raw_row, dict)
        row = raw_row if row_valid else {}
        pid = row.get('profile') if row_valid else None
        pid_valid = isinstance(pid, str) and bool(pid.strip())
        raw_prof = profiles_map.get(pid) if pid_valid else None
        prof = raw_prof if isinstance(raw_prof, dict) else None
        entry_meta = meta_map.get(pid) if pid_valid else None

        summary = profile_capability_summary(
            prof, entry_metadata=entry_meta, transfer=transfer, allow_ollama_load=allow_ollama_load,
        )
        if role not in roles_map and not is_optional:
            _append_summary_error(summary, 'missing_active_role', 'Aktif karar rolü eksik; kullanılabilir model profili atanmadı')
        elif not row_valid:
            _append_summary_error(summary, 'invalid_role_entry', 'Rol tanımı geçerli bir JSON nesnesi olmalıdır')
        elif not pid_valid:
            _append_summary_error(summary, 'invalid_profile_ref', 'Geçerli metin profil kimliği (profile) belirtilmedi')
        elif pid not in profiles_map:
            _append_summary_error(summary, 'missing_referenced_profile', f'Referans verilen profil bulunamadı: {pid}')
        elif not isinstance(raw_prof, dict):
            _append_summary_error(summary, 'invalid_profile_entry', f'Profil tanımı geçerli bir JSON nesnesi olmalıdır: {pid}')

        if row_valid and row.get('full_intervention') is True:
            if not has_lab:
                _append_summary_error(
                    summary,
                    'lab_required_for_full_intervention',
                    'LAB geniş yetkisi seçilmiş uzak LAB olmadan başlatılamaz',
                )
            elif is_linux_lab:
                _append_summary_error(
                    summary,
                    'lab_linux_unsupported_for_full_intervention',
                    'LAB geniş (Windows terminal/x64dbg) Linux LAB üzerinde desteklenmez',
                )
        role_summaries[role] = summary
        for f in summary.get('findings') or ():
            sev = 'warn' if (isinstance(f, dict) and f.get('severity') == 'warn') else 'error'
            code = (f.get('code') or 'role_finding') if isinstance(f, dict) else 'role_finding'
            msg = str(f.get('message') or 'Bilinmeyen doğrulama hatası') if isinstance(f, dict) else str(f)
            _record(sev, code, role, msg)

    if codex_intervention is not None:
        from rea_codex_intervention import validate_codex_intervention_policy
        try:
            validate_codex_intervention_policy(codex_intervention, target_sha256=target_sha256)
        except (ValueError, TypeError, RecoveryRequired) as exc:
            _record('error', 'codex_intervention_invalid', 'codex/bican', str(exc))

    return dict(
        ok=not blocking_issues,
        blocking_issues=blocking_issues,
        advisory_warnings=advisory_warnings,
        findings=findings,
        role_summaries=role_summaries,
    )


def validate_role_map_preview(document, *, target_sha256=None, lab_context=None,
                              catalog_metadata=None, codex_intervention=None):
    """Validate an operator role/profile map locally; returns (ok, blocking_issues, role_summaries)."""
    diag = evaluate_role_map_diagnostics(
        document,
        target_sha256=target_sha256,
        lab_context=lab_context,
        catalog_metadata=catalog_metadata,
        codex_intervention=codex_intervention,
    )
    return diag['ok'], diag['blocking_issues'], diag['role_summaries']
