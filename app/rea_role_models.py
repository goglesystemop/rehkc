"""Fixed provider-independent role bindings on the EXISTING inference ledger.

No automatic best-model selection, scoring, auto-loading, or hidden credentials.
Supports operator-defined ordered fallback bench (up to 3 models) strictly for
verified unavailability, plus operator-authorized mid-run role reassignment.
"""
import copy
from datetime import datetime, timezone
import json
from rea_operations import fingerprint
from rea_quality_routing import MeteredAdapter,inference_key
from rea_task_store import BudgetExhausted,RecoveryRequired

DEFINITIVE_QUOTA_ERRORS=frozenset((
    'subscription_sharing_usage_limit_exceeded',
    'insufficient_quota',
    'rate_limit_exceeded',
    'resource_exhausted',
))

DEFINITIVE_NOT_FOUND_ERRORS=frozenset((
    'model_not_found',
))

AUTH_ERROR_CODES=frozenset((
    'unauthorized',
    'authentication_error',
    'invalid_api_key',
    'missing_api_key',
    'invalid_api_key_env',
    'invalid_api_key_format',
    'invalid_grant',
    'invalid_token',
    'forbidden',
    'permission_denied',
    'secret_unavailable',
    'auth_rejected_401',
    'auth_forbidden_403',
))

NON_FALLBACK_PROVIDER_CODES=frozenset((
    'model_identity_mismatch',
    'provider_refusal',
    'output_truncated',
    'output_truncated_length',
    'model_refusal',
    'unexpected_tool_call_in_decision_role',
    'protocol_violation',
    'invalid_request',
    'invalid_request_400',
    'invalid_request_422',
    'structured_output_unsupported',
    'context_length_exceeded',
    'content_filter',
    'refusal',
    'catalog_error',
    'endpoint_not_found_404',
    'redirect_not_allowed',
    'upstream_server_error_5xx',
    'account_mismatch',
    'account_unverified',
    'account_conflicting',
    'expected_account_required',
    'legacy_account_unpinned',
    'cli_session_busy',
    'concurrent_different_account_blocked',
    'post_dispatch_account_mismatch',
    'post_dispatch_account_unverified',
))

CLOUD_PROVIDERS=frozenset(('chatgpt','gemini','antigravity','api_provider'))
LOCAL_PROVIDERS=frozenset(('lmstudio','ollama'))


def transfer_direction(from_provider,to_provider):
    f_cloud=from_provider in CLOUD_PROVIDERS
    t_cloud=to_provider in CLOUD_PROVIDERS
    if f_cloud and t_cloud:return 'cloud_to_cloud'
    if f_cloud and not t_cloud:return 'cloud_to_local'
    if not f_cloud and t_cloud:return 'local_to_cloud'
    return 'local_to_local'


def _classify_provider_rejected_provenance(exc_text,prov):
    code=str(prov.get('error_code','')).lower()
    http_status=prov.get('http_status')
    terminal_event=prov.get('terminal_event')
    text=(str(exc_text)+' '+code).lower()
    # Any completed response or identity/protocol/refusal/revocation error is strictly ineligible.
    if terminal_event=='response.completed':
        return False,'post_completed_rejection'
    if code.startswith('pin_revoked_') or prov.get('revoked') is True:
        return False,'provider_rejected_non_fallback'
    if (code in ('account_mismatch','account_unverified','account_conflicting',
                 'expected_account_required','legacy_account_unpinned',
                 'cli_session_busy','concurrent_different_account_blocked',
                 'post_dispatch_account_mismatch','post_dispatch_account_unverified')
            or 'account_mismatch' in text or 'account_unverified' in text
            or 'expected_account' in text or 'concurrent_different_account' in text
            or 'cli_session_busy' in text):
        return False,'account_identity_gate'
    if (http_status in (401,403)
            or code in AUTH_ERROR_CODES
            or 'unauthorized' in text or 'authentication' in text
            or 'invalid api key' in text or 'kimlik/yetki' in text
            or 'tanımlı değil' in text or 'izin verilmedi' in text):
        return False,'auth_failure'
    if (code=='model_identity_mismatch'
            or 'different model identity' in text
            or 'identity not verified' in text
            or 'binding changed' in text):
        return False,'identity_mismatch'
    if (code in ('provider_refusal','output_truncated','output_truncated_length','protocol_violation',
                 'content_filter','refusal','model_refusal','unexpected_tool_call_in_decision_role')
            or terminal_event in ('response.failed','response.incomplete')
            or 'no candidates' in text or 'refused generation' in text
            or 'blocked request' in text or 'max_tokens' in text
            or 'protocol validation' in text or 'expected exactly one decision' in text):
        return False,'provider_refusal'
    if (http_status in (400,422)
            or code in ('invalid_request','invalid_request_400','invalid_request_422',
                        'context_length_exceeded','structured_output_unsupported')
            or ('context' in text and 'exceeded' in text)):
        return False,'context_or_request_invalid'
    if (type(http_status) is int and (300<=http_status<400 or 500<=http_status<600)):
        return False,'provider_rejected_non_fallback'
    if code in NON_FALLBACK_PROVIDER_CODES:
        return False,'provider_rejected_non_fallback'
    # Strict allowlist of proven zero-side-effect unavailability:
    if http_status==429 or code in DEFINITIVE_QUOTA_ERRORS or 'quota' in text or 'rate_limit' in text or 'usage_limit' in text:
        return True,'quota_exhausted'
    if (http_status==404 or code in DEFINITIVE_NOT_FOUND_ERRORS
            or 'absent from' in text or 'katalogda bulunamadı' in text):
        # GATE-1C-01: generic endpoint 404 (wrong base_url/path, model_not_found_proven=False)
        # MUST NEVER be treated as missing model or trigger fallback.
        if prov.get('model_not_found_proven') is False or code=='endpoint_not_found_404':
            return False,'provider_rejected_non_fallback'
        return True,'model_not_found'
    return False,'provider_rejected_non_fallback'


def classify_fallback_eligibility(exc):
    """Strict allowlist separating proven zero-side-effect unavailability from all non-fallback errors.

    FAIL-CLOSED by default: auth failures (401/403), context/400/422 errors, generic endpoint 404s
    (`model_not_found_proven=False` / `endpoint_not_found_404`), model/account identity mismatches,
    provider refusals/safety blocks, schema/output errors, timeouts, 3xx, 5xx, and any ambiguous or
    post-completed outcomes NEVER authorize automatic fallback.
    """
    from rea_inference import InferenceNotSent,InferenceUnresolved,ModelUnavailable,ProviderRejected
    from rea_inference_receipts import NegativeInference
    from rea_model_adapter import ModelOutputError
    from rea_orchestrator import AnalysisStopped
    from rea_task_store import SafePauseReached
    if isinstance(exc,(SafePauseReached,AnalysisStopped)):
        return False,'operator_stopped'
    if isinstance(exc,BudgetExhausted):
        return False,'budget_exhausted'
    if isinstance(exc,ModelOutputError):
        return False,'model_output_error'
    if isinstance(exc,ModelUnavailable):
        return True,'model_not_loaded'
    # A generic ConnectionError can occur after request bytes were sent; only
    # a transport-attested pre-dispatch failure permits fallback.
    if isinstance(exc,InferenceNotSent):
        return True,'connection_not_sent'
    if isinstance(exc,ProviderRejected):
        prov=getattr(exc,'provenance',None) or {}
        return _classify_provider_rejected_provenance(str(exc),prov)
    if isinstance(exc,NegativeInference):
        outcome=(getattr(exc,'response',None) or {}).get('outcome')
        if isinstance(outcome,dict):
            status=outcome.get('status')
            if status=='not_sent' and outcome.get('terminal') is None:
                return True,'connection_not_sent'
            if status=='provider_rejected' and isinstance(outcome.get('provenance'),dict):
                return _classify_provider_rejected_provenance(str(exc),outcome['provenance'])
            if status in ('terminal_rejected','terminal_not_accepted'):
                return False,'model_output_error'
        return False,'non_fallback_error'
    if isinstance(exc,InferenceUnresolved):
        prov=getattr(exc,'provenance',None) or {}
        if (prov.get('terminal_event')=='error'
                and prov.get('error_code') in DEFINITIVE_QUOTA_ERRORS
                and not prov.get('response_id')):
            return True,'quota_exhausted'
        return False,'ambiguous_unresolved'
    if isinstance(exc,ValueError):
        low=str(exc).lower()
        if ('budget exceeded' in low
                or ('context' in low and ('exceeded' in low or 'limit' in low))
                or ('token' in low and ('exceeded' in low or 'budget' in low))):
            return False,'context_or_request_invalid'
    return False,'non_fallback_error'


class RoleModels:
    def __init__(self,assignments,limits,*,policy=None,fallback=None):
        # role -> (operator group, existing adapter). analyst-review is explicit.
        self.assignments=dict(assignments);self.limits=dict(limits);self.coordinator=None;self.assured=False
        self.policy=copy.deepcopy(policy) if policy is not None else None
        fb=dict(fallback) if fallback is not None else {}
        adapters=list(fb.get('adapters') or ())
        if not adapters and fb.get('adapter') is not None:
            adapters=[fb['adapter']]
        per_role_adapters={
            r:list(lst) for r,lst in (fb.get('per_role_adapters') or {}).items()
            if isinstance(r,str) and isinstance(lst,list)
        }
        per_role_preferences={
            r:copy.deepcopy(lst) for r,lst in (fb.get('per_role_preferences') or {}).items()
            if isinstance(r,str) and isinstance(lst,list)
        }
        has_any_active=bool(adapters or any(per_role_adapters.values()))
        self.fallback=dict(
            auto_fallback=bool(fb.get('auto_fallback') and has_any_active),
            adapters=adapters,
            adapter=adapters[0] if adapters else None,
            per_role_adapters=per_role_adapters,
            per_role_preferences=per_role_preferences,
        )
        self._override_cache={}
        self._override_ev_refs={}
        self._adapter_profiles={}
        if not assignments or any(group not in limits for group,_ in assignments.values()):raise ValueError('Invalid role/group bindings')
        if any(type(n) is not int or n<1 for n in limits.values()):raise ValueError('Invalid role budgets')
        self.context=min(a.context for _,a in assignments.values())
        self.output_tokens=max(a.output_tokens for _,a in assignments.values())
        self.request_timeout=max(a.request_timeout for _,a in assignments.values())
        self.max_calls=sum(limits.values());self.model='role-assigned';self.provider='role-assigned'
        self.pin=copy.deepcopy(self.identity)
        if fb.get('profiles') and len(fb['profiles'])==len(adapters):
            for adapter,prof in zip(adapters,fb['profiles']):
                self._adapter_profiles[id(adapter)]=copy.deepcopy(prof)
        elif self.policy and adapters:
            pfb=self.policy.get('fallback') or {}
            fb_ids=list(pfb['profiles']) if isinstance(pfb.get('profiles'),list) else ([pfb['profile']] if pfb.get('profile') else [])
            for adapter,pid in zip(adapters,fb_ids):
                if pid in self.policy.get('profiles',{}):
                    self._adapter_profiles[id(adapter)]=copy.deepcopy(self.policy['profiles'][pid])
        per_role_profiles=fb.get('per_role_profiles') or {}
        for r,r_adapters in per_role_adapters.items():
            r_profs=per_role_profiles.get(r) or ()
            if len(r_profs)==len(r_adapters):
                for adapter,prof in zip(r_adapters,r_profs):
                    self._adapter_profiles[id(adapter)]=copy.deepcopy(prof)
            elif self.policy:
                p_ids=((self.policy.get('fallback') or {}).get('per_role') or {}).get(r) or ()
                for adapter,pid in zip(r_adapters,p_ids):
                    if pid in self.policy.get('profiles',{}):
                        self._adapter_profiles[id(adapter)]=copy.deepcopy(self.policy['profiles'][pid])

    def profile_for(self,adapter):
        return self._adapter_profiles.get(id(adapter))

    def _active_group_admission_count(self,group,*,exclude_task_key=None):
        """Count active/consumed durable admissions for a role group.

        Any admission whose task_key is durably proven not-sent (either formally
        superseded_pre_dispatch OR currently proven_pre_dispatch_abort_info with
        attempts==0, 0 durable_attempts, and latest fenced pre_dispatch_aborted/
        pre_claim_aborted event) does NOT consume a call slot. As soon as an
        admission is reclaimed/claimed for execution inside BEGIN IMMEDIATE,
        proven_pre_dispatch_abort_info becomes None and it is immediately counted,
        preventing concurrent double-spend while keeping remaining_calls() accurate
        across both same-model resume (e.g. complete_critic_followup) and manual
        reassignment. ALL dispatched, completed, failed, unknown, running, or
        unproven admissions remain strictly counted.
        """
        c=self.coordinator
        if c is None:
            return 0
        with c.journal.lock:
            rows=c.journal.db.execute(
                "SELECT key,payload FROM durable_checkpoints WHERE run=? AND key LIKE 'role-model-admission/%' ORDER BY key, revision ASC",
                (c.run_id,),
            ).fetchall()
        latest_by_key={}
        for cp_key,payload in rows:
            latest_by_key[cp_key]=json.loads(payload)
        used=0
        for env in latest_by_key.values():
            res=((env.get('state') or {}).get('result')) if isinstance(env,dict) else None
            if not isinstance(res,dict) or res.get('group')!=group:
                continue
            adm_tk=res.get('task_key')
            if isinstance(adm_tk,str):
                if exclude_task_key is not None and adm_tk==exclude_task_key:
                    continue
                if c.journal.superseded_pre_dispatch_info(c.run_id,adm_tk) is not None:
                    continue
                if c.journal.proven_pre_dispatch_abort_info(c.run_id,adm_tk) is not None:
                    continue
            used+=1
        return used

    def remaining_calls(self,role):
        """Return remaining persistent call budget for role's group without mutating state."""
        if role not in self.assignments:
            return 0
        group=self.assignments[role][0]
        limit=self.limits[group]
        if self.coordinator is None:
            return limit
        return max(0,limit-self._active_group_admission_count(group))

    @property
    def identity(self):
        return dict(provider='role-assigned',model='role-assigned',assignments={
            role:dict(group=group,model=a.identity) for role,(group,a) in sorted(self.assignments.items())},limits=self.limits)

    @property
    def calls(self):
        adapters={id(a):a for _,a in self.assignments.values()}
        for a in self._override_cache.values():adapters[id(a)]=a
        for a in self.fallback.get('adapters') or ():adapters[id(a)]=a
        for lst in (self.fallback.get('per_role_adapters') or {}).values():
            for a in lst:adapters[id(a)]=a
        return sum(a.calls for a in adapters.values())

    def _fallback_bench_for(self,role):
        """Resolve bounded ordered fallback adapters strictly for this role (no role crossover)."""
        per_role=self.fallback.get('per_role_adapters') or {}
        if role in per_role and per_role[role]:
            return 'per_role',list(per_role[role])
        shared=list(self.fallback.get('adapters') or ())
        if shared:
            return 'shared_bench',shared
        return 'none',[]

    def _configured_alternatives_summary(self,role):
        """Return safe, secret-free list of configured manual alternatives for operator guidance."""
        out=[]
        prefs=(self.fallback.get('per_role_preferences') or {}).get(role) or ()
        if prefs:
            for idx,item in enumerate(prefs,start=1):
                out.append(dict(slot=idx,scope='per_role',provider=item.get('provider'),model=item.get('model')))
            return out
        scope,bench=self._fallback_bench_for(role)
        for idx,adapter in enumerate(bench,start=1):
            ident=adapter.identity
            out.append(dict(slot=idx,scope=scope,provider=ident.get('provider'),model=ident.get('model')))
        return out

    def _completed_fallback_receipt(self,role,messages,schema):
        """Return saved completed fallback response if a prior fallback already committed for this exact request."""
        if not self.fallback.get('auto_fallback') or self.coordinator is None:
            return None
        scope,bench=self._fallback_bench_for(role)
        if not bench:
            return None
        from rea_inference_receipts import enabled as v2_enabled, binding_for as v2_binding_for
        tasks=self.coordinator.journal.tasks(self.coordinator.run_id)
        for idx,fb_adapter in enumerate(bench,start=1):
            fb_scope=self.scope(role,fb_adapter)+f'/fallback-{idx}'
            if v2_enabled(fb_adapter):
                fb_meter=MeteredAdapter(
                    fb_adapter,self.coordinator,
                    dict(id=f'{role}-fallback-{idx}',provider=fb_adapter.identity['provider'],cost_per_call_micros=0),
                    fb_scope,{},self.prepare,reserved=not self.assured)
                tid='routing-v2/'+v2_binding_for(fb_meter,messages,schema)['request']
            else:
                req=inference_key(fb_scope,messages,schema)
                tid='routing-call/'+req
            t=tasks.get(tid)
            if t and t.get('state')=='completed':
                saved=self.coordinator.journal.receipt(self.coordinator.run_id,tid)
                if isinstance(saved,dict) and saved.get('ok') is True and 'response' in saved:
                    return saved['response']
        return None

    def _verify_fallback_authorized(self,role,fb_adapter,fb_profile):
        """Fail-closed runtime consent, identity, and bridge/account gate before any fallback dispatch."""
        if self.policy is None:
            return
        from rea_role_policy import _validate_profile_entry,SCHEMA as ROLE_SCHEMA
        transfer=self.policy.get('transfer') or {}
        modern=self.policy.get('schema')==ROLE_SCHEMA
        if fb_profile is not None:
            _validate_profile_entry(fb_profile,modern=modern,transfer=transfer)
        prov=fb_adapter.identity.get('provider')
        if prov in CLOUD_PROVIDERS:
            if not (transfer.get('allow_goal') is True and transfer.get('allow_task_scope') is True):
                raise RecoveryRequired('Cloud fallback blocked: explicit goal and task-scope transfer consent is OFF')
            consent=getattr(fb_adapter,'consent',None)
            target_sha=self.coordinator.master.digest if self.coordinator is not None else self.policy.get('target_sha256')
            if (consent is None
                    or consent.target_sha256!=target_sha
                    or consent.allow_goal is not True
                    or consent.allow_task_scope is not True
                    or consent.allow_excerpts!=bool(transfer.get('allow_excerpts'))):
                raise RecoveryRequired('Cloud fallback consent binding mismatch')
            if prov=='chatgpt' and hasattr(fb_adapter,'store') and hasattr(fb_adapter,'account_binding'):
                fb_adapter.store.assert_binding(fb_adapter.account_binding)
            if prov=='antigravity' and hasattr(fb_adapter,'bridge_path') and hasattr(fb_adapter,'bridge_sha256'):
                from rea_antigravity_adapter import bridge_digest, is_account_verifying_bridge
                if bridge_digest(fb_adapter.bridge_path)!=fb_adapter.bridge_sha256:
                    raise RecoveryRequired('Pinned Antigravity bridge changed before fallback')
                if is_account_verifying_bridge(fb_adapter.bridge_path):
                    if not getattr(fb_adapter,'expected_account',None):
                        raise RecoveryRequired('Antigravity v5 fallback candidate lacks explicit expected_account')
                    if fb_profile is not None and fb_profile.get('expected_account')!=fb_adapter.expected_account:
                        raise RecoveryRequired('Antigravity fallback expected_account binding mismatch')
            if prov=='api_provider':
                pin=getattr(fb_adapter,'pin',None)
                if pin is None:
                    raise RecoveryRequired('API provider fallback candidate lacks frozen ApiProviderEndpointPin')
                if fb_profile is not None:
                    if (pin.instance_id!=fb_profile.get('instance_id')
                            or pin.account_id!=fb_profile.get('account_id')
                            or pin.secret_id!=fb_profile.get('secret_ref_id')
                            or pin.secret_ref_version!=fb_profile.get('secret_ref_version')
                            or pin.approved_binding.binding_sha256()!=fb_profile.get('endpoint_binding_sha256')
                            or pin.raw_model_id!=fb_profile.get('model')):
                        raise RecoveryRequired('API provider fallback pin identity mismatch')

    def _override_info(self,role):
        if self.coordinator is None or self.policy is None:return None,None
        rows=self.coordinator.master.store.read(self.coordinator.run_id,self.coordinator.master.digest,'role_model_reassignment')
        role_rows=[
            r for r in rows
            if r.get('agent')=='operator'
            and r['payload'].get('role')==role
            and r['payload'].get('operator_authorized') is True
            and isinstance(r['payload'].get('new_model'),dict)
        ]
        cp=self.coordinator.journal.load_checkpoint(self.coordinator.run_id,'role-overrides')
        entry=((cp.get('result') or {}).get(role)) if isinstance(cp,dict) else None
        if not entry:
            if role_rows:
                raise RecoveryRequired('Missing role model override checkpoint for reassigned role')
            return None,None
        profile=entry.get('profile')
        if not isinstance(profile,dict) or not role_rows:
            raise RecoveryRequired('Unverified role model override refused')
        # Verify the override matches the LATEST immutable operator evidence row in the same run
        # across full model/endpoint/config/profile_sha256 identity.
        latest=role_rows[-1]
        nm=latest['payload']['new_model']
        if (latest['id']!=entry.get('evidence_ref')
                or nm.get('provider')!=profile.get('provider')
                or nm.get('model')!=profile.get('model')
                or nm.get('base')!=profile.get('base')
                or (nm.get('transport') is not None and nm.get('transport')!=profile.get('transport'))
                or (nm.get('context') is not None and nm.get('context')!=profile.get('context'))
                or (nm.get('capability_sha256') is not None and nm.get('capability_sha256')!=profile.get('capability_sha256'))
                or (nm.get('profile_sha256') is not None and nm.get('profile_sha256')!=fingerprint(profile))
                or any(nm.get(k) is not None and nm.get(k)!=profile.get(k)
                       for k in ('instance_id','account_id','secret_ref_id','secret_ref_version','endpoint_binding_sha256','structured_output_mode'))):
            raise RecoveryRequired('Unverified role model override refused')
        ev_id=latest['id']
        cache_key=(role,ev_id,fingerprint(profile))
        if cache_key not in self._override_cache:
            from rea_role_policy import build_role_adapter,SCHEMA
            adapter=build_role_adapter(profile,self.coordinator.master.digest,self.policy['transfer'],
                                       modern=self.policy.get('schema')==SCHEMA)
            self._override_cache[cache_key]=adapter
            self._override_ev_refs[id(adapter)]=ev_id
            self._adapter_profiles[id(adapter)]=profile
        return self._override_cache[cache_key],ev_id

    def _override_adapter(self,role):
        return self._override_info(role)[0]

    def active_override_ref(self,role):
        return self._override_info(role)[1]

    def bind(self,coordinator,prepare,*,assured=False):
        pinned=coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
        if pinned.get('role_models')!=self.pin:raise RecoveryRequired('Role assignment not pinned to run')
        if assured:
            from rea_role_policy import bind_assured_roles
            self.assured_policy=bind_assured_roles(self,coordinator)
        elif pinned.get('role_policy',{}).get('schema')=='rea.role-policy/3':
            raise RecoveryRequired('Explicit /3 execution required; no fallback to /2')
        self.assured=assured
        self.coordinator=coordinator;self.prepare=prepare
        cp=coordinator.journal.load_checkpoint(coordinator.run_id,'role-overrides')
        if cp and isinstance(cp.get('result'),dict):
            for role,entry in cp['result'].items():
                self._reconcile_superseded(role,entry)

    def _supersede_pre_dispatch_role_tasks(self,role,ev_id,reason,*,include_fallbacks=True,before_seq=None,exclude_task_key=None):
        c=self.coordinator
        if c is None or c.fence is None or type(ev_id) is not int:return
        tasks=c.journal.tasks(c.run_id)
        def matches(prof):
            if prof==role:return True
            if include_fallbacks and isinstance(prof,str) and prof.startswith(role+'-fallback'):return True
            return False
        for tid,t in tasks.items():
            if tid==exclude_task_key:
                continue
            if not tid.startswith(('routing-call/','routing-v2/')):
                continue
            if t['state']!='waiting' or t['attempts']!=0 or t['receipt'] is not None:
                continue
            if not matches(((t.get('spec') or {}).get('invocation') or {}).get('parameters',{}).get('profile')):
                continue
            info=c.journal.proven_pre_dispatch_abort_info(c.run_id,tid)
            if info is None:
                continue
            if before_seq is not None and info['abort_seq']>=before_seq:
                continue
            c.journal.supersede_pre_dispatch_task(
                c.run_id,tid,c.owner,c.fence,
                dict(superseded_by_evidence=ev_id,role=role),
                [ev_id],reason,
            )

    def _reconcile_role_tasks(self,role,ev_id,reason,*,include_fallbacks=False,before_seq=None,exclude_task_key=None,allowed_task_keys=None):
        c=self.coordinator
        if c is None or type(ev_id) is not int:return
        tasks=c.journal.tasks(c.run_id)
        def matches(prof):
            if prof==role:return True
            if include_fallbacks and isinstance(prof,str) and prof.startswith(role+'-fallback'):return True
            return False
        completed_new=[]
        for tid,t in tasks.items():
            if not (tid.startswith(('routing-call/','routing-v2/')) and t['state']=='completed'
                    and matches(t['spec']['invocation']['parameters'].get('profile'))
                    and t['receipt'] and t['receipt']>ev_id):
                continue
            if c.journal.superseded_pre_dispatch_info(c.run_id,tid) is not None:
                continue
            try:
                rcpt=c.journal.receipt(c.run_id,tid)
            except RecoveryRequired:
                continue
            if not (isinstance(rcpt,dict) and rcpt.get('ok') is True):
                continue
            if before_seq is not None:
                c_seq=c.journal.task_last_event_seq(c.run_id,tid)
                if not (type(c_seq) is int and c_seq>before_seq):
                    continue
            completed_new.append(tid)
        if not completed_new:return
        allowed_set=frozenset(allowed_task_keys) if allowed_task_keys is not None else None
        for tid,t in tasks.items():
            if tid==exclude_task_key or tid in completed_new:
                continue
            if allowed_set is not None and tid not in allowed_set:
                continue
            if not tid.startswith(('routing-call/','routing-v2/')):
                continue
            if not matches(t['spec']['invocation']['parameters'].get('profile')):
                continue
            if t['state'] in ('unknown','approval_required','failed'):
                if before_seq is not None:
                    last_seq=c.journal.task_last_event_seq(c.run_id,tid)
                    if not (type(last_seq) is int and last_seq<before_seq):
                        continue
                c.journal.reconcile_complete(
                    c.run_id,tid,c.owner,c.fence,
                    dict(ok=False,superseded_by_evidence=ev_id,role=role),
                    [ev_id],reason)
            elif t['state']=='waiting' and t['attempts']==0 and t['receipt'] is None:
                abort_info=c.journal.proven_pre_dispatch_abort_info(c.run_id,tid)
                if abort_info is None:
                    continue
                if before_seq is not None and abort_info['abort_seq']>=before_seq:
                    continue
                c.journal.supersede_pre_dispatch_task(
                    c.run_id,tid,c.owner,c.fence,
                    dict(superseded_by_evidence=ev_id,role=role),
                    [ev_id],reason)

    def _reconcile_superseded(self,role,entry):
        c=self.coordinator
        ev_id=entry.get('evidence_ref') if isinstance(entry,dict) else None
        if c is None or type(ev_id) is not int:return
        rows=c.master.store.read(c.run_id,c.master.digest,'role_model_reassignment')
        role_rows=[r for r in rows if r.get('agent')=='operator' and r['payload'].get('role')==role and r['payload'].get('operator_authorized') is True]
        if not role_rows or role_rows[-1]['id']!=ev_id:
            return
        rseq=c.journal.latest_reassignment_seq(c.run_id,'role_model_reassigned',role=role,evidence_ref=ev_id)
        if type(rseq) is not int:
            return
        self._supersede_pre_dispatch_role_tasks(
            role,ev_id,'Superseded pre-dispatch-aborted task by operator-authorized role_model_reassignment',
            include_fallbacks=True,before_seq=rseq,
        )
        self._reconcile_role_tasks(
            role,ev_id,'Superseded by operator-authorized role_model_reassignment',
            include_fallbacks=True,before_seq=rseq,
        )

    def expected(self,role):
        if self.identity!=self.pin:raise RecoveryRequired('Role/provider binding changed')
        if role not in self.assignments:raise RecoveryRequired('No assigned model for this role')
        override=self._override_adapter(role)
        return override if override is not None else self.assignments[role][1]

    def selected(self,messages):
        if len(messages)!=2 or messages[1]['role']!='user':raise ValueError('Structured role envelope required')
        role=json.loads(messages[1]['content'])['role'];adapter=self.expected(role)
        if self.coordinator is None:raise RecoveryRequired('Role bindings require RunCoordinator')
        group=self.assignments[role][0]
        meter=MeteredAdapter(adapter,self.coordinator,dict(id=role,provider=adapter.identity['provider'],cost_per_call_micros=0),
            self.scope(role,adapter),{},self.prepare,reserved=not self.assured)
        if self.assured:meter.assurance_models=self
        return role,group,meter

    def scope(self,role,adapter):
        scope=self.coordinator.run_id+'/'+role
        if 'decision_binding' in adapter.identity:
            scope+='/binding-v2/'+fingerprint(adapter.identity)
        ev_id=self._override_ev_refs.get(id(adapter))
        if type(ev_id) is int:
            scope+='/override-'+str(ev_id)
        if self.assured:scope+='/assurance-v3/'+fingerprint(self.assured_policy['guarantees']['roles'][role])
        return scope

    def inspect_dispatch_state(self,messages,schema,*,fence=None):
        """Read-only inspection across primary and all fallback bench tasks for this logical call."""
        role,_,meter=self.selected(messages)
        options=self.admission_options(role,meter,messages,schema)
        primary=meter.inspect_dispatch_state(messages,schema,admission_identity=options.get('admission_identity'),fence=fence)
        task_keys=list(primary['task_keys'])
        completed=bool(primary['completed'])
        unstarted=bool(primary['unstarted'])
        any_ambiguous=bool(primary['any_dispatched_or_ambiguous'])
        _,bench=self._fallback_bench_for(role)
        if bench and self.coordinator is not None:
            for idx,fb_adapter in enumerate(bench,start=1):
                fb_meter=MeteredAdapter(
                    fb_adapter,self.coordinator,
                    dict(id=f'{role}-fallback-{idx}',provider=fb_adapter.identity['provider'],cost_per_call_micros=0),
                    self.scope(role,fb_adapter)+f'/fallback-{idx}',{},self.prepare,reserved=not self.assured)
                fb_state=fb_meter.inspect_dispatch_state(
                    messages,schema,admission_identity=options.get('admission_identity'),fence=fence)
                task_keys.append(fb_state['task_key'])
                if fb_state['any_dispatched_or_ambiguous']:
                    any_ambiguous=True
                    unstarted=False
                elif fb_state['completed']:
                    unstarted=False
                    # Check whether fallback committed an accepted response
                    if self._completed_fallback_receipt(role,messages,schema) is not None:
                        completed=True
        return dict(
            primary,
            task_keys=task_keys,
            completed=completed,
            unstarted=unstarted,
            any_dispatched_or_ambiguous=any_ambiguous,
            has_pre_dispatch_abort_event=bool(unstarted and not any_ambiguous and primary['has_pre_dispatch_abort_event']),
        )

    def has_response(self,messages,schema):
        role,_,meter=self.selected(messages)
        options=self.admission_options(role,meter,messages,schema)
        if meter.has_response(messages,schema,admission_identity=options.get('admission_identity')):
            return True
        if self._completed_fallback_receipt(role,messages,schema) is not None:
            return True
        return False

    def admission_options(self,role,meter,messages,schema):
        if self.assured:
            from rea_role_policy import assured_admission
            identity,admit=assured_admission(self,role,messages,schema)
        elif hasattr(meter.adapter,'decision_admission'):
            identity,admit=meter.adapter.decision_admission(self.coordinator,messages,schema)
        else:
            return {}
        return dict(admission=admit,admission_identity=identity)

    def complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=None):
        if tools:raise RecoveryRequired('Role models produce decisions only')
        role,group,meter=self.selected(messages);c=self.coordinator
        options=self.admission_options(role,meter,messages,schema)
        # Idempotent resume: if an audited fallback already committed a completed receipt
        # for this exact role/request, replay it directly with ZERO duplicate LLM calls.
        prior_fb=self._completed_fallback_receipt(role,messages,schema)
        if prior_fb is not None:
            return prior_fb
        key=inference_key(self.scope(role,self.expected(role)),messages,schema)
        override_ref=self.active_override_ref(role)
        primary_state=meter.inspect_dispatch_state(messages,schema,admission_identity=options.get('admission_identity'))
        primary_task_key=primary_state['task_key']
        if type(override_ref) is int:
            rseq=c.journal.latest_reassignment_seq(c.run_id,'role_model_reassigned',role=role,evidence_ref=override_ref)
            if type(rseq) is int:
                self._supersede_pre_dispatch_role_tasks(
                    role,override_ref,'Superseded pre-dispatch-aborted task by operator-authorized role_model_reassignment',
                    include_fallbacks=True,before_seq=rseq,exclude_task_key=primary_task_key,
                )
        def _record_pre_meter_abort(stop_exc):
            if c is not None and c.fence is not None and primary_state['unstarted']:
                c.journal.record_pre_dispatch_abort(
                    c.run_id, primary_task_key, c.owner, c.fence,
                    stage='role_models_pre_meter_check', cause=stop_exc,
                )
        if primary_state.get('superseded'):
            raise RecoveryRequired('Superseded pre-dispatch role task cannot be re-executed: '+primary_task_key)
        if not self.has_response(messages,schema):
            from rea_orchestrator import AnalysisStopped
            from rea_task_store import SafePauseReached
            try:
                c.master.check()
                check()
            except (AnalysisStopped,BudgetExhausted,SafePauseReached) as stop_exc:
                _record_pre_meter_abort(stop_exc)
                raise
            adm_cp_key='role-model-admission/'+key
            with c.journal.transaction():
                c.journal._owned(c.run_id,c.owner,c.fence)
                existing_adm=c.journal.load_checkpoint(c.run_id,adm_cp_key)
                if existing_adm is None:
                    count=self._active_group_admission_count(group)
                    if count>=self.limits[group]:
                        raise BudgetExhausted('Role model group budget exhausted: '+group)
                    adm_val=dict(role=role,group=group,ordinal=count+1,identity=meter.identity,
                                 task_key=primary_task_key,override_ref=override_ref)
                    c.journal._checkpoint(c.run_id,adm_cp_key,dict(result=adm_val),c.owner,c.fence)
                else:
                    if c.journal.superseded_pre_dispatch_info(c.run_id,primary_task_key) is not None:
                        raise RecoveryRequired('Superseded pre-dispatch role task cannot be re-executed: '+primary_task_key)
                    if c.journal.proven_pre_dispatch_abort_info(c.run_id,primary_task_key) is not None:
                        count=self._active_group_admission_count(group,exclude_task_key=primary_task_key)
                        if count>=self.limits[group]:
                            raise BudgetExhausted('Role model group budget exhausted: '+group)
                        c.journal._event(
                            c.run_id,primary_task_key,'admission_reclaimed',
                            dict(fence=c.fence,role=role,group=group),
                        )
        from rea_orchestrator import AnalysisStopped
        from rea_task_store import SafePauseReached
        try:
            check()
        except (AnalysisStopped,BudgetExhausted,SafePauseReached) as stop_exc:
            _record_pre_meter_abort(stop_exc)
            raise
        try:
            res=meter.complete(messages,schema,check=check,timeout=timeout,**options)
            cp=c.journal.load_checkpoint(c.run_id,'role-overrides')
            if cp and isinstance(cp.get('result'),dict) and role in cp['result']:
                self._reconcile_superseded(role,cp['result'][role])
            return res
        except Exception as exc:
            from rea_model_adapter import ModelOutputError
            eligible,category=classify_fallback_eligibility(exc)
            fb_scope,bench=self._fallback_bench_for(role)
            alternatives=self._configured_alternatives_summary(role)
            auto_on=bool(self.fallback.get('auto_fallback'))
            # Conclusively check durable primary task state: if a response already committed,
            # or if the failure category is not a proven zero-side-effect unavailability
            # (including prior 'unknown' task requiring reconciliation or post-dispatch timeout),
            # NEVER switch — fail closed and ask for operator.
            primary_task=c.journal.tasks(c.run_id).get(primary_task_key) if c is not None else None
            primary_state=primary_task.get('state') if isinstance(primary_task,dict) else None
            committed_unknown=(not eligible and primary_state=='unknown')
            committed_response=bool(
                isinstance(primary_task,dict)
                and primary_state=='completed'
                and primary_task.get('receipt') is not None
                and (c.journal.receipt(c.run_id,primary_task_key) or {}).get('ok') is True
            )
            if (not auto_on or not bench or not eligible or committed_unknown or committed_response):
                if not isinstance(exc,ModelOutputError) and (alternatives or auto_on):
                    block_reason=(
                        'committed_response_already_present' if committed_response else
                        'primary_outcome_unknown_fail_closed' if committed_unknown else
                        'auto_fallback_disabled' if not auto_on else
                        'no_role_fallback_candidates' if not bench else
                        f'ineligible_failure:{category}'
                    )
                    try:
                        c.master.record('model-router','role_fallback_blocked',dict(
                            schema='rea.role-fallback-blocked/1',
                            run_id=c.run_id,
                            role=role,
                            timestamp_utc=datetime.now(timezone.utc).isoformat(),
                            auto_fallback_enabled=auto_on,
                            fallback_scope=fb_scope,
                            eligible=eligible,
                            category=category,
                            committed_response=committed_response,
                            committed_response_unknown=committed_unknown,
                            committed_tool_side_effects=False,
                            failed_model=meter.adapter.identity,
                            block_reason=block_reason,
                            error=type(exc).__name__+': '+str(exc)[:240],
                            manual_alternatives=alternatives,
                        ))
                    except Exception:
                        pass
                raise
            tried={fingerprint(meter.adapter.identity)}
            skipped=[]
            last_exc=exc
            current_from=meter.adapter.identity
            attempted_slots=[]
            attempted_request_task_keys={primary_task_key}
            transfer_grants=copy.deepcopy((self.policy or {}).get('transfer') or {})
            for bench_index,fb_adapter in enumerate(bench,start=1):
                check()
                fb_fp=fingerprint(fb_adapter.identity)
                if fb_fp in tried:
                    skipped.append(dict(bench_index=bench_index,provider=fb_adapter.identity.get('provider'),
                                        model=fb_adapter.identity.get('model'),reason='duplicate_of_failed_candidate'))
                    continue
                fb_profile=self.profile_for(fb_adapter)
                direction=transfer_direction(current_from.get('provider'),fb_adapter.identity.get('provider'))
                try:
                    self._verify_fallback_authorized(role,fb_adapter,fb_profile)
                except Exception as auth_exc:
                    c.master.record('model-router','role_fallback_blocked',dict(
                        schema='rea.role-fallback-blocked/1',
                        run_id=c.run_id,
                        role=role,
                        timestamp_utc=datetime.now(timezone.utc).isoformat(),
                        auto_fallback_enabled=True,
                        fallback_scope=fb_scope,
                        eligible=False,
                        category='consent_or_identity_gate_failed',
                        transfer_direction=direction,
                        transfer_grants=transfer_grants,
                        committed_response=False,
                        committed_response_unknown=False,
                        committed_tool_side_effects=False,
                        failed_model=current_from,
                        candidate_model=fb_adapter.identity,
                        block_reason=type(auth_exc).__name__+': '+str(auth_exc)[:240],
                        manual_alternatives=alternatives,
                    ))
                    raise RecoveryRequired(
                        f'{role} rolü yedek geçişi güvenlik/izin kapısında engellendi ({direction}): {auth_exc}'
                    ) from auth_exc
                tried.add(fb_fp)
                attempted_slots.append(bench_index)
                ts=datetime.now(timezone.utc).isoformat()
                fb_ev_id=c.master.record('model-router','role_explicit_fallback',dict(
                    schema='rea.role-fallback/1',
                    run_id=c.run_id,
                    role=role,
                    timestamp_utc=ts,
                    fallback_scope=fb_scope,
                    bench_index=bench_index,
                    bench_size=len(bench),
                    category=category,
                    transfer_direction=direction,
                    transfer_grants=transfer_grants,
                    committed_response=False,
                    committed_tool_side_effects=False,
                    from_model=current_from,
                    to_model=fb_adapter.identity,
                    reason=type(last_exc).__name__+': '+str(last_exc)[:240],
                    skipped_duplicates=list(skipped),
                    operator_preauthorized=True,
                ))
                fb_meter=MeteredAdapter(
                    fb_adapter,c,
                    dict(id=f'{role}-fallback-{bench_index}',provider=fb_adapter.identity['provider'],cost_per_call_micros=0),
                    self.scope(role,fb_adapter)+f'/fallback-{bench_index}',{},self.prepare,reserved=not self.assured)
                fb_task_key=fb_meter.inspect_dispatch_state(messages,schema,admission_identity=options.get('admission_identity'))['task_key']
                try:
                    res=fb_meter.complete(messages,schema,check=check,timeout=timeout,**options)
                    self._reconcile_role_tasks(
                        role,fb_ev_id,'Superseded by pre-authorized ordered fallback bench',
                        include_fallbacks=True,exclude_task_key=fb_task_key,
                        allowed_task_keys=attempted_request_task_keys,
                    )
                    return res
                except Exception as fb_exc:
                    attempted_request_task_keys.add(fb_task_key)
                    fb_eligible,fb_category=classify_fallback_eligibility(fb_exc)
                    fb_task=c.journal.tasks(c.run_id).get(fb_task_key)
                    fb_unknown=(not fb_eligible and isinstance(fb_task,dict) and fb_task.get('state')=='unknown')
                    if not fb_eligible or fb_unknown:
                        # Ambiguous/auth/refusal/schema/context error from backup model must NOT silently skip to next backup!
                        if not isinstance(fb_exc,ModelOutputError):
                            try:
                                c.master.record('model-router','role_fallback_blocked',dict(
                                    schema='rea.role-fallback-blocked/1',
                                    run_id=c.run_id,
                                    role=role,
                                    timestamp_utc=datetime.now(timezone.utc).isoformat(),
                                    auto_fallback_enabled=True,
                                    fallback_scope=fb_scope,
                                    bench_index=bench_index,
                                    eligible=fb_eligible,
                                    category=fb_category,
                                    committed_response=False,
                                    committed_response_unknown=fb_unknown,
                                    committed_tool_side_effects=False,
                                    failed_model=fb_adapter.identity,
                                    block_reason='backup_outcome_unknown_fail_closed' if fb_unknown else f'backup_ineligible_failure:{fb_category}',
                                    error=type(fb_exc).__name__+': '+str(fb_exc)[:240],
                                    manual_alternatives=alternatives,
                                ))
                            except Exception:
                                pass
                        raise
                    last_exc=fb_exc
                    category=fb_category
                    current_from=fb_adapter.identity
            c.master.record('model-router','role_fallback_exhausted',dict(
                schema='rea.role-fallback-exhausted/1',
                run_id=c.run_id,
                role=role,
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                fallback_scope=fb_scope,
                bench_size=len(bench),
                attempted_slots=attempted_slots,
                skipped_duplicates=skipped,
                last_error=type(last_exc).__name__+': '+str(last_exc)[:240],
            ))
            raise RecoveryRequired(
                f'{role} rolü için birincil model ve tüm seçili yedekler ({len(bench)}) erişilemez; '
                'görev duraklatıldı, operatör yeniden ataması gerekli'
            ) from last_exc
