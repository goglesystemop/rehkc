"""Bounded evidence-driven model escalation on the EXISTING durable coordinator.

Review-only linked runs reuse static evidence, not native sessions. No download,
shell, new scheduler, ambient cloud fallback, or model-selected permission.
"""
import argparse
import copy
from contextlib import nullcontext
import json
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from rea_analysis import digest_file
from rea_claims import collect as claims, identity as decoder_identity
from rea_durable_analysis import registry_for, local_authority, configuration_for
from rea_lab_platform import get_platform
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, ModelOutputError, object_schema
from rea_narrative import build, facts_from, audit
from rea_operations import Operation, OperationRegistry, Invocation, fingerprint
from rea_orchestrator import EvidenceStore, AnalysisStopped
from rea_run_coordinator import RunCoordinator, local_discovery
from rea_task_store import TaskStore, RecoveryRequired, BudgetExhausted, SafePauseReached

SCHEMA='rea.quality-routing/1'
TASK='bounded-static-review'
PROBE=object_schema({'ready':{'type':'boolean'}})


def policy_document(document):
    """Operator policy only. Unknown fields fail closed, including credentials."""
    p=copy.deepcopy(document)
    if set(p)!={'schema','profiles','limits','resource_directory','cloud_consent','cloud_auth_directory'} or p['schema']!=SCHEMA:
        raise ValueError('Invalid quality routing policy')
    limits=p['limits']
    if set(limits)!={'models','model_calls','tokens','seconds','cost_micros'}:
        raise ValueError('Invalid shared limits')
    bounds={'models':(1,3),'model_calls':(1,24),'tokens':(1024,4194304),'seconds':(1,7200),'cost_micros':(0,10**9)}
    if any(type(limits[k]) is not int or not lo<=limits[k]<=hi for k,(lo,hi) in bounds.items()):
        raise ValueError('Out-of-range shared budget')
    if not Path(p['resource_directory']).is_absolute():raise ValueError('Absolute private resource directory required')
    if p['cloud_auth_directory'] is not None and not Path(p['cloud_auth_directory']).is_absolute():
        raise ValueError('Cloud authentication must reference an explicit operator OAuth store')
    if not isinstance(p['profiles'],list) or not 1<=len(p['profiles'])<=12:raise ValueError('Invalid candidates')
    ids=set();models=set()
    fields={'id','provider','base','model','family','tasks','context','memory_mib','allow_load','priority','cost_per_call_micros'}
    for profile in p['profiles']:
        if set(profile)!=fields:raise ValueError('Invalid model profile fields')
        for key in ('id','model','family'):
            if not isinstance(profile[key],str) or not 1<=len(profile[key])<=256:raise ValueError('Invalid profile identity')
        if profile['provider'] in ('lmstudio','ollama'):
            # Validate before normalizing; never discard credentials/path to make
            # an otherwise forbidden origin appear safe.
            LocalModelAdapter(profile['provider'],profile['base'],profile['model'],context=profile['context'])
            u=urlsplit(profile['base']);profile['base']=u.scheme+'://'+u.netloc
        key=(profile['provider'],profile['base'],profile['model'])
        if profile['id'] in ids or key in models:raise ValueError('Duplicate model profile')
        ids.add(profile['id']);models.add(key)
        if profile['provider'] not in ('lmstudio','ollama','chatgpt'):raise ValueError('Unsupported transport')
        if profile['tasks']!=[TASK] or type(profile['allow_load']) is not bool:raise ValueError('Unsupported task/load policy')
        for k,lo,hi in [('context',4096,16384),('memory_mib',0,1048576),('priority',0,100),('cost_per_call_micros',0,10**8)]:
            if type(profile[k]) is not int or not lo<=profile[k]<=hi:raise ValueError('Invalid profile resource budget')
        if profile['provider']=='chatgpt':
            if profile['base'] is not None or profile['allow_load'] or profile['cost_per_call_micros']<=0:
                raise ValueError('Cloud requires existing OAuth and explicit per-call cost reservation')
        else:
            if profile['cost_per_call_micros']!=0:raise ValueError('Local billing metadata unsupported')
            LocalModelAdapter(profile['provider'],profile['base'],profile['model'],context=profile['context'])
    consent=p['cloud_consent']
    if consent is not None:
        if (not {'target_sha256','allow_goal','allow_excerpts'}<=set(consent)
                or set(consent)-{'target_sha256','allow_goal','allow_excerpts','allow_task_scope'}):raise ValueError('Invalid target-scoped cloud consent')
        if any(type(consent[k]) is not bool for k in set(consent)-{'target_sha256'}):raise ValueError('Invalid consent flags')
        from rea_cloud_adapter import CloudConsent
        # Validate the target and goal grant without transferring anything.
        CloudConsent(**consent).project([{'role':'system','content':''},{'role':'user','content':json.dumps(dict(
            target_sha256=consent['target_sha256'],goal='',role='critic',instruction='',evidence=[]))}])
    return p


def source_snapshot(store,run,target):
    journal=TaskStore(store);r=journal.run(run)
    if r['target']!=target or r['state']!='completed':raise RecoveryRequired('Source run must be completed for this target')
    for key,row in journal.tasks(run).items():
        if row['state']!='completed':raise RecoveryRequired('Source native/task outcome unresolved')
        journal.receipt(run,key)
    rows=store.read(run,target)
    finished=[e for e in rows if e['kind'] in ('llm_run_finished','quality_trial_finished','quality_review_finished')]
    if not finished:raise RecoveryRequired('No immutable source report')
    report=copy.deepcopy(finished[-1]['payload'])
    current=report.get('raw_model') or report.get('critic_assessment')
    decisions=[e for e in rows if e['kind']=='agent_decision' and e['payload']['decision']==current]
    current_id=decisions[-1]['id'] if decisions else None
    # No need to guess from an arbitrary Critic insufficient or unsupported bytecode.
    audits=[e for e in rows if e['kind']=='narrative_audit' and e['payload']['target_source']==current_id and e['payload']['findings']]
    verdicts=[e for e in rows if e['kind']=='claim_verdict']
    facts,conflicts=facts_from(verdicts,target)
    # Older completed runs may predate narrative_audit. Inspect their immutable
    # current paragraph using today's bounded guard, without modifying history.
    retrospective=audit(decisions[-1],facts) if decisions else None
    bad=[e for e in verdicts if e['payload']['source_decision']==current_id and e['payload']['status']=='refuted']
    failures=[e for e in rows if e['kind']=='model_failure'] if current_id is None else []
    if conflicts:reason='independent_evidence_conflict'
    elif not facts:reason='missing_independent_evidence'
    elif len(facts)>3:reason='review_scope_exceeds_bounded_claim_capacity'
    elif audits or bad or (retrospective and retrospective['findings']):reason='independent_quality_failure'
    elif failures and all(e['payload'].get('repairable') or e['payload'].get('retryable_transport_failure') for e in failures):reason='model_decision_failure'
    else:reason='no_actionable_model_failure'
    identity=report.get('model_identity')
    if identity is None and decisions:identity=decisions[-1]['payload'].get('transport')
    if identity is None:identity=r['document']['configuration']['configuration'].get('model')
    return dict(run=run,target_sha256=target,rows=rows,report=report,current_id=current_id,
        model_identity=identity,reason=reason,eligible=reason in ('independent_quality_failure','model_decision_failure'),
        retrospective=retrospective,facts=facts,fact_count=len(facts),evidence_sha256=fingerprint(rows),source_config=r['config'],consumed=r['consumed'],
        task_contract=r['document']['configuration']['configuration'].get('task_contract'))


def model_key(identity):
    if not isinstance(identity,dict):return None
    if 'primary' in identity:return model_key(identity['primary'])
    origin=identity.get('origin')
    if origin:origin=origin.rstrip('/')
    return identity.get('provider'),origin,identity.get('model')


def candidates(policy,source):
    ranked=[];excluded=[]
    for profile in policy['profiles']:
        key=(profile['provider'],profile['base'],profile['model'])
        reason=None
        if key==model_key(source['model_identity']):reason='already_attempted_source_model'
        if profile['provider']=='chatgpt':
            c=policy['cloud_consent']
            if c is None or c['target_sha256']!=source['target_sha256'] or not c['allow_goal'] or not c['allow_excerpts']:
                reason='cloud_evidence_review_not_authorized'
            elif policy['cloud_auth_directory'] is None:reason='cloud_oauth_profile_not_configured'
        if reason:excluded.append(dict(profile=profile['id'],reason=reason));continue
        ranked.append(profile)
    # A priority is an operator preference, not an asserted quality benchmark.
    ranked.sort(key=lambda p:(p['provider']=='chatgpt',p['priority'],p['id']))
    return ranked[:max(0,policy['limits']['models']-1)],excluded


def make_adapter(profile,policy):
    if profile['provider']=='chatgpt':
        from rea_cloud_adapter import CloudConsent,ChatGPTModelAdapter
        from rea_chatgpt import ChatGPTStore
        # Never silently open/rotate the installed desktop application's auth.
        return ChatGPTModelAdapter(profile['model'],CloudConsent(**policy['cloud_consent']),
            store=ChatGPTStore(policy['cloud_auth_directory']),context=profile['context'],max_calls=4)
    return LocalModelAdapter(profile['provider'],profile['base'],profile['model'],context=profile['context'],output_tokens=1024,max_calls=4)


def prepare_local(adapter,profile,check):
    """Only installed models; NEVER unload, download, update, or start a server."""
    import inspect
    check()
    if profile['provider']=='antigravity':
        from rea_antigravity_adapter import _binding_check
        with _binding_check(check):
            res=adapter.prepare(check=check) if 'check' in inspect.signature(adapter.prepare).parameters else adapter.prepare()
        check()
        return res
    if profile['provider'] in ('chatgpt','gemini'):
        res=adapter.prepare(check=check) if 'check' in inspect.signature(adapter.prepare).parameters else adapter.prepare()
        check()
        return res
    if profile['provider']=='ollama':
        catalog=adapter.request('/api/tags',None,check)['models']
        match=[x for x in catalog if x.get('name')==profile['model'] or x.get('model')==profile['model']]
        if len(match)!=1:raise ValueError('Installed Ollama model not found; no download')
        running=adapter.request('/api/ps',None,check)['models']
        loaded=any(x.get('name')==profile['model'] or x.get('model')==profile['model'] for x in running)
        if any(x.get('name')!=profile['model'] and x.get('model')!=profile['model'] for x in running):
            raise ValueError('Other Ollama model active; implicit eviction is not authorized')
        if not loaded and not profile['allow_load']:raise ValueError('Model loading not authorized')
        if not loaded and get_platform().processes.available_memory()<profile['memory_mib']*1024**2:
            raise MemoryError('Insufficient RAM for declared load reservation')
        return dict(state='loaded' if loaded else 'installed_inference_may_load',digest=match[0].get('digest'),context_observed=False)
    catalog=adapter.request('/api/v1/models',None,check)['models']
    match=[x for x in catalog if x.get('key')==profile['model']]
    if len(match)!=1:raise ValueError('Installed LM Studio key not found; no download')
    entry=match[0];instances=entry['loaded_instances']
    if not instances:
        if not profile['allow_load']:raise ValueError('Model loading not authorized')
        need=max(profile['memory_mib']*1024**2,int(entry['size_bytes']*1.5))+1024**3
        if get_platform().processes.available_memory()<need:raise MemoryError('Insufficient RAM; other models will not be unloaded')
        others={i['id'] for m in catalog if m['key']!=profile['model'] for i in m['loaded_instances']}
        try:adapter.request('/api/v1/models/load',dict(model=profile['model'],context_length=profile['context']),check,120)
        except (OSError,TimeoutError) as exc:
            raise RecoveryRequired('Model load outcome unknown; inspect before retry, never unload another model') from exc
        after=adapter.request('/api/v1/models',None,check)['models']
        if not others<={i['id'] for m in after for i in m['loaded_instances']}:
            raise RecoveryRequired('Unrelated model instances changed during loading; no automatic restore/unload')
        entry=next(x for x in after if x['key']==profile['model'])
        instances=entry['loaded_instances']
    if len(instances)!=1 or instances[0]['id']!=profile['model']:
        raise ValueError('Ambiguous/runtime instance alias; configure canonical unique model key')
    observed=instances[0].get('config',{}).get('context_length',0)
    if observed<profile['context']:raise ValueError('Loaded context smaller than required; no reload')
    return dict(state='loaded',context_observed=observed,installed_size_bytes=entry.get('size_bytes'),
                model_key=entry['key'],quantization=entry.get('quantization'),weight_digest_verified=False)


def import_evidence(child,source):
    """Atomic remapping with exact origin/run/row hashes. No new native operation."""
    def work():
        mapping={};meta=child.master.record('router','evidence_reuse_manifest',dict(
            origin_run=source['run'],origin_target=source['target_sha256'],source_config=source['source_config'],
            source_evidence_sha256=source['evidence_sha256'],native_dispatches=0))
        # Import the causal DAG, including source assertions/header records.
        # Never invent a replacement citation when the original is unavailable.
        for row in source['rows']:
            payload=copy.deepcopy(row['payload'])
            if row['kind']=='claim_verdict':
                if payload['decoder']!=decoder_identity():raise RecoveryRequired('Imported decoder identity changed')
                payload['source_decision']=mapping[payload['source_decision']]
                payload['claim']['evidence_refs']=[mapping[i] for i in payload['claim']['evidence_refs']]
            elif row['kind']=='agent_decision':
                value=payload['decision'];value['evidence_refs']=[mapping[i] for i in value['evidence_refs']]
                for claim in value.get('claims',[]):claim['evidence_refs']=[mapping[i] for i in claim['evidence_refs']]
            elif row['kind']=='narrative_audit':
                payload['target_source']=mapping[payload['target_source']]
                for f in payload['findings']:f['proof_ids']=[mapping[i] for i in f.get('proof_ids',[]) if i in mapping]
            payload['import_origin']=dict(run=source['run'],evidence_id=row['id'],row_sha256=fingerprint(row))
            mapping[row['id']]=child.master.record('reused-'+row['agent'],row['kind'],payload,
                list(dict.fromkeys([meta,*[mapping[x] for x in row['parents']]])))
        refs=[mapping[f['proof_ids'][-1]] for f in source['facts']]
        return dict(manifest=meta,proof_refs=refs,current_ref=mapping.get(source['current_id']))
    return child.once('routing/evidence-import',work)


def inference_key(child_id,messages,schema):
    normalized=copy.deepcopy(messages)
    for message in normalized:
        try:message['content']=json.loads(message['content'])
        except (ValueError,TypeError):pass
    return fingerprint(dict(child=child_id,messages=normalized,schema=schema))


def register_routing_operations(registry,*,receipt_version=1):
    if receipt_version not in (1,2):raise ValueError('Unknown receipt version')
    if receipt_version==2:
        from rea_inference_receipts import register
        register(registry,local_discovery)
    registry.register(Operation('routing.inference','1',object_schema(dict(request={'type':'string','minLength':64,'maxLength':64},
        profile={'type':'string','maxLength':256})),None,effect='compute',discover=local_discovery,
        recover=None,verification='Persistent shared reservation; uncertain remote inference requires review, never blind retry'))
    registry.register(Operation('routing.seal','1',object_schema({}),None,discover=local_discovery))
    registry.register(Operation('routing.prepare','1',object_schema(dict(profile={'type':'string','maxLength':256})),
        None,effect='temporary',discover=local_discovery,recover=None,
        verification='Installed-model inspection/load only; unknown loading outcome requires reconciliation'))


def _publish_stop_evidence(ctx, kind, payload, parents=()):
    """Record terminal/unresolved provider stop evidence even after deadline/cancel."""
    try:
        return ctx.publish(kind, payload, parents)
    except Exception as pub_exc:
        from rea_orchestrator import AnalysisStopped
        if not isinstance(pub_exc, (AnalysisStopped, BudgetExhausted)):
            return None
        from rea_analysis import signature
        if signature(ctx.master.path) != ctx.master.before:
            return None
        try:
            return ctx.master.record(ctx.agent, kind, payload, parents)
        except Exception:
            return None


class MeteredAdapter:
    """One persistent campaign ledger around existing inference, including repairs/probes."""
    def __init__(self,adapter,parent,profile,child_id,policy,prepare,*,reserved=False):
        self.adapter,self.parent,self.profile,self.child_id,self.policy=adapter,parent,profile,child_id,policy
        self.prepare=prepare
        self.reserved=reserved
        for name in ('context','output_tokens','max_calls','request_timeout','model'):
            setattr(self,name,getattr(adapter,name))
    @property
    def identity(self):return self.adapter.identity
    @property
    def calls(self):return self.adapter.calls

    def request_reservation(self, messages, schema):
        if not self.reserved or not getattr(self.parent, 'model_request_budget', None):
            return None
        from rea_request_budget import plan
        reservation = plan(self.adapter, messages, schema, self.profile['id'])
        amounts = dict(attempts=1, **self.request_charges(reservation))
        self.parent.journal.check_request_budget(self.parent.run_id, amounts, reservation)
        return reservation

    def request_charges(self, reservation):
        return dict(model_calls=1, tokens=reservation['tokens'],
                    cost_micros=self.profile['cost_per_call_micros'])

    def dispatch(self, messages, schema, *, check, timeout, reservation, task_key):
        if reservation is None:
            if self.reserved and getattr(self.parent, 'model_request_budget', None):
                raise RecoveryRequired('Fenced request reservation missing; dispatch refused')
            return self.adapter.complete(messages, schema, check=check, timeout=timeout)
        from rea_request_budget import reservation_scope
        options = {}
        if reservation['provider'] == 'ollama' and reservation['basis'] == 'serialized_utf8_upper_estimate':
            def admit_retry():
                retry = dict(reservation, transport_attempt=2)
                self.parent.once('request-budget-retry/' + task_key, lambda: retry,
                                 charges=self.request_charges(reservation), request_budget=retry)
            options['retry_admit'] = admit_retry
        with reservation_scope(reservation):
            return self.adapter.complete(messages, schema, check=check, timeout=timeout, **options)

    def inspect_dispatch_state(self,messages,schema,*,admission_identity=None,fence=None):
        """Read-only inspection of the durable ledger state for this exact logical inference."""
        from rea_inference_receipts import enabled,binding_for
        if enabled(self.adapter):
            binding=binding_for(self,messages,schema,admission_identity)
            request=binding['request']
            task_key='routing-v2/'+request
            version=2
        else:
            if admission_identity is not None:raise ValueError('Version2 receipt required')
            request=inference_key(self.child_id,messages,schema)
            task_key='routing-call/'+request
            version=1
        task=self.parent.journal.tasks(self.parent.run_id).get(task_key)
        task_state=task.get('state') if isinstance(task,dict) else None
        task_attempts=task.get('attempts',0) if isinstance(task,dict) else 0
        superseded=bool(self.parent.journal.superseded_pre_dispatch_info(self.parent.run_id,task_key) is not None)
        if not superseded and task_state=='completed':
            try:
                rcpt=self.parent.journal.receipt(self.parent.run_id,task_key)
                if isinstance(rcpt,dict) and rcpt.get('superseded_pre_dispatch') is True:
                    superseded=True
            except RecoveryRequired:
                pass
        completed=bool(task_state=='completed' and not superseded)
        unstarted=bool(not superseded and (task is None or (task_state=='waiting' and not task_attempts and task.get('receipt') is None)))
        any_dispatched_or_ambiguous=bool(task is not None and not completed and not unstarted and not superseded)
        events=self.parent.journal.task_events(self.parent.run_id,task_key)
        lifecycle=[
            (seq,ev,pl) for seq,ev,pl in events
            if ev not in ('scheduled','resource_discovered','reconciliation')
        ]
        latest_abort=lifecycle[-1] if (lifecycle and lifecycle[-1][1] in ('pre_dispatch_aborted','pre_claim_aborted')) else None
        abort_fence=latest_abort[2].get('fence') if latest_abort is not None else None
        abort_seq=latest_abort[0] if latest_abort is not None else None
        has_abort=bool(
            latest_abort is not None
            and unstarted
            and (fence is None or abort_fence==fence)
        )
        return dict(
            version=version,
            task_key=task_key,
            request=request,
            task_keys=[task_key],
            task_state=task_state,
            task_attempts=task_attempts,
            completed=completed,
            superseded=superseded,
            unstarted=unstarted,
            any_dispatched_or_ambiguous=any_dispatched_or_ambiguous,
            has_pre_dispatch_abort_event=has_abort,
            abort_fence=abort_fence,
            abort_seq=abort_seq,
        )

    def _is_non_superseded_completed(self,key):
        if self.parent.journal.superseded_pre_dispatch_info(self.parent.run_id,key) is not None:
            return False
        rcpt=self.parent.journal.receipt(self.parent.run_id,key)
        if isinstance(rcpt,dict) and rcpt.get('superseded_pre_dispatch') is True:
            return False
        return True

    def has_response(self,messages,schema,*,admission_identity=None):
        from rea_inference_receipts import enabled,binding_for,OP
        if enabled(self.adapter):
            binding=binding_for(self,messages,schema,admission_identity)
            key='routing-v2/'+binding['request']
            state=self.parent.journal.tasks(self.parent.run_id).get(key,{}).get('state')
            if state not in (None,'waiting','completed'):
                def no_dispatch(ctx,params):raise RecoveryRequired('No redispatch allowed')
                self.parent.execute(key,Invocation(OP,binding),handler=no_dispatch)
                state=self.parent.journal.tasks(self.parent.run_id)[key]['state']
            return state=='completed' and self._is_non_superseded_completed(key)
        if admission_identity is not None:raise ValueError('Version2 receipt required')
        request=inference_key(self.child_id,messages,schema)
        key='routing-call/'+request
        state=self.parent.journal.tasks(self.parent.run_id).get(key,{}).get('state')
        if state not in (None,'waiting','completed'):
            # Let the existing coordinator reconcile/mark approval_required before
            # the parent decision reserves another inference. Never dispatch here.
            invocation=Invocation('routing.inference',dict(request=request,profile=self.profile['id']))
            def no_dispatch(ctx,params):
                raise RecoveryRequired('Persisted inference requires reconciliation; no new request')
            self.parent.execute(key,invocation,handler=no_dispatch)
            state=self.parent.journal.tasks(self.parent.run_id)[key]['state']
        return state=='completed' and self._is_non_superseded_completed(key)
    def complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=None,admission=None,admission_identity=None):
        try:
            return self._complete(messages,schema,tools=tools,check=check,timeout=timeout,
                                  admission=admission,admission_identity=admission_identity)
        except BudgetExhausted as exc:
            if exc.budget is not None:
                self.parent.master.record('coordinator','model_budget_blocked',exc.budget)
            raise

    def _complete(self,messages,schema=None,*,tools=None,check=lambda:None,timeout=None,admission=None,admission_identity=None):
        from rea_inference_receipts import enabled,complete
        if enabled(self.adapter):
            if tools:raise RecoveryRequired('No native tools allowed')
            return complete(self,messages,schema,check,timeout,admission,admission_identity)
        if admission is not None or admission_identity is not None:raise ValueError('Version2 receipt required for atomic admission')
        if tools:raise RecoveryRequired('Quality review never dispatches native tools')
        # Checkpoint JSON uses canonical object order. Hash JSON content as a
        # value, not an order-sensitive serialized string, across worker restarts.
        p=self.parent;request=inference_key(self.child_id,messages,schema)
        task_key='routing-call/'+request
        existing=p.journal.tasks(p.run_id).get(task_key)
        if p.journal.superseded_pre_dispatch_info(p.run_id,task_key) is not None:
            raise RecoveryRequired('Superseded pre-dispatch inference task is terminal and cannot be re-executed: '+task_key)
        prepared_outside=False
        prep_error=None
        reservation=None
        if existing is None or (existing.get('state')=='waiting' and not existing.get('attempts')):
            def pre_guard():p.master.check();check()
            # Run read-only model preparation BEFORE claiming routing.inference so a
            # pre-dispatch cancel/deadline during catalog check never creates a false
            # failed/unknown durable inference attempt.
            try:
                pre_guard()
                reservation=self.request_reservation(messages,schema)
                self.prepare(self.adapter,dict(self.profile,allow_load=False),pre_guard)
                pre_guard()
                prepared_outside=True
            except (AnalysisStopped,BudgetExhausted,SafePauseReached) as stop_exc:
                if p.fence is not None:
                    p.journal.record_pre_dispatch_abort(
                        p.run_id, task_key, p.owner, p.fence,
                        stage='routing_v1_pre_claim_prepare', cause=stop_exc,
                    )
                raise
            except RecoveryRequired:
                raise
            except (OSError,MemoryError,ValueError) as exc:
                # Capture pre-dispatch prepare error (including InferenceNotSent, which
                # subclasses OSError) so p.execute records the deterministic receipt ONCE
                # without re-running self.prepare().
                pre_guard()
                prep_error=exc
                prepared_outside=True
        invocation=Invocation('routing.inference',dict(request=request,profile=self.profile['id']))
        def execute(ctx,params):
            from rea_inference import InferenceUnresolved,InferenceNotSent,PreDispatchAborted
            def guard():p.master.check();check()
            dispatch_entered=False
            has_seq=isinstance(getattr(self.adapter,'_dispatch_seq',None),int)
            seq_before=getattr(self.adapter,'_dispatch_seq',None) if has_seq else None
            def _is_proven_pre_dispatch(exc):
                if not isinstance(exc,(AnalysisStopped,BudgetExhausted,SafePauseReached)):
                    return False
                if getattr(self.adapter,'unresolved',None) is not None:
                    return False
                if not dispatch_entered:
                    return True
                return bool(has_seq and getattr(self.adapter,'_dispatch_seq',None)==seq_before)
            # Reserve the retry worst case up front: the Ollama adapter may retry
            # one dropped connection. No budget reset by switching child/model.
            try:
                guard()
                if prep_error is not None:
                    raise prep_error
                # Fresh resource discovery for NEW requests only. A completed
                # response can be replayed without contacting a remote service.
                if not prepared_outside:
                    self.prepare(self.adapter,dict(self.profile,allow_load=False),guard)
                    guard()
                observer=getattr(self.adapter,'observing',None)
                def _observe_provider(event):
                    if isinstance(event,dict) and event.get('phase') in ('mcp_dispatch_unresolved','mcp_dispatch_rejected'):
                        _publish_stop_evidence(ctx,'model_provider_event',event)
                    else:
                        ctx.publish('model_provider_event',event)
                dispatch_entered=True
                with observer(_observe_provider) if observer else nullcontext():
                    response=self.dispatch(messages,schema,check=guard,reservation=reservation,task_key=task_key,
                        timeout=min(timeout or self.request_timeout,max(.01,p.master.deadline-time.monotonic())))
                if response['model']!=self.model or response['transport']!=self.identity:
                    raise RecoveryRequired('Actual response model identity mismatch')
                result=dict(ok=True,response=response)
            except (AnalysisStopped,BudgetExhausted,SafePauseReached) as stop_exc:
                if _is_proven_pre_dispatch(stop_exc):
                    raise PreDispatchAborted(stop_exc,stage='routing_v1_pre_dispatch') from stop_exc
                if isinstance(stop_exc,RecoveryRequired):
                    _publish_stop_evidence(ctx,'model_provider_stop',dict(
                        reason=type(stop_exc).__name__,
                        provenance=getattr(stop_exc,'provenance',{}),
                        **(dict(detail=str(stop_exc)[:240]) if isinstance(stop_exc,BudgetExhausted) else {}),
                    ))
                raise
            except ModelOutputError as exc:
                result=dict(ok=False,error=str(exc),response=exc.response,kind='format')
            except RecoveryRequired as exc:
                _publish_stop_evidence(ctx,'model_provider_stop',dict(reason=type(exc).__name__,provenance=getattr(exc,'provenance',{})))
                raise
            except (OSError,MemoryError) as exc:
                if not isinstance(exc,InferenceNotSent):
                    _publish_stop_evidence(ctx,'model_provider_stop',dict(reason='unresolved',error_type=type(exc).__name__))
                    raise InferenceUnresolved('Inference transport outcome unknown; candidate switch refused') from exc
                # The trusted transport explicitly proved no remote dispatch.
                guard();result=dict(ok=False,error=type(exc).__name__,kind='transport',request_not_sent=True)
            except ValueError as exc:
                guard();result=dict(ok=False,error=type(exc).__name__,kind='transport')
            ctx.publish('routing_inference_receipt',dict(request=request,profile=self.profile['id'],
                child_run=self.child_id,result=result,model=self.identity))
            return result
        factor=2 if self.profile['provider']=='ollama' else 1
        charges={} if self.reserved else dict(
            model_calls=factor,tokens=factor*(self.context+self.output_tokens),
            cost_micros=self.profile['cost_per_call_micros'])
        if reservation is not None:
            charges=self.request_charges(reservation)
        saved=p.execute(task_key,invocation,handler=execute,charges=charges,
                        **({'request_budget': reservation} if reservation is not None else {}))
        if not isinstance(saved,dict):
            raise RecoveryRequired('Malformed durable inference receipt')
        if saved.get('ok') is True:
            if 'response' not in saved:
                raise RecoveryRequired('Malformed durable inference receipt: missing response')
            return saved['response']
        if saved.get('superseded_pre_dispatch') is True:
            raise RecoveryRequired('Superseded pre-dispatch inference receipt is terminal and not a model response')
        if saved.get('kind')=='format':
            raise ModelOutputError(saved.get('error','Model output format error'),saved.get('response'))
        # Only the durable receipt's attested pre-dispatch failure permits a fallback.
        # Generic socket errors can occur after the request was transmitted.
        from rea_inference import InferenceNotSent,InferenceUnresolved
        if saved.get('request_not_sent') is True:
            raise InferenceNotSent('Durable receipt attests that inference was not dispatched')
        raise InferenceUnresolved('Recorded provider failure; dispatch outcome not attested')


def route(target,store,source_store,source_run,policy,*,resume=None,adapter_factory=make_adapter,prepare=prepare_local):
    """A versioned review workflow, built only from existing durable primitives."""
    policy=policy_document(policy)
    target=Path(target).resolve(strict=True);sha=digest_file(target)
    source=source_snapshot(source_store,source_run,sha)
    registry=OperationRegistry()
    register_routing_operations(registry)
    p=RunCoordinator(target,store,registry,local_authority(registry),run_id=resume,
        configuration=dict(workflow=SCHEMA,policy=policy,source_run=source_run,source_evidence_sha256=source['evidence_sha256'],
            **(dict(task_contract=source['task_contract']) if source['task_contract'] else {})),
        window_seconds=policy['limits']['seconds'],wall_seconds=policy['limits']['seconds'],
        budgets=dict({k:v for k,v in policy['limits'].items() if k in ('model_calls','tokens','cost_micros')},
                     active_ms=max(3600000,4*policy['limits']['seconds']*1000)))
    try:
        done=p.journal.load_checkpoint(p.run_id,'routing/final')
        def seal(report):
            p.execute('routing/seal',Invocation('routing.seal'),handler=lambda ctx,params:dict(final_sha256=fingerprint(report)))
            p.close(completed=True)
            return report
        if done:return seal(done['result'])
        p.once('routing/source-cost',lambda:dict(source_run=source_run,accounting='Original run reservations, plus all new attempts'),
            charges={k:source['consumed'][k] for k in ('model_calls','tokens','cost_micros')})
        p.once('routing/source-review',lambda:p.master.record('router','source_quality_review',dict(
            origin_run=source_run,origin_evidence_sha256=source['evidence_sha256'],
            current_origin_decision=source['current_id'],retrospective=source['retrospective'],reason=source['reason'])))
        selected,excluded=candidates(policy,source)
        admission=p.once('routing/admission',lambda:dict(eligible=source['eligible'],reason=source['reason'],
            selected=selected,excluded=excluded,quality='Operator preference + live readiness, not an unmeasured superiority claim'))
        attempts=[];reason=admission['reason'];final_narrative=source['report'].get('narrative');resolved=False
        if admission['eligible']:
            for profile in admission['selected']:
                prior=p.journal.load_checkpoint(p.run_id,'routing/result/'+profile['id'])
                if prior:
                    result=prior['result'];attempts.append(result)
                    if result.get('scoped_quality_pass'):resolved=True;final_narrative=result['narrative'];break
                    continue
                p.master.check()
                assigned=p.once('routing/assignment/'+profile['id'],lambda:dict(child_run=uuid.uuid4().hex,
                    profile=profile,source_run=source_run,model_identity_immutable=True))
                adapter=adapter_factory(profile,policy)
                model=MeteredAdapter(adapter,p,profile,assigned['child_run'],policy,prepare)
                child_registry=registry_for(model=model)
                exists=p.journal.db.execute('SELECT 1 FROM durable_runs WHERE id=?',(assigned['child_run'],)).fetchone()
                child=RunCoordinator(target,store,child_registry,local_authority(child_registry),
                    run_id=assigned['child_run'] if exists else None,new_run_id=None if exists else assigned['child_run'],
                    configuration=dict(configuration_for(model=model,goal='Review existing static evidence',task_contract=source['task_contract']),
                        workflow=SCHEMA,source_evidence_sha256=source['evidence_sha256'],parent_run=p.run_id),
                    window_seconds=max(1,min(policy['limits']['seconds'],int(p.master.deadline-time.monotonic()))),
                    budgets=dict(model_calls=4,tokens=262144,active_ms=4*policy['limits']['seconds']*1000))
                completed=False
                try:
                    child_done=child.journal.load_checkpoint(child.run_id,'routing/review-final')
                    if child_done:result=child_done['result'];completed=True
                    else:
                        storage=get_platform().storage;root=storage.private_directory(policy['resource_directory'])
                        lock=root/('model-origin-'+fingerprint(profile['base'] or 'existing-chatgpt-oauth')+'.lock')
                        with storage.lock(lock,blocking=False):
                            def inspected(ctx,params):
                                try:return prepare(adapter,profile,p.master.check)
                                except (OSError,ValueError,MemoryError) as exc:
                                    return dict(unavailable=type(exc).__name__+': '+str(exc)[:180])
                            readiness=p.execute('routing/prepare/'+profile['id'],Invocation('routing.prepare',dict(profile=profile['id'])),
                                handler=inspected)
                            if 'unavailable' in readiness:raise ValueError(readiness['unavailable'])
                            child.once('routing/readiness',lambda:child.master.record('router','model_readiness',dict(
                                profile=profile,observation=readiness,quality_superiority_proven=False)))
                            seed=import_evidence(child,source)
                            # Capability test is itself an accounted durable inference.
                            probe_messages=[{'role':'system','content':'Return JSON with ready=true. No tools.'},
                                {'role':'user','content':json.dumps(dict(target_sha256=sha,goal='Structured output readiness',
                                    role='critic',instruction='Return ready=true.',evidence=[],already_attempted=[]))}]
                            probe=model.complete(probe_messages,PROBE,check=child.master.check)
                            if probe['value']!={'ready':True}:raise ValueError('Structured-output readiness rejected')
                            child.once('routing/probe',lambda:child.master.record('router','model_capability_observation',dict(
                                schema_valid=True,structured_output_observed=True,context_configured=adapter.context,
                                context_limit_verified=False,tool_calling_tested=False,model=adapter.identity)))
                            loop=LlmAnalysis(child.master,model,None,'Review existing static evidence')
                            # Imported completed verdicts are receipts from the source,
                            # not work to repeat. New model claims still get fresh byte
                            # validation through the existing core.claim_verify operation.
                            for e in store.read(child.run_id,sha,'claim_verdict'):
                                if 'import_origin' in e['payload']:
                                    loop.checked_claims.add(f"claim/{e['payload']['source_decision']}/{e['payload']['claim_index']}")
                            required=tuple(seed['proof_refs'])
                            value,ident=loop.decide('critic',
                                'Independently review the prior model explanation using claim_verdict and narrative_audit. '
                                'Correct refuted arithmetic and unsupported tool blame. Return no actions. '
                                'State at least one typed function_return claim for an already independently verified input, '
                                'using its observed_return and ABI. Cite the supplied proof; do not claim whole-program equivalence.',
                                allowed_actions=[],required_refs=required)
                            if value is None:
                                failures=[e for e in child.master.store.read(child.run_id,sha,'model_failure') if 'import_origin' not in e['payload']]
                                if any(not f['payload'].get('repairable') and not f['payload'].get('retryable_transport_failure') for f in failures):
                                    raise RecoveryRequired('Non-repairable decision rejection; model switching cannot bypass safety')
                            validation=claims(loop);narrative=build(loop,ident)
                            current=[v for v in validation['verdicts'] if v['source_decision']==ident]
                            scopes={(f['abi'],f['entry_address'],tuple(f['arguments'])) for f in source['facts']}
                            observed={(e['payload']['claim']['abi'],e['payload'].get('function',{}).get('entry_address'),
                                tuple(e['payload']['claim']['arguments'])) for e in store.read(child.run_id,sha,'claim_verdict')
                                if e['payload']['source_decision']==ident and e['payload']['status']=='verified'}
                            passed=bool(value and current and all(v['status']=='verified' for v in current)
                                and scopes<=observed and not narrative['escalation']['needed'] and not narrative['verifier_conflicts'])
                            result=dict(profile=profile['id'],model_identity=adapter.identity,child_run=child.run_id,
                                scoped_quality_pass=passed,raw_model=value,claim_validation=validation,narrative=narrative,
                                status='partial',goal_verified=False,native_dispatches=0,decision_ref=ident)
                            child.once('routing/review-final',lambda:dict(result,receipt=child.master.record(
                                'router','quality_review_finished',result,[narrative['evidence_ref']])))
                            completed=True
                except (BudgetExhausted,AnalysisStopped):raise
                except RecoveryRequired:raise  # Identity/authority/unknown outcome cannot escalate away.
                except (OSError,ValueError,MemoryError) as exc:
                    result=dict(profile=profile['id'],child_run=child.run_id,scoped_quality_pass=False,
                        state='unavailable',reason=type(exc).__name__+': '+str(exc)[:180],native_dispatches=0)
                    completed=True
                finally:child.close(completed=completed)
                result=p.once('routing/result/'+profile['id'],lambda:dict(result,evidence_ref=p.master.record(
                    'router','model_transition_result',result)))
                attempts.append(result)
                if result.get('scoped_quality_pass'):resolved=True;final_narrative=result['narrative'];break
            reason='scoped_quality_pass' if resolved else 'no_suitable_model_or_budgeted_attempts_exhausted'
        report=dict(schema=SCHEMA,run_id=p.run_id,source_run=source_run,target_sha256=sha,status='partial',
            goal_verified=False,quality_resolved=resolved,reason=reason,attempts=attempts,narrative=final_narrative,
            admission=admission,budget=p.journal.run(p.run_id)['consumed'],
            limitations=['Scoped claims and conservative prose diagnostics only; raw free text never certified.',
                'No native reanalysis. No model download/unload. Configured priority is not a quality benchmark.',
                'Cloud cost reservations are operator estimates, not a provider-enforced billing cap.'])
        def finish():
            p.master.record('router','model_routing_finished',report)
            return report
        report=p.once('routing/final',finish)
        return seal(report)
    except (RecoveryRequired,AnalysisStopped) as exc:
        exc.routing_run_id=p.run_id
        try:
            p.once('routing/stop/'+fingerprint(dict(type=type(exc).__name__,reason=str(exc))),lambda:p.master.record(
                'router','model_routing_stopped',dict(error_type=type(exc).__name__,reason=str(exc),goal_verified=False)))
        except RecoveryRequired:pass  # A fenced-out worker may not append even a stop record.
        raise
    finally:p.close()


def route_report(*args,**kwargs):
    """UI/CLI keep the completed source report visible on a safe routing stop."""
    try:return route(*args,**kwargs)
    except (RecoveryRequired,AnalysisStopped) as exc:
        return dict(schema=SCHEMA,run_id=getattr(exc,'routing_run_id',None),status='paused',
            quality_resolved=False,goal_verified=False,error_type=type(exc).__name__,reason=str(exc),
            recovery='Inspect persistent task receipts; never change pinned target/model/policy to bypass this stop.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target',type=Path);parser.add_argument('--state',type=Path,required=True)
    parser.add_argument('--source-state',type=Path,required=True);parser.add_argument('--source-run',required=True)
    parser.add_argument('--policy',type=Path,required=True);parser.add_argument('--resume')
    args=parser.parse_args()
    if args.target.resolve() in (args.state.resolve(),args.source_state.resolve()):raise ValueError('Target/state collision')
    store=EvidenceStore(args.state);source=EvidenceStore(args.source_state)
    try:
        result=route_report(args.target,store,source,args.source_run,json.loads(args.policy.read_text()),resume=args.resume)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    finally:source.close();store.close()


if __name__=='__main__':main()
