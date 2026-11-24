"""Opt-in v2 outcomes on the existing coordinator. No inference retry/migration.

A completed OPERATION receipt settles accounting; it does not certify a decision.
Terminal and outcome witnesses are atomic local checkpoints, never network I/O.
"""
import time
from rea_inference import InferenceUnresolved,InferenceNotSent,ProviderRejected,PreDispatchAborted
from rea_orchestrator import AnalysisStopped
from rea_task_store import RecoveryRequired,BudgetExhausted,SafePauseReached,TaskStore
from rea_operations import Operation,Invocation,fingerprint
from rea_model_adapter import object_schema
from rea_task_contract import ContractViolation

SCHEMA='rea.inference-outcome/2'
OP='routing.inference.v2'


class NegativeInference(RecoveryRequired):
    """Known non-accepted decision. Not repairable and never a fallback signal."""
    def __init__(self,reason,response=None):
        super().__init__(reason);self.response=response or {};self.provenance=self.response.get('provenance',{})


def enabled(adapter):return adapter.identity.get('receipt_schema')==SCHEMA


def negative_tasks(journal,run):
    tasks=journal.tasks(run)
    for key,t in tasks.items():
        if t['state']=='completed' and t['spec'].get('invocation',{}).get('operation')==OP:
            rcpt=journal.receipt(run,key)
            if not rcpt.get('ok'):
                if (t['attempts']==0
                        and rcpt.get('superseded_pre_dispatch') is True
                        and rcpt.get('request_not_sent') is True):
                    continue
                return True
    return False


def usage_summary(journal,run):
    """Read-only accounting per unique request, never sum duplicated receipts.

    Reservation counters are intentionally unchanged and remain conservative.
    Unknown calls are reported as unknown, not zero-cost successful generations.
    """
    totals=dict(input_tokens=0,output_tokens=0,total_tokens=0,reasoning_tokens=0)
    verified=[];unknown=[];not_sent=[];rejected=[];seen={};measurements=[];reasoning_complete=True
    for key,task in journal.tasks(run).items():
        inv=task['spec'].get('invocation',{})
        if inv.get('operation')!=OP:continue
        binding=inv['parameters'];request=binding['request']
        if request in seen:
            if seen[request]!=binding:raise RecoveryRequired('Conflicting inference accounting identity')
            continue
        seen[request]=binding
        saved=journal.load_checkpoint(run,'inference-v2/'+request+'/terminal')
        if saved:
            saved=saved['result']
            if saved['binding']!=binding:raise RecoveryRequired('Usage witness identity mismatch')
            usage=saved['terminal']['usage'];verified.append(request)
            for name in ('input_tokens','output_tokens','total_tokens'):totals[name]+=usage[name]
            # Only newly versioned transport measurements distinguish unknown /
            # approximate reasoning. Legacy receipts retain their exact meaning.
            from rea_usage_measurement import reasoning_measurement
            exact,measurement=reasoning_measurement(saved['terminal'])
            if exact is None:reasoning_complete=False
            else:totals['reasoning_tokens']+=exact
            if measurement is not None:measurements.append(dict(request=request,measurement=measurement))
        elif task['state']=='completed':
            status=journal.receipt(run,key).get('status')
            if status=='not_sent':not_sent.append(request)
            elif status=='provider_rejected':rejected.append(request)
            elif task['attempts']:unknown.append(request)
        elif task['attempts']:unknown.append(request)
    if not reasoning_complete:totals['reasoning_tokens']=None
    return dict(schema=SCHEMA,verified_terminal_count=len(verified),verified_requests=verified,
        actual_usage=totals,not_sent=not_sent,unknown=unknown,reservations=journal.run(run)['consumed'],
        **(dict(provider_rejected=rejected) if rejected else {}),
        **(dict(usage_measurement_schema='rea.usage-measurement/1',measurements=measurements) if measurements else {}))


def binding_for(meter,messages,schema,admission_identity=None):
    from rea_quality_routing import inference_key
    aid=fingerprint(admission_identity or dict(scope='schema_only'))
    request=inference_key(meter.child_id+'/receipt-v2/'+fingerprint(dict(model=meter.identity,admission=aid)),messages,schema)
    return dict(request=request,profile=meter.profile['id'],model_identity=fingerprint(meter.identity),admission=aid)


def recover(master,invocation,row):
    j=TaskStore(master.store);p=invocation.parameters;prefix='inference-v2/'+p['request']
    for name in ('outcome','terminal'):
        saved=j.load_checkpoint(master.run_id,prefix+'/'+name)
        if saved is None:continue
        saved=saved['result']
        if saved['binding']!=p:raise RecoveryRequired('Inference witness binding mismatch')
        if name=='outcome':result=saved['outcome']
        else:
            result=dict(schema=SCHEMA,ok=False,status='terminal_not_accepted',kind='negative',
                error='interrupted_before_decision_acceptance',terminal=saved['terminal'],decision_accepted=False)
        refs=[saved['evidence_ref']]
        phased=j.load_checkpoint(master.run_id,prefix+'/assurance/pre_dispatch')
        if phased is not None:
            # /3 needs the causal chain for its post-terminal inspection. Legacy
            # /1-/2 recovery/receipts retain their original shape and semantics.
            if phased['result']['binding']!=p:raise RecoveryRequired('Recovery assurance binding changed')
            if name=='terminal':
                # Terminal alone is NEVER accepted. Persist a known rejection
                # through the same atomic checkpoint, not a second outcome log.
                coordinator=master.coordinator
                def write():
                    ident=master.record(row['id'],'inference_outcome_v2',dict(binding=p,outcome=result))
                    return dict(binding=p,evidence_ref=ident,outcome=result)
                coordinator.once(prefix+'/outcome',write)
            refs=[e['id'] for e in master.store.read(master.run_id,master.digest) if e['agent']==row['id']]
        return dict(state='complete',result=result,evidence_refs=refs,
            reason='Versioned local inference witness; no redispatch and no success inferred')
    return dict(state='wait',reason='No validated terminal witness; outcome unknown, never resend')


def register(registry,discovery):
    registry.register(Operation(OP,'2',object_schema(dict(request={'type':'string','pattern':'[a-f0-9]{64}'},
        profile={'type':'string','maxLength':256},model_identity={'type':'string','pattern':'[a-f0-9]{64}'},
        admission={'type':'string','pattern':'[a-f0-9]{64}'})),None,effect='compute',discover=discovery,recover=recover,
        max_attempts=1,verification='Validated terminal/outcome checkpoint only; unknown inference never retries'))


def complete(meter,messages,schema,check,timeout,admission,admission_identity):
    p=meter.parent;a=meter.adapter
    if admission is not None and not admission_identity:raise ValueError('Pinned pure admission identity required')
    if admission is None and admission_identity is not None:raise ValueError('Admission callback missing')
    binding=binding_for(meter,messages,schema,admission_identity);request=binding['request']
    task_key='routing-v2/'+request
    if p.journal.superseded_pre_dispatch_info(p.run_id,task_key) is not None:
        raise RecoveryRequired('Superseded pre-dispatch v2 inference task is terminal and cannot be re-executed: '+task_key)
    invocation=Invocation(OP,binding);prefix='inference-v2/'+request
    phased=getattr(meter,'assurance_models',None) is not None
    existing_v2=p.journal.tasks(p.run_id).get(task_key)
    prepared_outside=False
    prep_error=None
    if existing_v2 is None or (existing_v2.get('state')=='waiting' and not existing_v2.get('attempts')):
        def pre_guard():p.master.check();check()
        # Run read-only preparation BEFORE claiming routing.inference.v2 so a
        # pre-dispatch cancel/deadline during catalog check never leaves a false
        # failed/unknown/approval_required lock on resume.
        try:
            pre_guard()
            meter.prepare(a,dict(meter.profile,allow_load=False),pre_guard)
            pre_guard()
            prepared_outside=True
        except (AnalysisStopped,BudgetExhausted,SafePauseReached) as stop_exc:
            if p.fence is not None:
                p.journal.record_pre_dispatch_abort(
                    p.run_id, task_key, p.owner, p.fence,
                    stage='routing_v2_pre_claim_prepare', cause=stop_exc,
                )
            raise
        except InferenceNotSent as exc:
            pre_guard()
            prep_error=exc
            prepared_outside=True
        except ProviderRejected as exc:
            if a.identity.get('definite_provider_rejection_receipt'):
                pre_guard()
                prep_error=exc
                prepared_outside=True
            else:
                raise
    def execute(ctx,params):
        def guard():p.master.check();check()
        def save(name,payload):
            def write():
                kind='inference_assurance_phase_v3' if name.startswith('assurance/') else 'inference_'+name+'_v2'
                ident=ctx.publish(kind,dict(binding=binding,**payload))
                return dict(binding=binding,evidence_ref=ident,**payload)
            return p.once(prefix+'/'+name,write)
        def phase_save(name,payload):
            return save('assurance/'+name,dict(schema='rea.assurance-phase/3',validated_at_ns=time.time_ns(),**payload))
        pre=None;handoff=None
        dispatch_entered=False
        has_seq=isinstance(getattr(a,'_dispatch_seq',None),int)
        seq_before=getattr(a,'_dispatch_seq',None) if has_seq else None
        def _is_proven_pre_dispatch(exc):
            if not isinstance(exc,(AnalysisStopped,BudgetExhausted,SafePauseReached)):
                return False
            if handoff is not None or getattr(a,'unresolved',None) is not None:
                return False
            if not dispatch_entered:
                return True
            return bool(has_seq and getattr(a,'_dispatch_seq',None)==seq_before)
        def observed(event):
            nonlocal handoff
            if isinstance(event,dict) and event.get('phase') in ('mcp_dispatch_unresolved','mcp_dispatch_rejected'):
                from rea_quality_routing import _publish_stop_evidence
                _publish_stop_evidence(ctx,'model_provider_event',event)
                return
            guard()
            if event.get('phase')=='terminal_verified':
                if phased:
                    from rea_model_capabilities import terminal_assurance
                    terminal_assurance(event,pre,handoff)
                terminal=event['terminal_receipt']
                if terminal['model']!=meter.model or terminal['schema']!=SCHEMA:raise RecoveryRequired('Wrong terminal identity')
                save('terminal',dict(terminal=terminal))
            else:
                if phased and event.get('phase')=='sdk_submission_committed':
                    from rea_model_capabilities import handoff_assurance
                    handoff=handoff_assurance(event,pre,phase_save)
                ctx.publish('model_provider_event',event)
        try:
            guard()
            if phased:
                from rea_model_capabilities import pre_dispatch_assurance
                pre=pre_dispatch_assurance(meter,messages,schema,binding,phase_save)
            if prep_error is not None:
                raise prep_error
            if not prepared_outside:
                guard();meter.prepare(a,dict(meter.profile,allow_load=False),guard)
            guard()
            dispatch_entered=True
            with a.observing(observed):
                response=a.complete(messages,schema,check=guard,timeout=min(timeout or meter.request_timeout,max(.01,p.master.deadline-time.monotonic())))
            if response['model']!=meter.model or response['transport']!=meter.identity:raise RecoveryRequired('Response identity mismatch')
            if admission:
                # Trusted, deterministic, local validation only; no external I/O.
                try:admission(response['value'])
                except (ValueError,ContractViolation) as exc:raise NegativeInference('admission_rejected: '+str(exc),response) from exc
            outcome=dict(schema=SCHEMA,ok=True,status='decision_accepted',decision_accepted=True,
                acceptance_scope='caller_admission' if admission else 'schema_only',response=response,
                terminal=response['provenance']['terminal_receipt'])
        except (AnalysisStopped,BudgetExhausted,SafePauseReached) as stop_exc:
            if _is_proven_pre_dispatch(stop_exc):
                raise PreDispatchAborted(stop_exc,stage='routing_v2_pre_dispatch') from stop_exc
            raise
        except NegativeInference as exc:
            witness=p.journal.load_checkpoint(p.run_id,prefix+'/terminal')
            if witness is None:raise InferenceUnresolved('Negative result lacks validated terminal witness') from exc
            outcome=dict(schema=SCHEMA,ok=False,status='terminal_rejected',kind='negative',decision_accepted=False,
                error=str(exc),response=exc.response,terminal=witness['result']['terminal'])
        except InferenceNotSent as exc:
            outcome=dict(schema=SCHEMA,ok=False,status='not_sent',kind='not_sent',decision_accepted=False,error=str(exc),terminal=None)
        except ProviderRejected as exc:
            if not a.identity.get('definite_provider_rejection_receipt'):raise
            provenance=exc.provenance
            status=provenance.get('http_status')
            if (not (provenance.get('phase')=='rejected' and type(status) is int and 400<=status<500)
                    and not (provenance.get('phase')=='terminal_failure'
                        and provenance.get('terminal_event') in ('response.failed','response.incomplete'))):
                raise InferenceUnresolved('Provider rejection lacks a definite terminal witness',provenance) from exc
            outcome=dict(schema=SCHEMA,ok=False,status='provider_rejected',kind='negative',
                         decision_accepted=False,error=str(exc),terminal=None,provenance=provenance)
        save('outcome',dict(outcome=outcome))
        return outcome
    charges={} if meter.reserved else dict(model_calls=1,tokens=meter.context+meter.output_tokens,cost_micros=meter.profile['cost_per_call_micros'])
    saved=p.execute(task_key,invocation,handler=execute,charges=charges)
    if not isinstance(saved,dict) or saved.get('schema')!=SCHEMA:raise RecoveryRequired('Unexpected inference receipt version')
    if saved.get('superseded_pre_dispatch') is True:
        raise RecoveryRequired('Superseded pre-dispatch v2 inference receipt is terminal and not a model response')
    if phased:
        from rea_model_capabilities import post_terminal_assurance
        post_terminal_assurance(meter,binding,saved)
    if saved.get('ok') is True:
        if 'response' not in saved:
            raise RecoveryRequired('Malformed v2 inference receipt: missing response')
        return saved['response']
    raise NegativeInference(saved.get('error','negative_inference'),dict(outcome=saved,provenance=dict(terminal_receipt=saved.get('terminal'))))
