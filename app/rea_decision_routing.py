"""Pre-dispatch Planning/Analysis model handoff on existing durable primitives.

Children produce decisions only. The original run remains the sole native owner.
No repair reset, authority expansion, generated code, download or new scheduler.
"""
import copy
import json
import time
import uuid

from rea_decision_repair import validate_decision,constrain_citations
from rea_lab_platform import get_platform
from rea_model_adapter import validate
from rea_operations import Invocation,fingerprint
from rea_quality_routing import (policy_document,SCHEMA as REVIEW_SCHEMA,TASK,model_key,
    candidates,make_adapter,prepare_local,MeteredAdapter,PROBE,register_routing_operations)
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired,BudgetExhausted

SCHEMA='rea.decision-routing/1'
ROLES={'planner':'planning','analyst':'analysis','critic':'critic'}


def decision_policy(document):
    p=copy.deepcopy(document)
    if p.get('schema')!=SCHEMA:raise ValueError('Invalid decision routing schema')
    tasks={}
    for profile in p.get('profiles',[]):
        role_tasks=profile.get('tasks')
        if (not isinstance(role_tasks,list) or not role_tasks or len(set(role_tasks))!=len(role_tasks)
                or not set(role_tasks)<={'planning','analysis','critic'} or profile.get('id')=='__primary__'):
            raise ValueError('Explicit planning/analysis/critic capabilities required')
        tasks[profile['id']]=role_tasks;profile['tasks']=[TASK]
    p['schema']=REVIEW_SCHEMA;p=policy_document(p);p['schema']=SCHEMA
    for profile in p['profiles']:profile['tasks']=tasks[profile['id']]
    return p


class DecisionRouter:
    def __init__(self,coordinator,model,policy,*,adapter_factory=make_adapter,prepare=prepare_local):
        self.c,self.primary=coordinator,model
        self.policy=decision_policy(policy);self.factory=adapter_factory;self.prepare=prepare
        pinned=coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
        if pinned.get('decision_routing')!=self.policy:raise RecoveryRequired('Decision policy is not pinned to the run')
        self.primary_identity=copy.deepcopy(model.identity)
        self.critic_enabled=any('critic' in p['tasks'] for p in self.policy['profiles'])
        from rea_critic_routing import CriticReview
        self.critic=CriticReview(self)
        self.profile=dict(id='__primary__',provider=model.identity['provider'],base=model.identity['origin'],
            model=model.model,family='unmeasured-primary',tasks=['planning','analysis','critic'],context=model.context,
            memory_mib=0,allow_load=False,priority=0,cost_per_call_micros=0)
        self.c.once('stage/primary',lambda:dict(identity=self.primary_identity))

    def saved(self,key):
        item=self.c.journal.load_checkpoint(self.c.run_id,key)
        return item['result'] if item is not None else None

    def repair(self,key,owner):
        grant=self.c.once('stage/'+key+'/repair-grant',lambda:dict(owner=owner,maximum=1))
        return grant['owner']==owner

    def lock(self,profile):
        storage=get_platform().storage
        root=storage.private_directory(self.policy['resource_directory'])
        return storage.lock(root/('model-origin-'+fingerprint(profile['base'] or 'existing-chatgpt-oauth')+'.lock'),blocking=False)

    def primary_meter(self,key):
        return MeteredAdapter(self.primary,self.c,self.profile,self.c.run_id+'/'+key,self.policy,
            self.prepare,reserved=True)

    def primary_call(self,key,messages,schema,**kw):
        meter=self.primary_meter(key)
        if meter.has_response(messages,schema):return meter.complete(messages,schema,**kw)
        with self.lock(self.profile):return meter.complete(messages,schema,**kw)

    def no_progress(self,loop,value,allowed):
        if not value or not value['actions'] or value['assessment']!='insufficient' or not allowed:return False
        from rea_llm_orchestration import action_key
        return (all(action_key(a) in loop.attempted for a in value['actions'])
            and any(action_key(a) not in loop.attempted for a in allowed))

    def eligible(self,loop,result,allowed):
        value,ident=result
        if value:return 'repeated_action_with_admitted_novel_alternative' if self.no_progress(loop,value,allowed) else None
        failures=[e['payload'] for e in loop.master.store.read(self.c.run_id,loop.master.digest,'model_failure') if ident in e['parents']]
        if not failures:return None
        last=failures[-1]
        if last.get('repairable'):return 'repairable_decision_failure'
        if last.get('retryable_transport_failure'):return 'receipted_model_transport_failure'
        return None

    def assignment(self,key,profile):
        def allocate():
            used={model_key(self.primary_identity)}
            # Called under once's existing SQLite transaction: concurrent slots
            # cannot independently exceed the campaign's distinct-model limit.
            keys=[r[0] for r in self.c.journal.db.execute(
                "SELECT DISTINCT key FROM durable_checkpoints WHERE run=? AND key LIKE 'stage/assignment/%'",(self.c.run_id,))]
            for prior in keys:
                saved=self.saved(prior)
                if saved.get('accepted'):used.add(model_key(saved['identity']))
            identity=dict(provider=profile['provider'],origin=profile['base'],model=profile['model'])
            accepted=model_key(identity) in used or len(used)<self.policy['limits']['models']
            return dict(accepted=accepted,child_run=uuid.uuid4().hex if accepted else None,
                identity=identity,profile=profile,reason='role candidate' if accepted else 'distinct_model_budget')
        return self.c.once('stage/assignment/'+key+'/'+profile['id'],allocate)

    def mirror(self,child,basis):
        def imported():
            mapping={}
            for entry in basis['input']['inputs']['evidence']:
                origin=basis['rows'][str(entry['id'])]
                mapping[entry['id']]=child.master.record('shared-evidence','shared_evidence_reference',dict(
                    origin_run=self.c.run_id,origin_evidence=entry['id'],origin_row_sha256=fingerprint(origin),
                    target_sha256=self.c.master.digest,snapshot=entry,source_trusted_as_instructions=False))
            frozen=copy.deepcopy(basis['input'])
            for entry in frozen['inputs']['evidence']:
                old=entry['id'];entry['id']=mapping[old]
                entry['origin_run']=self.c.run_id;entry['origin_evidence']=old
                if 'critic_proof_refs' in basis:
                    from rea_critic_routing import remap_excerpt
                    entry['data_excerpt']=remap_excerpt(entry['data_excerpt'],mapping)
            required=frozen['inputs'].get('decision_constraints',{}).get('required_evidence_refs',[])
            if 'decision_constraints' in frozen['inputs']:
                frozen['inputs']['decision_constraints']['required_evidence_refs']=[mapping[i] for i in required]
            constrain_citations(frozen['schema'],list(mapping.values()))
            return dict(mapping={str(k):v for k,v in mapping.items()},frozen=frozen,required=[mapping[i] for i in required])
        return child.once('stage/context',imported)

    def decide(self,loop,key,role,instruction,allowed,required):
        if self.primary.identity!=self.primary_identity:raise RecoveryRequired('Primary identity changed; no model transition')
        critic=self.critic if role=='critic' else None
        contract=None
        if critic:
            contract,reused=critic.open(loop,key,required,instruction)
            required=tuple(contract['required_refs'])
            if reused is not None:
                if reused['value'] is not None and set(required)<=set(reused['value']['evidence_refs']):
                    self.c.once('stage/'+key+'/scope-reused',lambda:loop.master.record('model-router','critic_scope_reused',
                        dict(source_scope=contract['basis'],source_decision=reused['id'],logical_decision=key),[reused['id']]))
                    return reused['value'],reused['id']
                raise RecoveryRequired('Closed Critic scope lacks requested causal refs; no synthetic citations or repeated review')
        final_key='stage/'+key+'/final'
        final=self.saved(final_key)
        if final is not None:
            if final.get('imported') and final['value'] is not None:loop.decisions+=1
            return critic.finish(key,contract,final,self.saved('critic-check/'+str(final['id']))) if critic else (final['value'],final['id'])
        meter=self.primary_meter(key)
        result=loop._decide(role,instruction,allowed_actions=allowed,required_refs=required,decision_key=key,
            repair_admit=lambda:self.repair(key,'primary'),response_call=lambda *a,**kw:self.primary_call(key,*a,**kw),
            response_ready=meter.has_response)
        reason=self.eligible(loop,result,allowed)
        quality=critic.check(loop,key,result[1],contract) if critic and result[0] is not None else None
        if quality:
            if quality['model_failure']:reason='independent_critic_quality_failure'
            elif quality['verifier_conflicts']:reason=None
        def admission():
            policy=dict(self.policy,profiles=[p for p in self.policy['profiles'] if ROLES[role] in p['tasks']])
            profiles,excluded=candidates(policy,dict(model_identity=self.primary_identity,target_sha256=loop.master.digest))
            ref=loop.master.record('model-router','stage_transition_admission',dict(logical_decision=key,role=role,
                eligible=bool(reason),reason=reason or 'No actionable safe model failure',
                candidates=[p['id'] for p in profiles],excluded=excluded),[result[1]])
            return dict(eligible=bool(reason),reason=reason,profiles=profiles,evidence_ref=ref)
        admitted=self.c.once('stage/'+key+'/admission',admission)
        if admitted['eligible']:
            def handoff():
                item=self.saved('decision-response/'+key+'/input')
                ids={e['id'] for e in item['inputs']['evidence']}
                rows={str(e['id']):e for e in self.c.master.store.read(self.c.run_id,loop.master.digest) if e['id'] in ids}
                if len(rows)!=len(ids):raise RecoveryRequired('Frozen decision evidence missing')
                return dict(input=item,rows=rows)
            basis=self.c.once('stage/'+key+'/handoff',handoff)
            if quality and quality['model_failure']:
                basis=critic.augment(loop,key,basis,result,quality)
            for profile in admitted['profiles']:
                slot=self.assignment(key,profile)
                if not slot['accepted']:continue
                outcome=self.c.once('stage/'+key+'/candidate-input/'+profile['id'],lambda:dict(
                    child_run=slot['child_run'],basis_sha256=fingerprint(basis),profile=profile))
                cached=self.saved('stage/'+key+'/candidate-result/'+profile['id'])
                if cached is None:
                    cached=self.candidate(loop,key,role,instruction,allowed,basis,outcome)
                    cached=self.c.once('stage/'+key+'/candidate-result/'+profile['id'],lambda:cached)
                if cached['value'] is not None:
                    value=copy.deepcopy(cached['value']);mapping={int(v):int(k) for k,v in cached['mapping'].items()}
                    value['evidence_refs']=[mapping[i] for i in value['evidence_refs']]
                    for claim in value.get('claims',[]):claim['evidence_refs']=[mapping[i] for i in claim['evidence_refs']]
                    validate_decision(value,basis['input']['schema'],basis.get('required',required),allowed,loop.contract)
                    if self.no_progress(loop,value,allowed):continue
                    if admitted['reason']=='repeated_action_with_admitted_novel_alternative':
                        from rea_llm_orchestration import action_key
                        if not any(action_key(a) not in loop.attempted for a in value['actions']):continue
                    def accepted():
                        ident=loop.master.record(role,'agent_decision',dict(decision=value,model=cached['model'],
                            transport=cached['transport'],hypothesis_status='unverified',logical_decision=key,
                            source_child_run=cached['child_run'],source_child_decision=cached['id'],
                            source_decision_sha256=fingerprint(cached['value']),routing='pre-dispatch model handoff',
                            **(dict(task_contract_sha256=loop.contract.digest) if loop.contract else {})),
                            list(dict.fromkeys([admitted['evidence_ref'],*value['evidence_refs'],*([loop.contract_ref] if loop.contract_ref else [])])))
                        return dict(value=value,id=ident,imported=True)
                    if critic:
                        proposal=self.c.once('stage/'+key+'/proposal/'+profile['id'],accepted)
                        checked=critic.check(loop,key,proposal['id'],contract,basis.get('critic_proof_refs',()))
                        if checked['blocking']:
                            if checked['verifier_conflicts']:break
                            continue
                        final=self.c.once(final_key,lambda:dict(proposal,quality_ref=checked['evidence_ref']))
                        loop.decisions+=1
                        return critic.finish(key,contract,final,checked)
                    final=self.c.once(final_key,accepted);loop.decisions+=1
                    return final['value'],final['id']
        final=self.c.once(final_key,lambda:dict(value=result[0],id=result[1],imported=False))
        return critic.finish(key,contract,final,quality) if critic else (final['value'],final['id'])

    def candidate(self,loop,key,role,instruction,allowed,basis,assigned):
        from rea_llm_orchestration import LlmAnalysis
        from rea_durable_analysis import registry_for,local_authority,configuration_for
        profile=assigned['profile'];c=self.c
        child_id=assigned['child_run'];empty=dict(value=None,id=None,child_run=child_id,mapping={})
        model=self.factory(profile,self.policy)
        adapter=MeteredAdapter(model,c,profile,child_id,self.policy,self.prepare)
        child=None
        try:
            with self.lock(profile):
                def inspect(ctx,params):
                    try:return self.prepare(model,profile,c.master.check)
                    except (OSError,ValueError,MemoryError) as exc:return dict(unavailable=type(exc).__name__)
                readiness=c.execute('stage/prepare/'+child_id,Invocation('routing.prepare',dict(profile=profile['id'])),handler=inspect)
                if 'unavailable' in readiness:return dict(empty,reason=readiness['unavailable'])
                registry=registry_for(model=adapter)
                exists=c.journal.db.execute('SELECT 1 FROM durable_runs WHERE id=?',(child_id,)).fetchone()
                child=RunCoordinator(c.master.path,c.master.store,registry,local_authority(registry),
                    run_id=child_id if exists else None,new_run_id=None if exists else child_id,
                    configuration=dict(configuration_for(model=adapter,goal=loop.goal,
                        task_contract=loop.contract.document if loop.contract else None),parent_run=c.run_id,
                        workflow=SCHEMA,logical_decision=key,input_sha256=fingerprint(basis)),
                    window_seconds=max(1,min(900,int(c.master.deadline-time.monotonic()))),
                    budgets=dict(model_calls=4,tokens=262144,active_ms=14400000))
                saved=child.journal.load_checkpoint(child_id,'stage/final')
                if saved:return saved['result']
                context=self.mirror(child,basis)
                probe_messages=[dict(role='system',content='Return ready=true as JSON. No tools.'),dict(role='user',content=json.dumps(dict(
                    target_sha256=loop.master.digest,goal='Structured decision readiness',role=role,instruction='Return ready=true.',
                    evidence=[],already_attempted=[])))]
                probe=adapter.complete(probe_messages,PROBE,check=child.master.check)
                validate(probe['value'],PROBE)
                if not probe['value']['ready']:return dict(empty,reason='readiness_rejected')
                specialist=LlmAnalysis(child.master,adapter,None,loop.goal)
                specialist.policy=loop.policy
                # All requests here have the parent's durable inference ledger.
                # A recorded transport error is a terminal candidate outcome;
                # missing receipts still raise RecoveryRequired inside the meter.
                specialist.receipted_transport_terminal=True
                specialist.decision_options=dict(repair_admit=lambda:self.repair(key,child_id),
                    response_call=adapter.complete,response_ready=adapter.has_response,frozen_input=context['frozen'])
                value,ident=specialist.decide(role,instruction,allowed_actions=allowed,required_refs=tuple(context['required']))
                if value is None:
                    failures=child.master.store.read(child_id,loop.master.digest,'model_failure')
                    if any(not f['payload'].get('repairable') and not f['payload'].get('retryable_transport_failure') for f in failures):
                        raise RecoveryRequired('Unsafe/unknown candidate decision; model switching refused')
                result=dict(empty,value=value,id=ident,mapping=context['mapping'],model=model.model,
                    transport=model.identity,reason='candidate_decision' if value else 'candidate_rejected')
                return child.once('stage/final',lambda:dict(result,receipt=child.master.record(
                    'model-router','stage_candidate_finished',result,[ident] if ident else [])))
        except (BudgetExhausted,RecoveryRequired):raise
        except (OSError,ValueError,MemoryError) as exc:return dict(empty,reason=type(exc).__name__)
        finally:
            if child:child.close(completed=bool(child.journal.load_checkpoint(child.run_id,'stage/final')))
