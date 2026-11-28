"""Passive, idempotent observations on the existing evidence journal. No inference.

Accepted JSON is not semantic success. These records do not rank models or mutate
routing policies. Evaluation challenges and imported child decisions stay scoped.
"""
from rea_operations import fingerprint

SCHEMA='rea.model-outcome/1'

def capture(loop):
    c=loop.coordinator
    if c is None or c.was_completed:return []
    rows=loop.master.store.read(c.run_id,loop.master.digest);index={r['id']:r for r in rows};result=[]
    contract_incomplete=False
    if getattr(loop,'contract',None) is not None and loop.contract.document.get('functions'):
        from rea_claims import adjudication_enabled
        opts=dict(independent_master=loop.master) if adjudication_enabled(loop.master) else {}
        contract_incomplete=not loop.contract.coverage(rows,loop.master.digest,**opts)['satisfied']
    for row in rows:
        if row['kind'] not in ('agent_decision','model_failure'):continue
        p=row['payload'];decision=row['kind']=='agent_decision'
        request=index.get(p.get('request_id'),{}) if decision else next((index[i] for i in row['parents'] if index[i]['kind']=='model_request'),{})
        identity=p.get('transport') if decision else (p.get('rejected_response') or {}).get('transport')
        identity=identity or request.get('payload',{}).get('identity')
        if not identity or p.get('origin')=='evaluation_challenge':continue
        own=[r for r in rows if r['kind']=='claim_verdict' and r['payload']['source_decision']==row['id']]
        quality=[r for r in rows if r['kind']=='critic_quality_assessment' and r['payload']['source_decision']==row['id']]
        audits=[r for r in rows if r['kind']=='narrative_audit' and r['payload']['target_source']==row['id']]
        proof=[r['id'] for r in [*own,*quality,*audits]]
        role_name=p.get('role',row['agent'])
        scoped_verified=bool(own and all(r['payload']['status']=='verified' for r in own))
        if role_name=='critic' and contract_incomplete:
            scoped_verified=False
        status=('rejected' if not decision else 'validation_conflict' if any(r['payload'].get('verifier_conflicts') for r in quality) else
            'refuted' if any(r['payload']['status']=='refuted' for r in own) or any(r['payload'].get('blocking') for r in quality) or any(r['payload'].get('findings') for r in audits) else
            'scoped_claims_verified' if scoped_verified else 'accepted_unverified')
        # Later independent verdicts append a new revision; they never overwrite history.
        basis=fingerprint(dict(source=row['id'],proof=proof,status=status))
        def save(row=row,p=p,identity=identity,status=status,proof=proof,basis=basis):
            payload=dict(schema=SCHEMA,origin='functional_validation' if c.journal.run(c.run_id)['document']['configuration']['configuration'].get('purpose')=='functional_validation' else 'real_task',source_evidence=row['id'],source_sha256=fingerprint(row),
                role=p.get('role',row['agent']),model=identity,status=status,proof_refs=proof,
                target_sha256=loop.master.digest,configuration=c.config,code_identity=c.journal.run(c.run_id)['document']['configuration']['code_identity'],
                request_ref=p.get('request_id') or request.get('id'),retryable_transport_failure=p.get('retryable_transport_failure'),repairable=p.get('repairable'),
                reason=p.get('reason'),failure_class=p.get('error_type'),repair_attempt=p.get('repair_attempt',0),
                usage=p.get('usage'),elapsed=p.get('elapsed'),queue_seconds=p.get('queue_seconds'),
                child_run=p.get('source_child_run'),raw_text_verified=False,goal_verified=False,
                independent_success=status=='scoped_claims_verified',scope='Own typed claims only; no plan quality or whole-program certification')
            return loop.master.record('model-observer','model_outcome',payload,[row['id'],*proof])
        result.append(c.once('model-outcome/'+basis,save))
    return result
