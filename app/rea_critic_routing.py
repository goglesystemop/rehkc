"""Evidence-scoped Critic admission, using the existing verifier and journal.

Models may review evidence, not vote it true or acquire native authority.
No NLI/whole-program claim is implied by a clean conservative prose audit.
"""
import copy
import json

from rea_narrative import facts_from,audit
from rea_operations import fingerprint,Invocation
from rea_task_store import RecoveryRequired
from rea_decision_repair import constrain_citations

# Only actual analysis observations can open a new review, not new model text,
# audit rows, inference receipts or a different model's confidence statement.
OBSERVATIONS={'header_observation','string_observation','tool_result','tool_failure',
    'static_provider_observation','static_engine_comparison'}


class CriticReview:
    def __init__(self,router):self.router=router;self.c=router.c

    def open(self,loop,key,required,instruction=''):
        def scope():
            rows=loop.master.store.read(self.c.run_id,loop.master.digest)
            observations=[e for e in rows if e['kind'] in OBSERVATIONS]
            basis=fingerprint(dict(target=loop.master.digest,observations=[dict(id=e['id'],sha256=fingerprint(e)) for e in observations]))
            from rea_critic_closure import CLOSING_REVIEW
            if instruction.startswith(CLOSING_REVIEW):
                # One globally admitted closing scope can incorporate new
                # verified assertions without bypassing this router's policy.
                basis=fingerprint(dict(observations=basis,closing_required_refs=list(required)))
            latest=[e['id'] for e in observations if e['kind'] in ('tool_result','tool_failure')][-1:]
            return dict(basis=basis,observation_refs=[e['id'] for e in observations],
                proof_refs=[e['id'] for e in rows if e['kind']=='claim_verdict'],
                required_refs=list(dict.fromkeys([*required,*latest])),goal_verified=False)
        contract=self.c.once('stage/'+key+'/review-scope',scope)
        if len(contract['required_refs'])>16:raise RecoveryRequired('Critic causal-reference budget exceeded')
        owner=self.c.once('critic-scope/'+contract['basis']+'/owner',lambda:dict(logical_decision=key))
        closed=self.router.saved('critic-scope/'+contract['basis']+'/final')
        if owner['logical_decision']!=key and closed is None:
            raise RecoveryRequired('Critic review for this evidence is active or unknown; no parallel model retry')
        return contract,closed if owner['logical_decision']!=key else None

    def check(self,loop,key,ident,contract,extra_proofs=()):
        checkpoint='critic-check/'+str(ident)
        saved=self.router.saved(checkpoint)
        if saved is not None:return saved
        rows=loop.master.store.read(self.c.run_id,loop.master.digest)
        source=next(e for e in rows if e['id']==ident and e['kind']=='agent_decision')
        verdict_refs=[]
        for index,claim in enumerate(source['payload']['decision'].get('claims',[])):
            task=f'claim/{ident}/{index}'
            params=dict(source_decision=ident,index=index,claim=claim)
            result=self.c.execute(task,Invocation('core.claim_verify',params,
                evidence_refs=tuple(dict.fromkeys([ident,*claim['evidence_refs']]))))
            loop.checked_claims.add(task);verdict_refs.append(result['evidence_ref'])
        # Freeze the proof set BEFORE any later model/audit records can appear.
        proof_ids=self.c.once(checkpoint+'/basis',lambda:list(dict.fromkeys([
            *contract['proof_refs'],*extra_proofs,*verdict_refs])))
        rows=loop.master.store.read(self.c.run_id,loop.master.digest)
        proofs=[e for e in rows if e['id'] in proof_ids and e['kind']=='claim_verdict']
        if len(proofs)!=len(proof_ids):raise RecoveryRequired('Critic cites missing independent proof')
        facts,conflicts=facts_from(proofs,loop.master.digest)
        own=[e for e in proofs if e['payload']['source_decision']==ident]
        diagnostic=audit(source,facts)
        blocking=bool(conflicts or diagnostic['findings'] or any(e['payload']['status']=='refuted' for e in own))
        status=('validation_conflict' if conflicts else 'refuted_or_inconsistent' if blocking else
            'scoped_claims_verified' if own and all(e['payload']['status']=='verified' for e in own) else 'unverified')
        proof_basis=fingerprint([dict(abi=f['abi'],entry=f['entry_address'],arguments=f['arguments'],value=f['value'],identity=f['identity']) for f in facts]+conflicts)
        def publish_audit():
            ident_a=loop.master.record('narrative-validator','narrative_audit',dict(diagnostic,proof_basis=proof_basis),[ident,*proof_ids])
            return dict(diagnostic,evidence_ref=ident_a)
        audited=self.c.once(f'narrative-audit/{ident}/{proof_basis}',publish_audit)
        def publish():
            payload=dict(source_decision=ident,review_scope=contract['basis'],logical_decision=key,
                status=status,blocking=blocking,model_failure=blocking and not conflicts,
                proof_refs=proof_ids,audit_ref=audited['evidence_ref'],verifier_conflicts=conflicts,
                own_verdict_refs=verdict_refs,raw_text_verified=False,goal_verified=False)
            ref=loop.master.record('critic-validator','critic_quality_assessment',payload,[ident,*proof_ids,audited['evidence_ref']])
            return dict(payload,evidence_ref=ref)
        return self.c.once(checkpoint,publish)

    def augment(self,loop,key,basis,result,quality):
        def prepare():
            frozen=copy.deepcopy(basis['input'])
            required=list(dict.fromkeys([*frozen['inputs'].get('decision_constraints',{}).get('required_evidence_refs',[]),
                result[1],*quality['own_verdict_refs'],quality['audit_ref']]))
            if len(required)>16:raise RecoveryRequired('Critic review causal-reference budget exceeded')
            ids=set(required)
            snapshots={e['id']:e for e in loop.snapshot(required)}
            # Original frozen excerpts are retained; no unrelated future decision
            # enters a restart's context because it happened to be the latest row.
            original={e['id']:e for e in frozen['inputs']['evidence'] if e['id'] in ids}
            for ref in required:
                if ref not in snapshots:raise RecoveryRequired('Required review evidence unavailable in bounded snapshot')
                original[ref]=snapshots[ref]
            frozen['inputs']['evidence']=sorted(original.values(),key=lambda e:e['id'])
            frozen['inputs']['review_optional_context_omitted']=True
            frozen['inputs']['decision_constraints']=dict(allowed_actions=frozen['inputs'].get('decision_constraints',{}).get('allowed_actions'),
                required_evidence_refs=required)
            feedback=dict(status=quality['status'],proof_refs=quality['own_verdict_refs'],audit_ref=quality['audit_ref'],
                policy='Use independent observed_return within declared scope. Correct refuted numbers and unsupported tool blame. '
                    'For supported inputs state typed function_return claims with the same ABI/procedure/arguments and proper citations. '
                    'Report remaining uncertainty honestly. Model agreement is not independent proof.')
            frozen['inputs']['instruction']+='\nIndependent review feedback: '+json.dumps(feedback)
            constrain_citations(frozen['schema'],sorted(ids))
            rows={str(e['id']):e for e in loop.master.store.read(self.c.run_id,loop.master.digest) if e['id'] in ids}
            if len(rows)!=len(ids):raise RecoveryRequired('Review handoff source evidence missing')
            return dict(input=frozen,rows=rows,required=required,critic_proof_refs=quality['proof_refs'])
        return self.c.once('stage/'+key+'/review-context',prepare)

    def finish(self,key,contract,final,quality=None):
        result=dict(value=final['value'],id=final['id'],quality=quality,owner=key,review_scope=contract['basis'])
        self.c.once('critic-scope/'+contract['basis']+'/final',lambda:result)
        return final['value'],final['id']

    def admissible(self,ident):
        checked=self.router.saved('critic-check/'+str(ident))
        return checked is None or not checked['blocking']


def remap_excerpt(text,mapping):
    """Reference-only projection; numeric claims/addresses are NEVER rewritten."""
    try:value=json.loads(text)
    except (ValueError,TypeError):return text
    def remap(item):
        if isinstance(item,dict):
            result={}
            for key,value in item.items():
                if key in ('source_decision','target_source') and type(value) is int:result[key]=mapping.get(value,value)
                elif key in ('evidence_refs','proof_ids') and isinstance(value,list):result[key]=[mapping.get(i,i) if type(i) is int else i for i in value]
                else:result[key]=remap(value)
            return result
        if isinstance(item,list):return [remap(v) for v in item]
        return item
    return json.dumps(remap(value),ensure_ascii=False)
