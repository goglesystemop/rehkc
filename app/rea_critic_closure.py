"""Bounded Critic finalization on the existing coordinator, never a scheduler.

Model gap descriptions are reports, not independent proof of a missing fact.
Only byte-verified source claims can admit a no-actions closing review.
"""
import time

from rea_operations import fingerprint
from rea_claims import collect

TEXT_REVIEW = 'TEXT_CLAIM_CORRECTION: '
CLOSING_REVIEW = 'NO_NEW_ACTIONS_CLOSURE: '


def purpose(instruction):
    # These prefixes are authored by this workflow, never parsed from tool text.
    return ('text_claim_correction' if instruction.startswith(TEXT_REVIEW) else
            'no_new_actions_closure' if instruction.startswith(CLOSING_REVIEW) else 'goal_sufficiency')


def scope(loop, instruction):
    from rea_claims import adjudication_enabled
    opts=dict(independent_master=loop.master) if adjudication_enabled(loop.master) else {}
    coverage = (loop.contract.coverage(loop.master.store.read(loop.master.run_id, loop.master.digest),
                                      loop.master.digest,**opts) if loop.contract else None)
    return dict(review_purpose=purpose(instruction),
        assessment_scope='finite_task_contract' if loop.contract else 'stated_goal_within_observed_scope',
        contract_coverage=None if coverage is None else
            {key: coverage[key] for key in ('contract_sha256', 'satisfied', 'missing', 'scope')},
        general_analysis='unverified', goal_verified=False,
        model_gap_descriptions='Unverified model reports; only contract_coverage.missing is a deterministic gap check')


def evaluation(loop, critique):
    return dict(scope(loop, ''), raw_assessment=critique.get('assessment') if critique else None,
        reported_missing_requirements=[dict(description=text, source='model', independently_verified=False)
                                       for text in (critique or {}).get('missing_requirements', [])])


def adjudicate(loop,critic_id,coverage,narrative):
    """Local, versioned result; never edits the model assessment or invokes it."""
    c=loop.coordinator;rows=loop.master.store.read(c.run_id,loop.master.digest,provenance=True)
    source=next(r for r in rows if r['id']==critic_id and r['kind']=='agent_decision')
    assessment=source['payload']['decision']['assessment']
    refs=list(dict.fromkeys([critic_id,*[r for f in coverage['functions'] for r in f['proof_refs']],*narrative['audit_refs']]))
    byid={r['id']:r for r in rows}
    value=dict(schema='rea.finite-adjudication/1',run_id=c.run_id,target_sha256=loop.master.digest,
        contract_sha256=loop.contract.digest,coverage_basis='independent_observations/1',
        finite_result='complete' if coverage['satisfied'] else 'insufficient',coverage=coverage,
        raw_critic_assessment=assessment,critic_ref=critic_id,
        assessment_alignment='agree' if (assessment=='sufficient')==coverage['satisfied'] else 'disagree',
        narrative_state='conflict_detected' if narrative['issue_refs'] else 'unchecked',
        raw_text_verified=False,goal_verified=False,model_claims_rewritten=False,
        source_pins=[dict(id=i,sha256=byid[i]['source_sha256']) for i in refs])
    def publish():
        ident=loop.master.record('adjudicator','finite_adjudication',value,refs)
        return dict(value,evidence_ref=ident)
    return c.once('finite-adjudication/1',publish)


def _claim_key(row, source):
    p = row['payload']; claim = p['claim']
    # New copies of the same verified assertion by the same role add no knowledge.
    # A previously refuted Planner/Analysis assertion corrected after Critic *is*
    # a new verified source claim, even when another role already knew the value.
    return fingerprint(dict(role=source['payload'].get('role', source['agent']),
        target=p['target_sha256'], abi=claim['abi'], procedure=claim['procedure'],
        arguments=claim['arguments'], value=p['observed_return'],
        function=p.get('function', {}).get('code_sha256')))


def new_proofs(loop, critic_id):
    rows = loop.master.store.read(loop.master.run_id, loop.master.digest)
    by_id = {e['id']: e for e in rows}; known = set(); novel = []
    for row in rows:
        if row['kind'] != 'claim_verdict' or row['payload']['status'] != 'verified': continue
        source = by_id.get(row['payload']['source_decision'])
        if not source or source['kind'] != 'agent_decision': continue
        role = source['payload'].get('role', source['agent'])
        if role not in ('planner', 'analyst', 'analyst-review'): continue
        key = _claim_key(row, source)
        if row['id'] > critic_id and key not in known:
            novel.append((row['id'], source['id']))
        known.add(key)
    return novel


def close_no_actions(loop, critique, critic_id):
    """At most one persisted closing decision; no tool tasks and no replanning."""
    c = loop.coordinator
    def saved(key):
        envelope = c.journal.load_checkpoint(loop.master.run_id, 'critic-closure/'+key) if c else None
        return envelope['result'] if envelope else None
    def once(key, callback):
        return c.once('critic-closure/'+key, callback) if c else callback()
    prior = saved('result') or loop.closure_result
    if prior is not None:
        loop.closure_result = prior
        return (prior['decision'], prior['decision_id']) if prior.get('decision') else (critique, critic_id)
    # This is idempotent independent verification through existing receipts.
    collect(loop)
    def admit():
        novel = new_proofs(loop, critic_id) if critic_id else []
        coverage = (loop.contract.coverage(loop.master.store.read(loop.master.run_id, loop.master.digest),
                                          loop.master.digest) if loop.contract else None)
        # Verdicts already retain causal source_decision/parents in SQLite.
        # Pin the independent proofs, not redundant raw LLM envelopes (usage,
        # transport, repeated rationale), into the bounded closing prompt.
        refs = list(dict.fromkeys([*([critic_id] if critic_id else []),
            *[pair[0] for pair in novel],
            *([o['evidence_ref'] for o in coverage['observations']] if coverage else [])]))
        calls = c.journal.run(c.run_id)['consumed']['model_calls'] if c else getattr(loop.model, 'calls', 0)
        limit = getattr(loop.model, 'max_calls', getattr(getattr(loop.model, 'local', None), 'max_calls', 12))
        factor = 4 if getattr(loop.model, 'cloud', None) is not None else 2
        enough = calls+2 <= limit and loop.master.deadline-time.monotonic() >= 1
        if c:
            run = c.journal.run(c.run_id)
            enough = enough and run['consumed']['model_calls']+2 <= run['budgets']['model_calls']
            enough = enough and run['consumed']['tokens']+2*factor*(loop.model.context+loop.model.output_tokens) <= run['budgets']['tokens']
        reason = ('no_prior_critic' if not critique else 'no_new_verified_evidence' if not novel else
                  'causal_reference_budget' if len(set(refs+([loop.contract_ref] if loop.contract_ref else []))) > 16 else
                  'budget_exhausted' if not enough else 'admitted')
        result = dict(state=reason, source_critic=critic_id, new_verified_refs=[p[0] for p in novel],
                      required_refs=refs, max_closing_decisions=1, native_dispatch=False, goal_verified=False)
        result['evidence_ref'] = loop.master.record('master', 'critic_closure_admission', result, refs)
        return result
    admission = saved('admission') or once('admission', admit)
    if admission['state'] != 'admitted':
        result = dict(admission, decision=None, decision_id=None)
    else:
        value, ident = loop.decide('critic', CLOSING_REVIEW+
            'Re-evaluate sufficiency of the original requested scope using the new independently verified source claims. '
            'Separate finite contract coverage from unverified general analysis. If insufficient, name the missing '
            'requirements and cite evidence or explicitly label uncertainty. Earlier rejected assertions are history, '
            'not proof that the corrected claim is wrong. Choose no actions. This is the only closing evaluation; '
            'do not start another plan or claim whole-program equivalence.',
            allowed_actions=[], required_refs=tuple(admission['required_refs']))
        collect(loop)
        result = dict(admission, state='completed' if value else 'unresolved', decision=value,
                      decision_id=ident, source_critic=critic_id)
    def finish():
        result['evidence_ref'] = loop.master.record('master', 'critic_closure_finished', result,
            [admission['evidence_ref'], *([result['decision_id']] if result['decision_id'] else [])])
        return result
    loop.closure_result = once('result', finish)
    return (result['decision'], result['decision_id']) if result['decision'] else (critique, critic_id)
