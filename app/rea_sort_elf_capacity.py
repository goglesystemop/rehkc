"""A target-pinned offline wire envelope with independent token accounting."""
from itertools import combinations
import json
from pathlib import Path

import rea_sort_elf_preflight as elf
from rea_operations import canonical, fingerprint
from rea_static_evidence import require

PROFILE = 'rea.sort-elf-capacity-envelope/1'
BASE_SERIALIZER = 'c45429e88b203fc109d68fbe2d2bc1ba3f7fb064f09004de8af49be16bc3a89d'
WIRE_LIMIT, WIRE_MARGIN = 32768, 512
INPUT_TOKENS, OUTPUT_TOKENS, REASONING_RESERVE, CONTEXT_MARGIN = 16384, 4096, 3072, 512
CONTEXT_TOKENS = INPUT_TOKENS + OUTPUT_TOKENS + CONTEXT_MARGIN


def policy():
    serializer = elf.serializer_pin()
    require(serializer['sha256'] == BASE_SERIALIZER, 'Capacity proof serializer or decision grammar changed')
    return dict(schema=PROFILE, target_sha256=elf.TARGET, task_contract_sha256=elf.contract().digest,
                finite_scope=elf.scope(), model=elf.MODEL, reasoning=elf.EFFORT,
                serializer=serializer, implementation_sha256=elf.sha(Path(__file__).read_bytes()),
                prompt_sha256=fingerprint([elf.SYSTEM, elf.INSTRUCTIONS]),
                schema_sha256={role: fingerprint(elf.decision_schema(role)) for role in elf.ROLES},
                closure_sha256=fingerprint([elf.ROOTS, elf.CITATIONS,
                    {key: sorted(refs) for key, refs in elf.CLAIM_PROOFS.items()}]),
                handoff=dict(max_assessments=6, max_direct_refs=16, max_refs_per_assessment=16,
                             max_reference_ascii_chars=3, free_text=False, canonical_json=True),
                wire=dict(limit_bytes=WIRE_LIMIT, safety_bytes=WIRE_MARGIN, comparison_only=False),
                input=dict(budget_tokens=INPUT_TOKENS, account_context_tokens=None,
                           exact_count=None, framing_verified=False),
                output=dict(budget_tokens=OUTPUT_TOKENS, reasoning_reserve_tokens=REASONING_RESERVE,
                            provider_cap_field='unsupported_on_chatgpt_plan', includes_reasoning=True),
                context=dict(local_total_tokens=CONTEXT_TOKENS, safety_tokens=CONTEXT_MARGIN),
                provider=dict(route='sign-in-with-chatgpt-responses', capacity='provider_capacity_unverified',
                              context_tokens=None, input_tokens=None, output_tokens=None),
                authority=dict(external_transfer=False, inference=False, tools=['submit_decision']))


def wire_fits(byte_count):
    require(type(byte_count) is int and byte_count >= 0, 'Invalid byte count')
    return byte_count + WIRE_MARGIN <= WIRE_LIMIT


def token_arithmetic(input_tokens, minimum_visible_tokens, *, output_budget=OUTPUT_TOKENS,
                     reasoning_reserve=REASONING_RESERVE):
    """Pure local budget checks for supplied token counts, without any attestation."""
    require(all(type(n) is int and n >= 0 for n in
                (input_tokens, minimum_visible_tokens, output_budget, reasoning_reserve)),
            'Invalid token accounting input')
    require(minimum_visible_tokens > 0, 'A complete decision requires visible output tokens')
    if input_tokens > INPUT_TOKENS:
        return 'input_token_budget_exceeded'
    if input_tokens + output_budget + CONTEXT_MARGIN > CONTEXT_TOKENS:
        return 'combined_token_budget_exceeded'
    if output_budget > OUTPUT_TOKENS:
        return 'output_token_budget_exceeded'
    if reasoning_reserve + minimum_visible_tokens > output_budget:
        return 'output_reasoning_reservation_insufficient'
    return 'local_token_arithmetic_fits'


def _refs(role):
    stage = elf.ROLES.index(role)
    visible = (*elf.ROOTS[role], *(elf.ident(i) for i in range(stage)))
    required = (*elf.CITATIONS[role], *([elf.ident(stage - 1)] if stage else []))
    require(len(visible) == len(set(visible)) and set(required) <= set(visible),
            'Capacity reference domain differs')
    return visible, required


def _weight(value):
    # The canonical decision JSON is embedded in one outer JSON string.
    return len(json.dumps(canonical(value), ensure_ascii=True).encode()) - 2


def _max_decision(role, refs, visible, required):
    refs = sorted(refs)
    assessments = []
    for obligation in elf.OBLIGATIONS:
        if role == 'planner':
            state = 'planned'
        elif obligation not in ('parser_scope', 'uncertainty') and elf.CLAIM_PROOFS[obligation] <= set(refs):
            state = 'supported_finite'
        else:
            state = 'unresolved'
        assessments.append(dict(check=obligation, state=state, evidence_refs=refs))
    # finite_supported is infeasible for this pinned grammar: parser_scope
    # and uncertainty cannot both be supported_finite under _admit_decision.
    decision = dict(role=role, disposition='planned' if role == 'planner' else 'insufficient',
                    evidence_refs=refs, assessments=assessments)
    elf._admit_decision(role, decision, visible, required)
    return decision


def _options(role, roots):
    """Keep a maximum-length admitted decision per distinct extra closure."""
    visible, required = _refs(role)
    extra_refs = sorted(set(visible) - set(required))
    cap = elf.decision_schema(role)['properties']['evidence_refs']['maxItems']
    take = min(cap, len(visible)) - len(required)
    require(0 <= take and cap == 16, 'Unbounded or incompatible citation grammar')
    options = {}
    considered = 0
    for subset in combinations(extra_refs, take):
        refs = set(required) | set(subset)
        decision = _max_decision(role, refs, visible, required)
        additions = frozenset(ref for ref in refs - roots if not ref.startswith('h'))
        score = _weight(decision)
        if additions not in options or score > options[additions][0]:
            options[additions] = (score, decision)
        considered += 1
    return options, considered


def _prefix_options(role):
    # Only the union of selected evidence and the lengths of canonical handoffs
    # affect size. Causal and wire hashes have fixed lengths. Permutations of
    # distinct IDs or assessments do not change byte count.
    roots = set(elf.ROOTS[role])
    states = {frozenset(): (0, [])}
    counts = {}
    for prior in elf.ROLES[:elf.ROLES.index(role)]:
        choices, count = _options(prior, roots)
        counts[prior] = count
        merged = {}
        for accumulated, (weight, decisions) in states.items():
            for additions, (score, decision) in choices.items():
                union = accumulated | additions
                if union not in merged or weight + score > merged[union][0]:
                    merged[union] = (weight + score, [*decisions, decision])
        states = merged
    return states.values(), counts


def _measurement(role, data, handoffs):
    body = elf.build(role, data, handoffs)
    wire = elf.admit(role, body, data, handoffs)
    request = json.loads(wire)
    require(request['model'] == elf.MODEL and request['reasoning'] == {'effort': elf.EFFORT}
            and 'max_output_tokens' not in request and 'previous_response_id' not in request,
            'Unexpected OAuth wire model, reasoning or output contract')
    view = body['evidence']
    report = dict(wire_bytes=len(wire), sha256=elf.sha(wire),
                  handoff_json_bytes=len(canonical(view['handoffs']).encode()),
                  handoff_outer_bytes=_weight(view['handoffs']), handoff_count=len(handoffs),
                  closure_counts={key: len(view[key]) for key in ('facts', 'anchors', 'source', 'cli', 'handoffs')},
                  closure_refs={key: sorted(view[key]) for key in ('facts', 'source', 'cli', 'handoffs')})
    return report, wire


def minimum_decision(role):
    visible, required = _refs(role)
    decision = dict(role=role, disposition='planned' if role == 'planner' else 'partial',
                    evidence_refs=list(required), assessments=[dict(
                        check=min(elf.OBLIGATIONS, key=len), state='planned' if role == 'planner' else 'refuted',
                        evidence_refs=[min(required, key=len)])])
    elf._admit_decision(role, decision, visible, required)
    return decision


def certify(data):
    budget = policy()
    roles, wires = {}, {}
    for i, role in enumerate(elf.ROLES):
        fixtures = [elf.fixture(prior) for prior in elf.ROLES[:i]]
        representative, rep_wire = _measurement(role, data, fixtures)
        options, combos = _prefix_options(role)
        winner, max_handoff = None, None
        closure_envelope = {}
        for _, handoffs in options:
            measured, wire = _measurement(role, data, handoffs)
            candidate = (measured['wire_bytes'], measured, wire, handoffs)
            if winner is None or candidate[0] > winner[0]:
                winner = candidate
            if max_handoff is None or measured['handoff_outer_bytes'] > max_handoff['handoff_outer_bytes']:
                max_handoff = measured
            for key, size in measured['closure_counts'].items():
                closure_envelope[key] = max(closure_envelope.get(key, 0), size)
        _, upper, max_wire, max_decisions = winner
        require(upper['wire_bytes'] >= representative['wire_bytes'], 'Representative exceeds certified bound')
        minimum = minimum_decision(role)
        own, _ = _options(role, set(elf.ROOTS[role]))
        maximum = max(len(canonical(decision).encode()) for _, decision in own.values())
        roles[role] = dict(representative=representative, exact_upper=upper,
                           max_handoff_json_bytes=max_handoff['handoff_json_bytes'],
                           max_handoff_outer_bytes=max_handoff['handoff_outer_bytes'],
                           min_canonical_decision_bytes=len(canonical(minimum).encode()),
                           max_canonical_decision_bytes=maximum,
                           eligible_citation_combinations=combos, distinct_joint_closures=len(options),
                           closure_envelope=closure_envelope,
                           representative_state=('offline_representative_fit' if wire_fits(len(rep_wire))
                                                 else 'capacity_blocked'),
                           bounded_state=('offline_bounded_fit' if wire_fits(len(max_wire)) else 'capacity_blocked'),
                           wire_spare_bytes=WIRE_LIMIT - len(max_wire),
                           wire_spare_after_safety_bytes=WIRE_LIMIT - WIRE_MARGIN - len(max_wire))
        wires[role] = dict(representative=rep_wire, bounded=max_wire, decisions=max_decisions)
    return dict(policy=budget, data_sha256=fingerprint(data), roles=roles,
                token_capacity='provider_capacity_unverified', live_state='capacity_blocked',
                live_admission_ready=False, blocker_codes=['account_context_unverified',
                    'provider_input_count_unverified', 'server_output_cap_unsupported',
                    'external_transfer_not_authorized']), wires


def verify_certificate(certificate, data):
    """Reconstruct instead of accepting a caller's edited certificate or metadata."""
    rebuilt, _ = certify(data)
    require(certificate == rebuilt, 'Changed capacity certificate or untrusted provider metadata')


def verify_offline_wire(role, data, certificate, body, handoffs, *, trusted_certificate_sha256,
                        external_transfer=False):
    require(external_transfer is False, 'External transfer is forbidden by this profile')
    require(fingerprint(certificate) == trusted_certificate_sha256
            and certificate['policy'] == policy() and certificate['data_sha256'] == fingerprint(data),
            'Capacity certificate identity differs')
    wire = elf.admit(role, body, data, handoffs)
    bound = certificate['roles'][role]
    require(wire_fits(len(wire)) and len(wire) <= bound['exact_upper']['wire_bytes'],
            'Closure or wire exceeds certified envelope')
    return wire
