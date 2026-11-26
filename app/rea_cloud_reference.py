"""Decision-only OAuth protocol acceptance for the reviewed quote ELF.

Scripted and live bindings share serialization, schema admission and receipts.
Only an explicit, target-bound acceptance can use the account-backed transport.
"""
import hashlib
import json
import re
import time
from contextlib import contextmanager
from pathlib import Path
from threading import local

from rea_chatgpt import RESOURCE, ChatGPTStore, ResponsesTransport, responses_payload
from rea_cloud_adapter import CloudConsent, _Signal
from rea_inference import InferenceUnresolved, ProviderRejected
from rea_inference_receipts import NegativeInference, OP, SCHEMA as RECEIPT
from rea_model_adapter import validate
from rea_operations import Authority, fingerprint
from rea_task_store import RecoveryRequired


PROFILE = 'rea.quote-cloud-reference/1'
LIVE_PROFILE = 'rea.quote-cloud-oauth-reference/1'
TARGET = '69053581fb5a514424c27162dcfb5556a747595453642e1a990edd8c122512b4'
CONTRACT = '48a123bc38c34cae76fe77b9f04da0d502332a455a5333b3bb5f5977db5a5ef2'
GOAL = ('Determine quote_total(-2), quote_total(6), quote_total(12) by combining the six observed functions. '
        'Explain branch and bounded-loop dependencies; only finite inputs, no whole-program equivalence.')
MODEL = 'gpt-6.2-sol'
EFFORT = 'high'
LIMITS = {'planner': (180, 4096), 'analyst': (240, 8192),
          'analyst-review': (180, 6144), 'critic': (180, 6144)}
CONTEXT, RESERVATION, SAFETY = 16384, 1024, 512
INPUT = CONTEXT - RESERVATION - SAFETY
TOKEN_BUDGET = 4 * 2 * (CONTEXT + RESERVATION)
ANALYTIC_LIMIT = 2894
BODY_FIELDS = {
    'target_sha256', 'goal', 'role', 'instruction', 'context_serialization', 'task_contract',
    'phase_handoff', 'phase_handoff_sha256', 'decision_constraints', 'source_snapshot_sha256', 'evidence',
}


def analytic_limit(role):
    return 0 if role == 'planner' else ANALYTIC_LIMIT


def unique_json(text):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError('Duplicate JSON key')
            value[key] = item
        return value

    def reject_constant(_):
        raise ValueError('Nonstandard JSON constant')

    return json.loads(text, object_pairs_hook=pairs, parse_constant=reject_constant)


def compact_constraints(deferred):
    """Group by a reversible path over this schema's simple property names."""
    groups = {}
    for item in deferred:
        tokens = iter(item['path'].split('/')[1:])
        path = '$'
        for tag in tokens:
            if tag == 'items':
                path += '[]'
                continue
            value = next(tokens, '')
            if tag == 'properties' and re.fullmatch(r'[a-zA-Z_][a-zA-Z_0-9]*', value):
                path += '.' + value
            elif tag == 'anyOf' and re.fullmatch(r'0|[1-9][0-9]*', value):
                path += '#' + value
            else:
                raise RecoveryRequired('Unencodable authoritative schema path')
        group = groups.setdefault(path, {})
        if item['keyword'] in group:
            raise RecoveryRequired('Repeated authoritative schema constraint')
        group[item['keyword']] = item['value']
    return groups


def packet(system, body, schema):
    """The same byte serialization is used for the proof, ledger and POST."""
    from rea_context import messages
    from rea_wire_schema import project

    wire, compatibility = project(schema)
    body = dict(body, authoritative_schema_constraints=compact_constraints(compatibility['deferred']),
                constraint_encoding='$:root; .name:property; []:items; #n:anyOf[n]. Local checks.')
    msg = messages(system + '\nReturn your decision by calling submit_decision exactly once.', body)
    tools = [{'type': 'function', 'function': {'name': 'submit_decision',
              'description': 'Submit one JSON decision. No execution.', 'parameters': wire}}]
    payload = responses_payload(MODEL, msg, tools, {}, True)
    payload['reasoning'] = {'effort': EFFORT}
    # Match encoded_view_bytes() for every card, including quote/backslash
    # escaping and non-BMP Unicode. Compact outer framing saves fixed bytes.
    return json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False).encode(), tools


def certificate(case):
    from rea_context import CAPACITY_CERTIFICATE_V2, capacity_certificate, capacity_policy
    from rea_multistage import CAPACITY_PROMPT_ANALYST_ARITHMETIC, capacity_prompt_pin
    from rea_narrative import attribution_pin
    from rea_task_contract import TaskContract

    policy = capacity_policy()
    if (case.get('digest') != TARGET or TaskContract.parse(case['task_contract'], TARGET).digest != CONTRACT
            or case.get('goal') != GOAL or case.get('context_policy') != policy
            or case.get('context') != CONTEXT or case.get('output') != RESERVATION
            or case.get('evidence_id_limit') != 1024
            or case.get('capacity_certificate_schema') != CAPACITY_CERTIFICATE_V2
            or case.get('multistage_prompt') != capacity_prompt_pin(CAPACITY_PROMPT_ANALYST_ARITHMETIC)
            or case.get('numeric_attribution') != attribution_pin()):
        raise RecoveryRequired('Quote cloud reference case is outside the pinned acceptance scope')
    fitted = capacity_certificate(case, cloud_fixed_cost=lambda s, b, sc: len(packet(s, b, sc)[0]))
    source = Path(__file__).parent
    implementation = fingerprint({name: hashlib.sha256((source/name).read_bytes()).hexdigest()
        for name in ('rea_cloud_reference.py', 'rea_wire_schema.py', 'rea_chatgpt.py')})
    return dict(fitted, schema='rea.quote-cloud-capacity/1', underlying_certificate=CAPACITY_CERTIFICATE_V2,
                transport=PROFILE, wire_implementation_sha256=implementation)


def admitted_packet(consent, role, messages, schema, bound):
    from rea_claims import SYSV_ABI, schema_claim_abis
    from rea_context import encoded_view_bytes, messages as serialize
    from rea_multistage import CAPACITY_POLICY
    from rea_task_contract import TaskContract

    if consent != CloudConsent(TARGET, allow_goal=True, allow_excerpts=True, allow_task_scope=True):
        raise RecoveryRequired('Explicit quote evidence/scope transfer approval is required')
    try:
        if schema_claim_abis(schema) != (SYSV_ABI,):
            raise RecoveryRequired('Quote cloud reference requires SysV AMD64 claim schema')
    except ValueError as exc:
        raise RecoveryRequired('Quote cloud reference requires valid SysV AMD64 claim schema') from exc
    if len(messages) != 2:
        raise RecoveryRequired('Expected one bounded structured request')
    body = unique_json(messages[1]['content'])
    if (messages != serialize(CAPACITY_POLICY, body)
            or set(body) != BODY_FIELDS | ({'critic_scope'} if role == 'critic' else set())
            or body['target_sha256'] != TARGET or body['goal'] != GOAL or body['role'] != role
            or body['context_serialization'] != 'compact-json/1'):
        raise RecoveryRequired('Unexpected cloud transfer fields or identity')
    contract = TaskContract.parse(body['task_contract']['document'], TARGET)
    if contract.digest != CONTRACT or body['task_contract']['sha256'] != CONTRACT:
        raise RecoveryRequired('Quote TaskContract identity changed')
    cards = {card['id']: card for card in body['evidence']}
    refs = body['decision_constraints']['required_evidence_refs']
    handoff = body['phase_handoff']
    analytic = {r['evidence_ref'] for r in handoff['analytical_evidence']}
    validation = set(handoff['validation_refs'])
    causal = handoff['causal_handoff']['evidence_ref']
    audit = set(handoff['audit_refs'])
    native = [card for card in cards.values() if card['kind']=='tool_result']
    expected_kinds = {
        'planner': {'analysis_request', 'task_contract'},
        'analyst': {'task_contract', 'agent_decision', 'tool_result'},
        'analyst-review': {'task_contract', 'agent_decision', 'tool_result',
                           'binary_function_observation', 'claim_verdict', 'narrative_audit'},
        'critic': {'task_contract', 'agent_decision', 'tool_result',
                   'binary_function_observation', 'claim_verdict', 'narrative_audit'},
    }
    if (len(cards) != len(body['evidence']) or len(refs) > 16 or handoff['role'] != role
            or not ({causal, *refs, *analytic, *validation, *audit, body['task_contract']['evidence_ref']} <= cards.keys())
            or (role in ('planner','analyst') and (audit or validation))
            or any(card['kind'] not in expected_kinds[role] or card['truncated'] is not False
                   or type(card['id']) is not int or not 1 <= card['id'] <= 1024 for card in cards.values())
            or {card['id'] for card in native} != analytic
            or (role != 'planner' and (len(native) != 6 or
                {card['data_excerpt']['action']['procedure'] for card in native} != set(contract.procedures)))
            or sum(encoded_view_bytes(card) for card in native) > analytic_limit(role)):
        raise RecoveryRequired('Quote cloud handoff scope or analytic envelope exceeded')
    encoded, tools = packet(CAPACITY_POLICY, body, schema)
    if len(encoded) > min(INPUT, bound):
        raise RecoveryRequired('Exact cloud wire capacity exceeded')
    return body, contract, encoded, tools


def bound_profile(loop, cfg):
    from rea_multistage import CAPACITY_PROJECTION, PHASES

    models = loop.model
    case = cfg.get('acceptance') or cfg.get('capacity_case')
    if (loop.master.digest != TARGET or loop.contract.digest != CONTRACT or loop.goal != GOAL
            or cfg.get('context_projection') != CAPACITY_PROJECTION
            or set(models.assignments) != set(PHASES) or models.limits != dict.fromkeys(PHASES, 1)
            or OP not in loop.coordinator.registry.manifest
            or loop.coordinator.journal.run(loop.coordinator.run_id)['budgets']['tokens'] != TOKEN_BUDGET):
        raise RecoveryRequired('Cloud reference role, operation or budget profile differs')
    bounds = certificate(case)
    adapters = [models.expected(role) for role in PHASES]
    adapter_type = OAuthReferenceAdapter if 'quote_oauth' in cfg else OfflineReferenceAdapter
    if (not bounds['passed'] or cfg['cloud_reference'] != bounds or
            any(type(a) is not adapter_type or a.role != role or a.bounds != bounds
                or models.assignments[role][0] != role or a.account != adapters[0].account
                for role, a in zip(PHASES, adapters))):
        raise RecoveryRequired('Cloud reference preflight identity differs')
    if adapter_type is OAuthReferenceAdapter:
        if any(a.access.proof != cfg['quote_oauth'] for a in adapters) or loop.tools.ida or loop.tools.sandbox:
            raise RecoveryRequired('Live quote OAuth account, authority or native tool scope differs')


def configure(tools, case, consent, connections):
    """Build the real coordinator configuration without creating a RUN."""
    from rea_multistage import PHASES
    if set(connections) != set(PHASES):
        raise RecoveryRequired('Exactly four scripted connections are required')
    return _configure(tools,case,consent,lambda r,b:OfflineReferenceAdapter(r,consent,b,connections[r]))


def configure_oauth(tools, case, consent, access):
    """Opt-in live configuration. No DB, model dispatch, or catalogue lookup here."""
    from rea_agent_tools import AgentTools

    if type(tools) is not AgentTools or tools.ida is not None or tools.sandbox is not None:
        raise RecoveryRequired('Live quote profile requires the pinned local static Ghidra adapter')
    if type(access) is not QuoteOAuthAccess:
        raise RecoveryRequired('Bound OAuth access is required')
    return _configure(tools,case,consent,lambda r,b:OAuthReferenceAdapter(r,consent,b,access),access.proof)


def _configure(tools, case, consent, adapter, oauth=None):
    from rea_durable_analysis import configuration_for, registry_for
    from rea_multistage import CAPACITY_PROJECTION, PHASES, WORKFLOW
    from rea_quality_routing import register_routing_operations
    from rea_role_models import RoleModels

    # The outer configuration binds the case and the four role identities.
    pinned_case = {k: v for k, v in case.items() if k not in ('role_policy', 'role_models')}
    bounds = certificate(pinned_case)
    if (not bounds['passed']
            or consent != CloudConsent(TARGET, allow_goal=True, allow_excerpts=True, allow_task_scope=True)):
        raise RecoveryRequired('Cloud reference preflight or consent did not pass')
    models = RoleModels({role: (role, adapter(role,bounds)) for role in PHASES}, dict.fromkeys(PHASES, 1))
    registry = registry_for(tools, models, claim_profile=case['claim_validator'],
        numerical_adjudication=case['numerical_adjudication'], context_policy=case['context_policy'])
    register_routing_operations(registry, receipt_version=2)
    configuration = dict(configuration_for(tools, models, GOAL, task_contract=case['task_contract']),
        workflow=WORKFLOW, context_projection=CAPACITY_PROJECTION, native_dispatch_limit=6,
        context_policy=case['context_policy'], numerical_adjudication=case['numerical_adjudication'],
        multistage_prompt=case['multistage_prompt'], claim_validator=case['claim_validator'],
        cloud_reference=bounds, capacity_case=pinned_case, role_models=models.pin)
    operations = ['agent.decision', 'analysis.ghidra_decompile', 'core.claim_decode',
                  'core.binary_observe', 'core.claim_verify', OP]
    if oauth is not None:
        configuration['quote_oauth'] = oauth
    authority = Authority('quote-reference-offline' if oauth is None else 'quote-reference-oauth',
                          {'local': {'operations': operations, 'privileges': ['user']}})
    return models, registry, authority, configuration


class _ReferenceAdapter:
    context, output_tokens, max_calls = CONTEXT, RESERVATION, 1
    model = MODEL

    def __init__(self, role, consent, bounds):
        self.role = role
        self.consent = consent
        self.bounds = bounds
        self.request_timeout, self.output_ceiling = LIMITS[role]
        self.calls = 0
        self.observer = local()

    @contextmanager
    def observing(self, callback):
        prior = getattr(self.observer, 'callback', None)
        self.observer.callback = callback
        try:
            yield
        finally:
            self.observer.callback = prior

    @property
    def identity(self):
        return dict(provider='chatgpt', model=MODEL, transport=self.transport, mode=self.mode,
                    role=self.role, account=dict(self.account), reasoning_requested=EFFORT,
                    timeout=self.request_timeout, local_output_ceiling=self.output_ceiling,
                    consent=dict(vars(self.consent)), certificate=fingerprint(self.bounds), receipt_schema=RECEIPT,
                    definite_provider_rejection_receipt=True)

    def admit_input(self, messages, schema):
        bound = next(phase['upper_input_bytes'] for phase in self.bounds['phases'] if phase['role']==self.role)
        return admitted_packet(self.consent, self.role, messages, schema, bound)

    def wire_identity(self, messages, schema):
        _, _, wire, _ = self.admit_input(messages, schema)
        return dict(wire_sha256=hashlib.sha256(wire).hexdigest(), wire_bytes=len(wire),
                    authoritative_schema=fingerprint(schema))

    def decision_admission(self, coordinator, messages, schema):
        from rea_context import messages as serialize
        from rea_decision_repair import validate_decision
        from rea_multistage import CAPACITY_POLICY

        frozen = coordinator.journal.load_checkpoint(coordinator.run_id,
                    'decision-response/decision/'+self.role+'/0/input')
        if frozen is None:
            raise RecoveryRequired('No frozen reference decision input')
        frozen = frozen['result']
        if (messages != serialize(CAPACITY_POLICY, frozen['inputs']) or schema != frozen['schema']
                or fingerprint(frozen['context_manifest']) != frozen['context_manifest_sha256']):
            raise RecoveryRequired('Cloud request differs from the frozen input')
        body, contract, wire, _ = self.admit_input(messages, schema)
        identity = dict(authoritative_schema=fingerprint(schema), wire_sha256=hashlib.sha256(wire).hexdigest(),
                        wire_bytes=len(wire))
        if frozen['context_manifest'].get('cloud_wire') != identity:
            raise RecoveryRequired('No matching frozen cloud wire identity')
        constraints = body['decision_constraints']
        handoff = body['phase_handoff']
        analytical = [r['evidence_ref'] for r in handoff['analytical_evidence']] + handoff['validation_refs']

        def admission(value):
            validate_decision(value, schema, constraints['required_evidence_refs'],
                constraints['allowed_actions'], contract, claim_evidence_refs=analytical)
            if self.role=='planner' and (len(value['actions'])!=6 or
                    {action['procedure'] for action in value['actions']}!=set(contract.procedures)):
                raise ValueError('Planner must cover all six distinct fixture procedures')

        return dict(identity, role=self.role, manifest=frozen['context_manifest_sha256']), admission

    def complete(self, messages, schema=None, *, tools=None, check=lambda: None, timeout=None):
        if tools or self.calls:
            raise RecoveryRequired('Duplicate dispatch or execution tool in decision-only profile')
        _, _, wire, definitions = self.admit_input(messages, schema)
        started = time.monotonic()
        timeout = min(timeout or self.request_timeout, self.request_timeout)
        adapter = self

        class Request(ResponsesTransport):
            decision_only = True
            model, account_id = MODEL, adapter.account_binding['account_id']
            account_binding = adapter.account_binding
            store = adapter.credentials
            active_socket = connection = None
            actual_model, first_text = '', None
            connection_received = model_received = chunk_received = _Signal()

            def __init__(self):
                self.started, self.timeout = started, timeout
                self.native_groups, self.pieces = {}, []
                self.provenance = dict(phase='prepared', wire_sha256=hashlib.sha256(wire).hexdigest(),
                    wire_bytes=len(wire), requested_reasoning=EFFORT, account=dict(adapter.account))

            def request_body(self, *_):
                return wire

            def connection_for_request(self):
                return adapter.open_connection(super().connection_for_request)

            def check(self):
                check()
                if time.monotonic() - started >= timeout:
                    raise TimeoutError('Cloud decision timeout')

            def provider_event(self, event):
                self.provenance.update(event)
                adapter.observer.callback(dict(self.provenance))

            def capture_response_metadata(self, response):
                from rea_usage_measurement import SCHEMA
                raw = response.get('usage') or {}
                i, o, total = (raw.get(k) for k in ('input_tokens', 'output_tokens', 'total_tokens'))
                reasoning = (raw.get('output_tokens_details') or {}).get('reasoning_tokens')
                if (any(type(n) is not int or n < 0 for n in (i, o, total)) or i+o != total
                        or reasoning is not None and (type(reasoning) is not int or not 0 <= reasoning <= o)
                        or response.get('model') != MODEL or not response.get('id')):
                    raise InferenceUnresolved('Unverified cloud terminal usage/identity', self.provenance)
                reported = (response.get('reasoning') or {}).get('effort')
                self.terminal = dict(schema=RECEIPT, model=MODEL, phase='response.completed',
                    response_id=response['id'], provider_reasoning=reported,
                    usage=dict(input_tokens=i, output_tokens=o, total_tokens=total,
                        output_tokens_details=dict(reasoning_tokens=reasoning)),
                    usage_measurement=dict(schema=SCHEMA, input='provider_reported', output='provider_reported',
                        reasoning=dict(state='unavailable' if reasoning is None else 'exact', value=reasoning,
                                       source='responses.usage.output_tokens_details.reasoning_tokens')),
                    provenance=dict(self.provenance))
                self.output = response.get('output')
                self.provider_event(dict(phase='terminal_verified', terminal_receipt=self.terminal))

        if not getattr(self.observer, 'callback', None):
            raise RecoveryRequired('Durable v2 observer required')
        self.calls += 1
        request = Request()
        try:
            text, calls = request.model_round(messages, definitions, require_tools=True)
            self.confirm_result_account()
        except ProviderRejected as exc:
            if not hasattr(request, 'terminal'):
                raise
            raise NegativeInference(str(exc), dict(provenance=request.provenance)) from exc
        response = dict(model=MODEL, transport=self.identity, usage=request.terminal['usage'],
                        provenance=request.provenance, elapsed=round(time.monotonic()-started, 3))
        try:
            if request.terminal['provider_reasoning'] != EFFORT:
                raise ValueError('Provider did not confirm the requested reasoning setting')
            if request.terminal['usage']['output_tokens'] > self.output_ceiling:
                raise ValueError('Local terminal output acceptance ceiling exceeded')
            if (text or not isinstance(request.output,list)
                    or any(item['type'] not in ('reasoning','function_call') for item in request.output)
                    or len(calls)!=1 or calls[0]['function']['name']!='submit_decision'):
                raise ValueError('Expected one non-executable decision submission')
            request.provenance['submission_call_id']=calls[0]['id']
            args = calls[0]['function']['arguments']
            if len(args.encode()) > 16384:
                raise ValueError('Decision submission is over the UTF-8 limit')
            response['value'] = unique_json(args)
            validate(response['value'], schema)
        except (ValueError, TypeError) as exc:
            raise NegativeInference(str(exc), response) from exc
        return response


class OfflineReferenceAdapter(_ReferenceAdapter):
    transport, mode = PROFILE, 'offline-only'

    def __init__(self, role, consent, bounds, connection):
        super().__init__(role,consent,bounds)
        self.connection = connection
        self.account = self.account_binding = {'account_id': 'scripted-fixture', 'scope': 'offline-only'}
        self.credentials = self

    def open_connection(self, _):
        return self.connection()

    def confirm_result_account(self):
        pass

    @staticmethod
    def token(account_id, *, expected):
        if (account_id != 'scripted-fixture' or expected !=
                {'account_id': 'scripted-fixture', 'scope': 'offline-only'}):
            raise RecoveryRequired('Only the scripted account is enabled')
        return 'SCRIPTED_NO_AUTHORIZATION'


class QuoteOAuthAccess:
    """A fresh catalogue observation for the explicitly authorized existing account."""
    def __init__(self, store, expected_account_sha256, consent):
        if (not isinstance(store,ChatGPTStore) or not re.fullmatch(r'[0-9a-f]{64}',expected_account_sha256)
                or consent != CloudConsent(TARGET,True,True,True)):
            raise RecoveryRequired('Live quote account reference and transfer consent required')
        binding = store.binding()
        if fingerprint(binding) != expected_account_sha256 or binding['resource'] != RESOURCE:
            raise RecoveryRequired('Pinned historical OAuth account, client or resource differs')
        entries = [row for row in store.models(binding) if row['slug']==MODEL]
        if len(entries)!=1 or EFFORT not in [level.get('effort') for level in
                entries[0].get('supported_reasoning_levels',[]) if isinstance(level,dict)]:
            raise RecoveryRequired('The bound OAuth catalogue does not advertise GPT-6.2 Sol High')
        self.store, self.binding, self.consent = store, binding, consent
        self.observed_at = time.time()
        self.proof = dict(schema=LIVE_PROFILE,account_sha256=expected_account_sha256,
            catalogue_model=MODEL, catalogue_entry_sha256=fingerprint(entries[0]), reasoning=EFFORT,
            resource=RESOURCE, observed_at=self.observed_at, mode='one-isolated-reference')

    def confirm(self):
        if time.time()-self.observed_at > 1800 or fingerprint(self.binding)!=self.proof['account_sha256']:
            raise RecoveryRequired('OAuth catalogue observation expired or binding changed')
        self.store.assert_binding(self.binding)


class OAuthReferenceAdapter(_ReferenceAdapter):
    transport, mode = LIVE_PROFILE, 'account-backed-reference'

    def __init__(self, role, consent, bounds, access):
        if type(access) is not QuoteOAuthAccess or access.consent!=consent:
            raise RecoveryRequired('Pinned OAuth consent required')
        super().__init__(role,consent,bounds)
        self.access = access
        self.credentials, self.account_binding = access.store, access.binding
        self.account = {'account_sha256':access.proof['account_sha256'], 'resource':RESOURCE}

    def open_connection(self, connect):
        self.access.confirm()
        return connect()

    def confirm_result_account(self):
        self.access.confirm()
