"""Opt-in flexible decision admission for the sealed sort ELF. Scripted I/O only."""
from contextlib import contextmanager
from copy import deepcopy
import threading
import time

from rea_chatgpt import ResponsesTransport
from rea_cloud_adapter import _Signal
from rea_cloud_reference import unique_json
from rea_context import messages as serialize
from rea_flexible_capacity import check_token_capacity, report_usage
from rea_inference import InferenceUnresolved, ProviderRejected
from rea_inference_receipts import NegativeInference, SCHEMA as RECEIPT
from rea_operations import fingerprint
from rea_sort_elf_capacity import verify_offline_wire
import rea_sort_elf_preflight as elf
from rea_static_evidence import require
from rea_task_store import RecoveryRequired
from rea_usage_measurement import SCHEMA as USAGE

SCHEMA = 'rea.sort-elf-flexible-oauth/1'
ACCOUNT = {'account_id': 'scripted-flexible', 'scope': 'offline-only'}


class FlexibleOAuthDecisionAdapter:
    """Use the legacy HTTP/SSE parser, with separate outcome and soft budget checks."""
    def __init__(self, role, *, data, certificate, certificate_sha256, handoffs, fixture_connection):
        require(role.capability.provider == 'chatgpt' and role.capability.model == elf.MODEL
                and role.reasoning == elf.EFFORT, 'Role/provider/reasoning differs from the sealed ELF wire')
        require(role.capability.source == 'offline_fixture' and callable(fixture_connection)
                and role.call_limit == 1, 'Flexible ELF transport is limited to a one-call offline fixture')
        self.role = role
        self.model = role.capability.model
        # Metering may reserve this amount per request. It is not a terminal acceptance threshold.
        self.context, self.output_tokens = role.input_target, role.output_target
        self.max_calls, self.request_timeout = role.call_limit, role.request_timeout
        self.data, self.certificate, self.handoffs = deepcopy((data, certificate, handoffs))
        self.certificate_sha256 = certificate_sha256
        self.body = elf.build(role.role, self.data, self.handoffs)
        self.schema = elf.decision_schema(role.role)
        self.messages = serialize(elf.SYSTEM, self.body)
        self._check(self.messages, self.schema)
        self._fixture_connection = fixture_connection
        self.calls = 0
        self._lock = threading.Lock()
        self.observer = threading.local()

    @property
    def identity(self):
        return dict(provider='chatgpt', model=self.model, mode='scripted_offline', transport=SCHEMA,
                    role_capacity=self.role.document(), certificate=self.certificate_sha256,
                    wire_request=fingerprint(self.messages), external_transfer=False,
                    receipt_schema=RECEIPT, definite_provider_rejection_receipt=True)

    @contextmanager
    def observing(self, callback):
        previous = getattr(self.observer, 'callback', None)
        self.observer.callback = callback
        try:
            yield
        finally:
            self.observer.callback = previous

    def _check(self, messages, schema):
        require(messages == self.messages and schema == self.schema, 'Frozen role request or schema differs')
        return verify_offline_wire(self.role.role, self.data, self.certificate, self.body, self.handoffs,
                                   trusted_certificate_sha256=self.certificate_sha256)

    def decision_admission(self, coordinator, messages, schema):
        wire = self._check(messages, schema)
        config = coordinator.journal.run(coordinator.run_id)['document']['configuration']['configuration']
        if config.get('flexible_capacity') != {'schema': SCHEMA, 'target': elf.TARGET,
                                               'certificate': self.certificate_sha256, 'external_transfer': False}:
            raise RecoveryRequired('Flexible capacity policy is not pinned to this run')
        view = self.body['evidence']
        visible = set().union(*(view[k] for k in ('facts', 'cli', 'discovery', 'gaps', 'handoffs')))
        required = self.body['decision_constraints']['required_evidence_refs']

        def admit(value):
            elf._admit_decision(self.role.role, value, visible, required)

        return dict(role=self.role.role, wire_sha256=elf.sha(wire),
                    policy=fingerprint(self.role.document()), schema=fingerprint(schema)), admit

    @staticmethod
    def token(account_id, *, expected):
        if account_id != ACCOUNT['account_id'] or expected != ACCOUNT:
            raise RecoveryRequired('Scripted account required')
        return 'SCRIPTED_NO_AUTHORIZATION'

    def complete(self, messages, schema=None, *, tools=None, check=lambda: None, timeout=None):
        if tools or not getattr(self.observer, 'callback', None):
            raise RecoveryRequired('Durable, decision-only adapter authorization required')
        wire = self._check(messages, schema)
        _, definitions = elf.packet(elf.SYSTEM, self.body, schema)
        adapter = self
        started = time.monotonic()
        deadline = min(timeout, self.request_timeout) if timeout is not None else self.request_timeout

        class Request(ResponsesTransport):
            decision_only = True
            model, account_id, account_binding = adapter.model, ACCOUNT['account_id'], dict(ACCOUNT)
            store = adapter
            active_socket = connection = first_text = None
            actual_model = ''
            connection_received = model_received = chunk_received = _Signal()

            def __init__(self):
                self.started, self.timeout = started, deadline
                self.native_groups, self.pieces = {}, []
                self.provenance = dict(phase='prepared', wire_sha256=elf.sha(wire), wire_bytes=len(wire),
                                       requested_reasoning=adapter.role.reasoning, mode='scripted_offline')

            def request_body(self, *_args):
                return wire

            def connection_for_request(self):
                return adapter._fixture_connection()

            def check(self):
                check()
                if time.monotonic() - started >= deadline:
                    raise TimeoutError('Flexible decision execution deadline expired')

            def provider_event(self, event):
                self.provenance.update(event)
                adapter.observer.callback(dict(self.provenance))

            def capture_response_metadata(self, response):
                if response.get('status') != 'completed' or response.get('model') != adapter.model or not response.get('id'):
                    raise InferenceUnresolved('Unverified flexible terminal identity', self.provenance)
                usage = response.get('usage') or {}
                try:
                    capacity = report_usage(adapter.role, usage, time.monotonic() - started, len(wire))
                except (ValueError, TypeError, AttributeError) as error:
                    raise InferenceUnresolved('Missing or invalid flexible terminal usage', self.provenance) from error
                exact = capacity['reasoning_tokens']
                measured = {key: capacity[key] for key in ('input_tokens', 'output_tokens', 'total_tokens')}
                measured['output_tokens_details'] = dict(reasoning_tokens=exact)
                terminal = dict(schema=RECEIPT, model=adapter.model, phase='response.completed',
                    response_id=response['id'], provider_reasoning=(response.get('reasoning') or {}).get('effort'),
                    usage=measured, capacity=capacity, provenance=dict(self.provenance),
                    usage_measurement=dict(schema=USAGE, input='provider_reported', output='provider_reported',
                        reasoning=dict(state='unavailable' if exact is None else 'exact', value=exact,
                                       source='responses.usage.output_tokens_details.reasoning_tokens')))
                self.terminal, self.output = terminal, response.get('output')
                self.provider_event(dict(phase='terminal_verified', terminal_receipt=terminal))

        with self._lock:
            if self.calls >= self.max_calls:
                raise RecoveryRequired('Flexible role POST already attempted; no retry')
            self.calls += 1
        request = Request()
        try:
            text, calls = request.model_round(messages, definitions, require_tools=True)
        except ProviderRejected as error:
            if not hasattr(request, 'terminal'):
                raise
            raise NegativeInference(str(error), dict(provenance=request.provenance)) from error
        terminal = request.terminal
        usage = terminal['usage']
        response = dict(model=self.model, transport=self.identity, usage=usage, capacity=terminal['capacity'],
                        provenance=request.provenance, elapsed=terminal['capacity']['elapsed_seconds'])
        try:
            require(terminal['provider_reasoning'] == self.role.reasoning, 'Provider reasoning identity differs')
            check_token_capacity(self.role, usage['input_tokens'], usage['output_tokens'])
            require(not text and isinstance(request.output, list)
                    and all(isinstance(item, dict) and item.get('type') in ('reasoning', 'function_call')
                            for item in request.output)
                    and len(calls) == 1 and calls[0]['function']['name'] == 'submit_decision',
                    'Expected one non-executable decision submission')
            args = calls[0]['function']['arguments']
            require(len(args.encode()) <= 16384, 'Decision JSON bytes exceed local parsing limit')
            request.provenance['submission_call_id'] = calls[0]['id']
            response['value'] = unique_json(args)
            from rea_model_adapter import validate
            validate(response['value'], schema)
        except (ValueError, TypeError, AttributeError) as error:
            raise NegativeInference(str(error), response) from error
        return response
