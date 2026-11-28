"""Versioned reservation for GUI role inference. All planning is local and read-only."""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib

POLICY = 'rea.role-request-budget/1'
_current_reservation = ContextVar('rea_model_request_reservation', default=None)


def plan(adapter, messages, schema, slot):
    provider = adapter.identity['provider']
    describe = getattr(adapter, 'describe_decision_request', None)
    if callable(describe):
        body, output, framing = describe(messages, schema)
        return dict(policy=POLICY, slot=slot, provider=provider, model=adapter.model,
                    basis='serialized_utf8_upper_estimate', request_sha256=hashlib.sha256(body).hexdigest(),
                    input_bytes=len(body), framing_tokens=framing, requested_output_tokens=output,
                    tokens=len(body) + framing + output)
    # Older cloud seams do not send an output cap. Retain their conservative
    # allowance per candidate and distinguish it from measured or capped usage.
    return dict(policy=POLICY, slot=slot, provider=provider, model=adapter.model,
                basis='legacy_uncapped_transport_allowance', requested_output_tokens=None,
                tokens=2 * (adapter.context + adapter.output_tokens))


@contextmanager
def reservation_scope(reservation):
    token = _current_reservation.set(reservation)
    try:
        yield
    finally:
        _current_reservation.reset(token)


def wire_reservation(request_sha256, provider):
    reservation = _current_reservation.get()
    if reservation is not None:
        if reservation.get('provider') != provider or reservation.get('request_sha256') != request_sha256:
            from rea_task_store import RecoveryRequired
            raise RecoveryRequired('Serialized request changed after durable budget reservation')
        return reservation
