"""Opt-in measurement semantics; legacy /1 and /2 usage remains unchanged."""
import copy
from rea_inference import InferenceUnresolved

SCHEMA = 'rea.usage-measurement/1'


def sdk_usage(stats, fragments):
    numbers = [stats.get(k) for k in ('promptTokensCount', 'predictedTokensCount', 'totalTokensCount')]
    if any(type(n) is not int or n < 0 for n in numbers) or numbers[0] + numbers[1] != numbers[2]:
        raise InferenceUnresolved('Missing or contradictory SDK terminal usage')
    approx = sum(f['tokensCount'] for f in fragments if f['reasoningType'] == 'reasoning')
    # Fragment counts are documented estimates, including the zero case.
    measurement = dict(schema=SCHEMA, input='provider_reported', output='provider_reported',
        reasoning=dict(state='approximate' if fragments else 'unavailable',
            value=approx if fragments else None, source='sdk.fragment.tokensCount'))
    usage = dict(input_tokens=numbers[0], output_tokens=numbers[1], total_tokens=numbers[2],
        output_tokens_details=dict(reasoning_tokens=None))
    return usage, measurement


def reasoning_measurement(terminal):
    """Validate only explicitly versioned terminals; never reinterpret old rows."""
    m = terminal.get('usage_measurement')
    if m is None:
        return terminal['usage']['output_tokens_details']['reasoning_tokens'], None
    if m.get('schema') != SCHEMA or m.get('input') != 'provider_reported' or m.get('output') != 'provider_reported':
        raise InferenceUnresolved('Unsupported usage measurement contract')
    r = m.get('reasoning', {}); value = r.get('value'); state = r.get('state')
    if state not in ('exact', 'approximate', 'unavailable'):
        raise InferenceUnresolved('Invalid reasoning measurement state')
    if state == 'unavailable':
        if value is not None: raise InferenceUnresolved('Unavailable reasoning has a value')
    elif type(value) is not int or value < 0:
        raise InferenceUnresolved('Invalid reasoning measurement')
    exact = terminal['usage']['output_tokens_details']['reasoning_tokens']
    if exact != (value if state == 'exact' else None):
        raise InferenceUnresolved('Approximate/missing reasoning promoted to exact usage')
    if state == 'exact' and value > terminal['usage']['output_tokens']:
        raise InferenceUnresolved('Reasoning usage exceeds output')
    return exact, copy.deepcopy(m)
