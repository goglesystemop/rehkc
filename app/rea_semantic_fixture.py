"""Operator-pinned W3-D fixture and holdout contract."""
from rea_operations import fingerprint

SHA256 = 'b83449300a01f5b770fa494246c6d3958de92392882ad7eef5ca50396e2a977f'
PROFILE = 'frida-semantic-v1'
HOLDOUT = 'fixture_holdout'
HOLDOUT_KIND = 'fixture_holdout_observation'
# Controller-side models receive only a final summary of the comparison.
MIN, MAX = -(2**31), 2**31-1
CASES = ((0, 0), (2, -9), (-3, 4), (MIN, 0), (MAX, 0), (MAX, MAX),
         (MIN, MIN), (1, MAX), (-1, MIN), (0x40000000, 7), (-0x40000000, -7), (24, -72))


def verify_holdout(value, operation):
    if (value['schema']!='rea.fixture-holdout/1' or value['operation_id']!=operation
            or value['target_sha256']!=SHA256 or value['exit_code']!=0
            or value['method']!='owned-stdio-without-instrumentation'
            or value['inputs_sha256']!=fingerprint(CASES)
            or len(value['cases'])!=len(CASES)):
        raise ValueError('Invalid independent fixture receipt')
    for row, (a,b) in zip(value['cases'], CASES):
        if (not isinstance(row,list) or len(row)!=3 or any(type(x) is not int for x in row)
                or row[:2]!=[a,b] or not MIN<=row[2]<=MAX):
            raise ValueError('Unexpected independent fixture output')
