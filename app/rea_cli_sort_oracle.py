"""Independent expected behavior for the explicitly enrolled Klib sort fixture."""
import re

ORACLE = 'rea.sort-cli-python-oracle/1'
ERROR = b'invalid-batch\n'
LIMITS = (1, 512, 2**32 - 1)
ROW = re.compile(rb'(0|[1-9][0-9]*):(-?[1-9][0-9]*|0):([0-3])')


def parse_argv(argv):
    if len(argv) != len(LIMITS) or any(re.fullmatch(r'[0-9]+', arg) is None for arg in argv):
        return None
    values = tuple(map(int, argv))
    return values if all(value <= limit for value, limit in zip(values, LIMITS)) else None


def expected(argv):
    """Retain the historical fixture oracle, using Python sorting over typed records."""
    values = parse_argv(argv)
    if values is None:
        return 2, (), ERROR
    _, count, state = values
    weights = (2, 1, 3, 1) * 2

    def next_word():
        nonlocal state
        state = (1664525 * state + 1013904223) % 2**32
        return state

    rows = []
    for index in range(count):
        team = (next_word() >> 23) & 3
        marks = [(next_word() >> 16) % 101 for _ in range(4)]
        points = sum(mark * weight for mark, weight in zip(marks, weights[team:team+4]))
        points += -5 * marks.count(0) + 3 * sum(mark >= 90 for mark in marks)
        rows.append((index, points, team))
    return 0, tuple(sorted(rows, key=order_key)), b''


def order_key(row):
    index, points, team = row
    return -points, team, index


def encode(rows):
    return b''.join(f'{index}:{points}:{team}\n'.encode('ascii') for index, points, team in rows)


def compare_rows(actual, expected_rows):
    """Check syntax, membership, exact field associations and the complete sort order."""
    lines = actual.split(b'\n')
    matches = [ROW.fullmatch(line) for line in lines[:-1]]
    if lines[-1] or any(match is None for match in matches):
        return dict(format=False, unique=False, records=False, order=False)
    try:
        rows = [tuple(map(int, match.groups())) for match in matches]
    except ValueError:
        return dict(format=False, unique=False, records=False, order=False)
    return dict(format=True, unique=len({row[0] for row in rows}) == len(rows),
                records=sorted(rows) == sorted(expected_rows),
                order=all(order_key(a) <= order_key(b) for a, b in zip(rows, rows[1:])))
