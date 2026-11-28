"""Holdout mathematical specification. Never imported by agent workflow code."""
def expected(x):
    units = min(20, max(0, x))
    return 30 + 10 * units - (0 if units < 5 else 2 * units) + (12 if units < 10 else 0) + 3
