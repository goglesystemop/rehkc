"""Read-only invariants for the real W3-D repeated-resume proof."""
import sqlite3
from pathlib import Path

from rea_operations import fingerprint


TABLES = ('evidence', 'durable_tasks', 'durable_attempts',
          'durable_checkpoints', 'durable_imports')


def snapshot(path, run_id):
    connection = sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute('BEGIN')
        run = dict(connection.execute('SELECT * FROM durable_runs WHERE id=?', (run_id,)).fetchone())
        if run['state'] != 'completed':
            raise AssertionError('Repeated resume requires a completed run')
        tables = {}
        for table in TABLES:
            rows = [dict(row) for row in connection.execute(
                'SELECT * FROM '+table+' WHERE run=? ORDER BY rowid', (run_id,))]
            tables[table] = dict(count=len(rows), sha256=fingerprint(rows))
        if not tables['durable_tasks']['count'] or not tables['evidence']['count']:
            raise AssertionError('Empty run is not a recovery proof')
        # Coordinator acquisition/fencing is expected to append audit history.
        # Neither that audit nor lease heartbeat changes are analysis replays.
        return dict(run_id=run_id, target=run['target'], config=run['config'],
                    state=run['state'], consumed=run['consumed'], tables=tables)
    finally:
        connection.close()


def native_snapshot(diagnostics):
    if diagnostics['truncated']:
        raise AssertionError('Truncated native diagnostics cannot prove no replay')
    operations = diagnostics['operations']
    if len(operations) != 2 or any(o['status']['state'] != 'completed' for o in operations):
        raise AssertionError('Expected completed Frida and holdout operations')
    dispatches = {o['status']['id']: sum(e['event']=='native_dispatch' for e in o['events'])
                  for o in operations}
    attaches = sum(e['event']=='frida_attached' for o in operations for e in o['events'])
    if set(dispatches.values()) != {1} or attaches != 1:
        raise AssertionError('Native dispatch/attach repeated or missing')
    return dict(sha256=fingerprint(operations), dispatches=dispatches, attaches=attaches,
                observations=sum(len(o['observations']) for o in operations))
