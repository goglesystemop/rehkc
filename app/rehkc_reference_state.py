"""Read the durable reference journal without opening a writer or acquiring a lease."""
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3

from rea_lab_platform import get_platform
from rea_operations import fingerprint
from rea_reference_analysis import REPORT, SCHEMA


TABLES = {'durable_runs', 'durable_tasks', 'durable_checkpoints', 'evidence'}
TASKS = {'reference/ghidra', 'reference/frida', 'reference/x64dbg', 'debug/correlation'}
TASK_STATES = {'waiting', 'running', 'completed', 'failed', 'unknown', 'approval_required'}
RUN_STATES = TASK_STATES | {'paused', 'resuming', 'cancelled'}


@contextmanager
def _reader(path):
    path = Path(path).absolute()
    descriptor = get_platform().storage.open_file(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    os.close(descriptor)
    # Read a consistent snapshot even if the coordinator is committing another stage.
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=.025)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.execute('BEGIN')
        yield connection


def _transient(error):
    code = getattr(error, 'sqlite_errorcode', -1)
    return ((code & 0xff) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
            or code == getattr(sqlite3, 'SQLITE_READONLY_ROLLBACK', -2))


def _run(connection):
    schema = dict(connection.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view')"))
    if any(schema.get(table) not in (None, 'table') for table in TABLES):
        raise ValueError('Invalid reference state schema')
    if 'durable_runs' not in schema:
        if set(schema) <= {'evidence'}:
            return None
        raise ValueError('Database is not a reference state journal')
    rows = connection.execute('SELECT id,state,target,config,document FROM durable_runs LIMIT 2').fetchall()
    if not rows:
        return None
    if len(rows) != 1 or not TABLES <= schema.keys():
        raise ValueError('Expected one reference run and its state tables')
    row = rows[0]
    document = json.loads(row['document'])
    config = document.get('configuration') if isinstance(document, dict) else None
    workflow = config.get('configuration') if isinstance(config, dict) else None
    if not isinstance(workflow, dict) or workflow.get('workflow') != SCHEMA:
        raise ValueError('Database is not a reference analysis run')
    target_path = document.get('path')
    if (not isinstance(target_path, str) or not Path(target_path).is_absolute()
            or not isinstance(row['id'], str) or not re.fullmatch('[a-f0-9]{32}', row['id'])
            or not isinstance(row['target'], str) or not re.fullmatch('[a-f0-9]{64}', row['target'])
            or row['state'] not in RUN_STATES or row['config'] != fingerprint(config)):
        raise ValueError('Reference run metadata is invalid')
    return row, target_path


def _tasks(connection, run_id):
    result = {}
    for row in connection.execute('SELECT id,state,attempts,receipt,error FROM durable_tasks WHERE run=?', (run_id,)):
        name = row['id']
        if (name not in TASKS or row['state'] not in TASK_STATES
                or type(row['attempts']) is not int or row['attempts'] < 0
                or (row['receipt'] is not None and not _is_ref(row['receipt']))
                or (row['error'] is not None and not isinstance(row['error'], str))):
            raise ValueError('Invalid reference task state')
        result[name] = {key: row[key] for key in ('state', 'attempts', 'receipt', 'error')}
    return result


def _is_ref(ref):
    return type(ref) is int and 0 < ref < 2 ** 63


def _evidence(connection, run, ref):
    if not _is_ref(ref):
        raise ValueError('Invalid evidence reference')
    row = connection.execute(
        'SELECT id,agent,kind,payload,parents,digest,timestamp_ns,thread_id FROM evidence '
        'WHERE run=? AND target=? AND id=?', (run['id'], run['target'], ref)
    ).fetchone()
    if row is None:
        raise ValueError('Evidence is missing from this reference run')
    payload = row['payload']
    if not isinstance(payload, str) or hashlib.sha256(payload.encode()).hexdigest() != row['digest']:
        raise ValueError('Reference evidence payload hash does not match')
    parents = json.loads(row['parents'])
    if not isinstance(parents, list) or any(not _is_ref(parent) or parent >= ref for parent in parents):
        raise ValueError('Reference evidence has invalid parents')
    result = {key: row[key] for key in ('id', 'agent', 'kind', 'timestamp_ns', 'thread_id')}
    return dict(result, payload=json.loads(payload), parents=parents)


def _report(connection, run):
    checkpoint = connection.execute(
        'SELECT revision,payload,digest FROM durable_checkpoints WHERE run=? AND key=? '
        'ORDER BY revision DESC LIMIT 1', (run['id'], REPORT)
    ).fetchone()
    if checkpoint is None:
        if run['state'] == 'completed':
            raise ValueError('Completed reference run is missing its report checkpoint')
        return None
    value = json.loads(checkpoint['payload'])
    expected = dict(run=run['id'], target=run['target'], config=run['config'],
                    key=REPORT, revision=checkpoint['revision'])
    if (not isinstance(value, dict) or any(value.get(key) != val for key, val in expected.items())
            or fingerprint(value) != checkpoint['digest']):
        raise ValueError('Reference report checkpoint integrity/configuration mismatch')
    state = value.get('state')
    report = state.get('result') if isinstance(state, dict) else None
    if (not isinstance(report, dict) or report.get('schema') != SCHEMA
            or report.get('run_id') != run['id'] or report.get('target_sha256') != run['target']
            or report.get('status') not in ('verified', 'partial', 'conflict')
            or not isinstance(report.get('scope'), dict)
            or not isinstance(report.get('evidence_refs'), dict)
            or not isinstance(report.get('failures'), list)
            or any(not isinstance(failure, dict) for failure in report['failures'])):
        raise ValueError('Invalid reference report')
    refs = [*report['evidence_refs'].values(), *(failure.get('evidence_ref') for failure in report['failures'])]
    if any(not _is_ref(ref) for ref in refs):
        raise ValueError('Invalid reference report evidence links')
    report_ref = report.get('report_evidence')
    record = _evidence(connection, run, report_ref)
    if (record['kind'] != 'reference_report' or set(record['parents']) != set(refs)
            or record['payload'] != {key: value for key, value in report.items() if key != 'report_evidence'}):
        raise ValueError('Reference report evidence is inconsistent with its checkpoint')
    for ref in set(refs):
        _evidence(connection, run, ref)
    return report


def read_state(path, *, with_report=False):
    """Return the single run's committed progress, or None while it is unavailable."""
    try:
        with _reader(path) as connection:
            entry = _run(connection)
            if entry is None:
                return None
            run, target_path = entry
            return dict(run_id=run['id'], state=run['state'], target_sha256=run['target'],
                        target_path=target_path, tasks=_tasks(connection, run['id']),
                        report=_report(connection, run) if with_report else None)
    except FileNotFoundError:
        return None
    except sqlite3.Error as error:
        if _transient(error):
            return None
        raise ValueError('Cannot read the reference state journal') from error
    except (OSError, TypeError) as error:
        raise ValueError('Invalid reference state journal') from error


def read_evidence(path, run_id, ref):
    """Read a hashed evidence payload belonging to the selected run and target."""
    try:
        with _reader(path) as connection:
            entry = _run(connection)
            if entry is None or entry[0]['id'] != run_id:
                raise ValueError('Reference run is unavailable in this journal')
            return _evidence(connection, entry[0], ref)
    except (OSError, TypeError, sqlite3.Error) as error:
        raise ValueError('Cannot read reference evidence') from error
