"""Read a sealed interprocedural /4 journal without constructing an executor."""
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from threading import RLock

from rea_lab_platform import get_platform
from rea_multistage import CAPACITY_PROJECTION, PHASES, WORKFLOW
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_task_store import JOURNAL_TABLES, RecoveryRequired, TaskStore, journal_schema_ready


class _EvidenceReader:
    read = EvidenceStore.read

    def __init__(self, connection):
        self.db = connection
        self.condition = RLock()


class _JournalReader:
    run = TaskStore.run
    tasks = TaskStore.tasks

    def __init__(self, connection):
        self.db = connection
        self.evidence = _EvidenceReader(connection)
        self.lock = self.evidence.condition


def _signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _check_sidecars(path):
    if any(os.path.lexists(str(path) + suffix) for suffix in ('-wal', '-shm', '-journal')):
        raise RecoveryRequired('Completed replay requires a quiescent rollback-journal database')


def _file_hash(stream):
    stream.seek(0)
    return hashlib.file_digest(stream, 'sha256').hexdigest()


@contextmanager
def _snapshot(path, database_sha256):
    path = Path(path).absolute()
    _check_sidecars(path)
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(get_platform().storage.open_file(path, flags), 'rb') as stream:
        signature = _signature(os.fstat(stream.fileno()))
        header = stream.read(100)
        if not header.startswith(b'SQLite format 3\x00'):
            raise RecoveryRequired('Completed replay requires a SQLite database')
        if header[18:20] != b'\x01\x01':
            raise RecoveryRequired('Completed replay supports SQLite rollback-journal databases only')

        def unchanged():
            _check_sidecars(path)
            if (_signature(os.fstat(stream.fileno())) != signature
                    or _signature(path.stat(follow_symlinks=False)) != signature):
                raise RecoveryRequired('Completed replay database changed during snapshot')

        unchanged()
        # Keep SQLite's normal rollback-journal shared lock and snapshot semantics.
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=0)) as db:
            db.execute('PRAGMA query_only=ON')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA temp_store=MEMORY')
            unchanged()
            data_version = db.execute('PRAGMA data_version').fetchone()[0]
            db.execute('BEGIN')
            if not journal_schema_ready(db):
                raise RecoveryRequired('Completed replay journal schema is incomplete')
            unchanged()
            actual_hash = _file_hash(stream)
            if database_sha256 is not None and actual_hash != database_sha256:
                raise RecoveryRequired('Completed replay database does not match the trusted SHA256')
            yield db, actual_hash
            if db.execute('PRAGMA data_version').fetchone()[0] != data_version or _file_hash(stream) != actual_hash:
                raise RecoveryRequired('Completed replay database changed during snapshot')
            unchanged()
        unchanged()


def _checked_checkpoints(db, run):
    checkpoints = {}
    for key, revision, payload, digest in db.execute(
            'SELECT key,revision,payload,digest FROM durable_checkpoints WHERE run=? ORDER BY key,revision', (run['id'],)):
        data = json.loads(payload)
        if (fingerprint(data) != digest or data['run'] != run['id'] or data['target'] != run['target']
                or data['config'] != run['config'] or data['key'] != key or data['revision'] != revision):
            raise RecoveryRequired('Checkpoint integrity/configuration mismatch')
        checkpoints[key] = data['state']
    return checkpoints


def _checked_evidence(journal, run):
    seen = {}
    rows = journal.evidence.read(run['id'], run['target'], provenance=True)
    if journal.db.execute('SELECT count(*) FROM evidence WHERE run=?', (run['id'],)).fetchone()[0] != len(rows):
        raise RecoveryRequired('Foreign target in completed evidence')
    for row in rows:
        parents = row['parents']
        if not isinstance(parents, list) or any(type(ref) is not int or ref not in seen for ref in parents):
            raise RecoveryRequired('Missing or foreign completed evidence parent')
        seen[row['id']] = row
    return seen


def _checked_tasks(journal, run, evidence, *, allow_reconciled=False):
    tasks = journal.tasks(run['id'])
    if not tasks or any(task['state'] != 'completed' for task in tasks.values()):
        raise RecoveryRequired('Completed run contains an unsettled task')
    if journal.db.execute('SELECT 1 FROM durable_resources WHERE run=? LIMIT 1', (run['id'],)).fetchone():
        raise RecoveryRequired('Completed run still owns an operation resource')
    reconciled = {}
    if allow_reconciled:
        for task, payload in journal.db.execute(
                "SELECT task,payload FROM durable_events WHERE run=? AND event='reconciled_complete'", (run['id'],)):
            if task in reconciled:
                raise RecoveryRequired('Repeated completed task reconciliation')
            reconciled[task] = json.loads(payload)['receipt']
    attempts = {}
    for task, number, state, ended in journal.db.execute(
            'SELECT task,attempt,state,ended FROM durable_attempts WHERE run=?', (run['id'],)):
        if (task not in tasks or state in ('waiting', 'running', 'approval_required') or ended is None
                or (state=='unknown' and (task not in reconciled or reconciled[task]!=tasks[task]['receipt']))):
            raise RecoveryRequired('Completed run contains an unsettled attempt')
        attempts.setdefault(task, set()).add(number)
    receipts = set()
    for task_id, task in tasks.items():
        row = evidence.get(task['receipt'])
        if (row is None or row['kind'] != 'operation_receipt' or row['id'] in receipts
                or row['payload']['task'] != task_id or row['payload']['spec_digest'] != task['digest']
                or row['parents'] != row['payload']['evidence_refs']):
            raise RecoveryRequired('Missing or invalid completion receipt')
        if task_id in reconciled and (reconciled[task_id]!=row['id'] or not row['payload'].get('reconciliation')):
            raise RecoveryRequired('Completed task reconciliation differs')
        count = task['attempts']
        numbers = attempts.get(task_id, set())
        if type(count) is not int or count < 1 or len(numbers) != count or min(numbers) != 1 or max(numbers) != count:
            raise RecoveryRequired('Completed task attempt history differs')
        receipts.add(row['id'])
    return tasks


def _checked_cloud_receipts(settings, final, checkpoints, evidence, tasks):
    """Match each sealed decision to the exact admitted wire and v2 receipt."""
    from rea_inference_receipts import OP

    by_role = {}
    for task in tasks.values():
        inv = task['spec']['invocation']
        if inv['operation'] != OP:
            continue
        role = inv['parameters']['profile']
        if role in by_role or task['attempts'] != 1:
            raise RecoveryRequired('Repeated cloud role inference in completed run')
        by_role[role] = task
    if set(by_role) != set(PHASES):
        raise RecoveryRequired('Completed cloud run lacks four distinct receipts')
    response_ids = set()
    for role in PHASES:
        task = by_role[role]
        cfg = settings['role_models']['assignments'][role]['model']
        frozen = checkpoints['decision-response/decision/'+role+'/0/input']['result']
        wire = frozen['context_manifest']['cloud_wire']
        binding = task['spec']['invocation']['parameters']
        if (binding['model_identity'] != fingerprint(cfg)
                or binding['admission'] != fingerprint(dict(wire, role=role, manifest=frozen['context_manifest_sha256']))
                or wire['authoritative_schema'] != fingerprint(frozen['schema'])):
            raise RecoveryRequired('Completed cloud admission identity differs')
        receipt = evidence[task['receipt']]['payload']['result']
        prefix = 'inference-v2/'+binding['request']
        terminal = checkpoints[prefix+'/terminal']['result']
        outcome = checkpoints[prefix+'/outcome']['result']
        proof = terminal['terminal']
        response = receipt['response']
        if (terminal['binding'] != binding or outcome['binding'] != binding or outcome['outcome'] != receipt
                or receipt['terminal'] != proof or receipt['decision_accepted'] is not True
                or receipt['status'] != 'decision_accepted' or receipt['acceptance_scope'] != 'caller_admission'
                or response['transport'] != cfg or proof['model'] != cfg['model']
                or proof['provider_reasoning'] != cfg['reasoning_requested']
                or proof['response_id'] in response_ids
                or proof['provenance']['wire_sha256'] != wire['wire_sha256']
                or proof['provenance']['wire_bytes'] != wire['wire_bytes']
                or response['value'] != evidence[final['decisions'][role]]['payload']['decision']):
            raise RecoveryRequired('Completed cloud terminal, usage or decision witness differs')
        response_ids.add(proof['response_id'])


def _checked_result(run, checkpoints, evidence, tasks):
    final = checkpoints['multistage-final']['result']
    adjudication = checkpoints['finite-adjudication/1']['result']
    if (final['result_schema'] != 'rea.interprocedural-result/2' or final['workflow'] != WORKFLOW
            or final['run_id'] != run['id'] or final['workflow_completed'] is not True
            or final['status'] != 'partial' or final['goal_verified'] is not False
            or set(final['decisions']) != set(PHASES) or final['model_calls'] != run['consumed']['model_calls']
            or final['adjudication'] != adjudication or final['finite_task_contract'] != adjudication['coverage']
            or adjudication['schema'] != 'rea.finite-adjudication/1'
            or adjudication['run_id'] != run['id'] or adjudication['target_sha256'] != run['target']
            or adjudication['goal_verified'] is not False):
        raise RecoveryRequired('Completed Final or adjudication identity differs')
    prior = None
    for role in PHASES:
        decision_id = final['decisions'][role]
        decision = evidence[decision_id]
        key = 'decision/' + role + '/0'
        frozen = checkpoints['decision-response/' + key + '/input']['result']
        manifest = frozen['context_manifest']
        receipt = evidence[tasks[key]['receipt']]['payload']
        if (decision['kind'] != 'agent_decision' or decision['payload']['role'] != role
                or receipt['result'] != [decision['payload']['decision'], decision_id]
                or decision_id not in receipt['evidence_refs'] or fingerprint(manifest) != frozen['context_manifest_sha256']
                or (manifest['run'], manifest['target_sha256'], manifest['role'], manifest['task'])
                != (run['id'], run['target'], role, key)):
            raise RecoveryRequired('Completed decision or its frozen context differs')
        handoff = checkpoints['multistage-phase/' + role + '/handoff']['result']
        inputs = frozen['inputs']
        roots = inputs['decision_constraints']['required_evidence_refs']
        if (fingerprint(handoff) != inputs['phase_handoff_sha256'] or handoff['body'] != inputs['phase_handoff']
                or roots != manifest['required_citation_roots'] or roots != handoff['required_refs']
                or not set(roots) <= set(decision['payload']['decision']['evidence_refs'])
                or handoff['target_sha256'] != run['target']
                or (prior is not None and handoff['body']['causal_handoff']['evidence_ref'] != prior)):
            raise RecoveryRequired('Completed decision handoff differs')
        for source in (*manifest['evidence'], *handoff['sources']):
            digest = source['sha256'] if 'sha256' in source else source['source_sha256']
            if evidence[source['id']]['source_sha256'] != digest:
                raise RecoveryRequired('Completed context source differs')
        prior = decision_id

    settings = run['document']['configuration']['configuration']
    if 'cloud_reference' in settings:
        _checked_cloud_receipts(settings, final, checkpoints, evidence, tasks)
    entry = evidence[adjudication['evidence_ref']]
    pinned_sources = adjudication['source_pins']
    if (entry['kind'] != 'finite_adjudication'
            or entry['payload'] != {key: value for key, value in adjudication.items() if key != 'evidence_ref'}
            or entry['parents'] != [source['id'] for source in pinned_sources]
            or any(evidence[source['id']]['source_sha256'] != source['sha256'] for source in pinned_sources)
            or adjudication['critic_ref'] != prior or adjudication['raw_critic_assessment'] != final['critic_assessment']
            or final['critic_assessment'] != evidence[prior]['payload']['decision']['assessment']):
        raise RecoveryRequired('Completed adjudication evidence differs')
    return final


def read_completed(path, run_id, *, target_sha256, configuration, database_sha256=None):
    """Check the original coordinator configuration and return the recorded result.

    The caller supplies the trusted configuration from the approved source
    archive. This reader never substitutes its current code identity.
    """
    if (not isinstance(configuration, dict) or not re.fullmatch('[0-9a-f]{32}', str(run_id))
            or not re.fullmatch('[0-9a-f]{64}', str(target_sha256))
            or (database_sha256 is not None and not re.fullmatch('[0-9a-f]{64}', str(database_sha256)))
            or not re.fullmatch('[0-9a-f]{64}', str(configuration.get('code_identity')))):
        raise RecoveryRequired('Completed replay requires pinned run, target and configuration identities')
    try:
        with _snapshot(path, database_sha256) as (db, digest):
            journal = _JournalReader(db)
            run = journal.run(run_id)
            if (run['state'] != 'completed' or run['owner'] is not None or run['heartbeat'] is not None
                    or type(run['fence']) is not int or run['fence'] < 1):
                raise RecoveryRequired('Only completed and released runs may be replayed')
            last = db.execute('SELECT event,payload FROM durable_events WHERE run=? ORDER BY seq DESC LIMIT 1',
                              (run_id,)).fetchone()
            if not last or last[0] != 'released' or json.loads(last[1]).get('fence') != run['fence']:
                raise RecoveryRequired('Completed run lacks a matching release event')
            settings = configuration['configuration']
            if (run['target'] != target_sha256 or run['document']['configuration'] != configuration
                    or run['config'] != fingerprint(configuration) or settings['workflow'] != WORKFLOW
                    or settings['context_projection'] != CAPACITY_PROJECTION
                    or settings['task_contract']['target_sha256'] != target_sha256):
                raise RecoveryRequired('Completed replay target, configuration or workflow differs')
            entries = _checked_evidence(journal, run)
            tasks = _checked_tasks(journal, run, entries)
            final = _checked_result(run, _checked_checkpoints(db, run), entries, tasks)
            tables = {}
            for table in sorted(JOURNAL_TABLES | {'evidence'}):
                rows = db.execute('SELECT * FROM ' + table + ' WHERE ' +
                                  ('id' if table == 'durable_runs' else 'run') + '=? ORDER BY rowid', (run_id,)).fetchall()
                tables[table] = dict(count=len(rows), sha256=fingerprint(rows))
            snapshot = {k: run[k] for k in ('target', 'config', 'state', 'consumed')}
            snapshot.update(run=run_id, tables={key: tables[key] for key in (
                'evidence', 'durable_tasks', 'durable_attempts', 'durable_checkpoints', 'durable_imports')})
            return dict(final, snapshot=snapshot, replay='completed_offline', database_sha256=digest,
                        journal_snapshot=dict(fence=run['fence'], owner=run['owner'], heartbeat=run['heartbeat'], tables=tables),
                        verdicts=[row for row in entries.values() if row['kind'] == 'claim_verdict'])
    except (sqlite3.Error, OSError, KeyError, AttributeError, TypeError, ValueError) as error:
        raise RecoveryRequired('Invalid or unavailable sealed replay journal') from error
