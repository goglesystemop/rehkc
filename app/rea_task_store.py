"""Additive durable journal on the existing private EvidenceStore connection.

Local coordinators sharing ONE SQLite file only. No remote lease/exactly-once claim.
All ownership transitions use BEGIN IMMEDIATE and fencing. History is append-only;
current run/task rows are materialized views updated in the same transaction.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import time
import uuid

from rea_operations import canonical, fingerprint
from rea_lab_platform import get_platform


JOURNAL_TABLES = frozenset(('durable_runs','durable_tasks','durable_attempts',
    'durable_events','durable_checkpoints','durable_resources','durable_approvals','durable_imports'))

def journal_schema_ready(db):
    """Read-only schema contract; call inside the reader's consistent transaction."""
    tables=dict(db.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view')"))
    required=JOURNAL_TABLES|{'evidence'}
    if any(tables.get(name) not in (None,'table') for name in required):raise ValueError('Journal schema contains a view in place of a table')
    if not required<=tables.keys():return False
    columns={r[1] for r in db.execute('PRAGMA table_info(durable_imports)')}
    return 'document_sha' in columns


class RecoveryRequired(RuntimeError):
    pass


class OwnershipLost(RecoveryRequired):
    pass


class BudgetExhausted(RecoveryRequired):
    def __init__(self, message, *, budget=None):
        super().__init__(message)
        self.budget = budget


class SafePauseReached(RecoveryRequired):
    """Cooperative pause reached cleanly at a safe inter-step boundary."""
    pass


def process_identity():
    return get_platform().processes.coordinator_identity()


def owner_alive(owner):
    return get_platform().processes.owner_alive(owner)


class TaskStore:
    def __init__(self, evidence):
        self.evidence = evidence
        self.db, self.lock = evidence.db, evidence.condition
        with self.lock:
            self.db.execute('PRAGMA busy_timeout=5000')
            self.db.execute('PRAGMA synchronous=FULL')
            try:
                self.db.executescript('''BEGIN IMMEDIATE;
                  CREATE TABLE IF NOT EXISTS durable_runs (
                    id TEXT PRIMARY KEY, target TEXT NOT NULL, config TEXT NOT NULL,
                    document TEXT NOT NULL, state TEXT NOT NULL, owner TEXT, fence INTEGER NOT NULL DEFAULT 0,
                    heartbeat REAL, created REAL NOT NULL, deadline REAL NOT NULL, budgets TEXT NOT NULL,
                    consumed TEXT NOT NULL);
                  CREATE TABLE IF NOT EXISTS durable_tasks (
                    run TEXT NOT NULL, id TEXT NOT NULL, spec TEXT NOT NULL, digest TEXT NOT NULL,
                    idem TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    receipt INTEGER, error TEXT, PRIMARY KEY(run,id), UNIQUE(run,idem));
                  CREATE TABLE IF NOT EXISTS durable_attempts (
                    run TEXT NOT NULL, task TEXT NOT NULL, attempt INTEGER NOT NULL, fence INTEGER NOT NULL,
                    state TEXT NOT NULL, started REAL NOT NULL, ended REAL, error TEXT,
                    PRIMARY KEY(run,task,attempt));
                  CREATE TABLE IF NOT EXISTS durable_events (
                    seq INTEGER PRIMARY KEY, run TEXT NOT NULL, task TEXT, event TEXT NOT NULL,
                    payload TEXT NOT NULL, utc REAL NOT NULL);
                  CREATE TABLE IF NOT EXISTS durable_checkpoints (
                    run TEXT NOT NULL, key TEXT NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL,
                    digest TEXT NOT NULL, PRIMARY KEY(run,key,revision));
                  CREATE TABLE IF NOT EXISTS durable_resources (
                    key TEXT PRIMARY KEY, run TEXT NOT NULL, task TEXT NOT NULL, fence INTEGER NOT NULL);
                  CREATE TABLE IF NOT EXISTS durable_approvals (
                    run TEXT NOT NULL, task TEXT NOT NULL, digest TEXT NOT NULL, reason TEXT NOT NULL,
                    PRIMARY KEY(run,task));
                  CREATE TABLE IF NOT EXISTS durable_imports (
                    run TEXT NOT NULL,task TEXT NOT NULL,source TEXT NOT NULL,receipt_sha TEXT NOT NULL,
                    document TEXT NOT NULL,document_sha TEXT NOT NULL,PRIMARY KEY(run,task,source));
                  CREATE INDEX IF NOT EXISTS durable_tasks_state ON durable_tasks(run,state);
                  CREATE INDEX IF NOT EXISTS evidence_run_target ON evidence(run,target,id);
                ''')
                if 'document_sha' not in {r[1] for r in self.db.execute('PRAGMA table_info(durable_imports)')}:
                    self.db.execute("ALTER TABLE durable_imports ADD COLUMN document_sha TEXT NOT NULL DEFAULT ''")
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    @contextmanager
    def transaction(self):
        with self.lock:
            if self.db.in_transaction:
                raise RuntimeError('Nested journal transaction')
            self.db.execute('BEGIN IMMEDIATE')
            try:
                yield
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def _event(self, run, task, event, payload):
        self.db.execute('INSERT INTO durable_events VALUES(NULL,?,?,?,?,?)',
                        (run, task, event, canonical(payload), time.time()))

    def event(self, run, task, event, payload):
        with self.transaction():
            self._event(run, task, event, payload)

    def create(self, run, target, document, config, budgets):
        limits = dict(attempts=64, model_calls=16, tokens=262144, cost_micros=0, active_ms=3600000)
        limits.update(budgets)
        if set(limits) != {'attempts','model_calls','tokens','cost_micros','active_ms'} or any(type(v) is not int or v < 0 for v in limits.values()):
            raise ValueError('Invalid durable budget')
        with self.transaction():
            self.db.execute('INSERT INTO durable_runs VALUES(?,?,?,?,?,NULL,0,NULL,?,?,?,?)',
                (run, target, config, canonical(document), 'waiting', time.time(),
                 time.time() + document['wall_seconds'], canonical(limits), canonical({k:0 for k in limits})))
            self._event(run, None, 'created', dict(target_sha256=target, config=config, budgets=limits))

    def run(self, run):
        with self.lock:
            row = self.db.execute('SELECT * FROM durable_runs WHERE id=?', (run,)).fetchone()
        if row is None: raise ValueError('Unknown durable run')
        keys = ('id','target','config','document','state','owner','fence','heartbeat','created','deadline','budgets','consumed')
        result = dict(zip(keys, row))
        for key in ('document','owner','budgets','consumed'):
            result[key] = json.loads(result[key]) if result[key] else None
        return result

    def _owned(self, run, owner, fence):
        row = self.db.execute('SELECT owner,fence,state FROM durable_runs WHERE id=?', (run,)).fetchone()
        if row is None or row[0] != canonical(owner) or row[1] != fence:
            raise OwnershipLost('Coordinator ownership lost; refusing late results')
        return row[2]

    def acquire(self, run, owner):
        with self.transaction():
            row = self.run(run)
            if row['owner']:
                if owner_alive(row['owner']) is not False:
                    raise OwnershipLost('Coordinator still alive or remotely unverifiable; lease expiry is not proof of death')
                self._event(run, None, 'owner_lost', dict(previous_owner=row['owner'], previous_fence=row['fence']))
                # Preserve resource reservations for unknown side effects.
                self.db.execute("UPDATE durable_tasks SET state='unknown',error=? WHERE run=? AND state='running'",
                                ('Coordinator interrupted; external outcome unconfirmed', run))
                self.db.execute("UPDATE durable_attempts SET state='unknown',ended=?,error=? WHERE run=? AND state='running'",
                                (time.time(), 'Coordinator interrupted', run))
            fence = row['fence'] + 1
            self.db.execute('UPDATE durable_runs SET owner=?,fence=?,heartbeat=? WHERE id=?',
                            (canonical(owner), fence, time.time(), run))
            self._event(run, None, 'acquired', dict(owner=owner, fence=fence))
            return fence

    def check_owner(self, run, owner, fence):
        with self.lock:
            state = self._owned(run, owner, fence)
            if state == 'paused': raise RecoveryRequired('Run paused by operator')
            if state == 'cancelled': raise RecoveryRequired('Run cancelled by operator')

    def heartbeat(self, run, owner, fence):
        with self.transaction():
            self._owned(run, owner, fence)
            self.db.execute('UPDATE durable_runs SET heartbeat=? WHERE id=?', (time.time(),run))

    def release(self, run, owner, fence):
        with self.transaction():
            self._owned(run, owner, fence)
            self._interrupt(run,'Coordinator released before completion receipt')
            self.db.execute('UPDATE durable_runs SET owner=NULL,heartbeat=NULL WHERE id=?', (run,))
            self._event(run, None, 'released', dict(fence=fence))

    def _interrupt(self, run, reason):
        self.db.execute("UPDATE durable_tasks SET state='unknown',error=? WHERE run=? AND state='running'",(reason,run))
        self.db.execute("UPDATE durable_attempts SET state='unknown',ended=?,error=? WHERE run=? AND state='running'",(time.time(),reason,run))

    def interrupt(self, run, owner, fence):
        with self.transaction():
            self._owned(run,owner,fence)
            self._interrupt(run,'Coordinator stopped before completion receipt')

    def set_state(self, run, state, reason, owner=None, fence=None):
        if state not in ('waiting','running','paused','resuming','completed','failed','approval_required','unknown','cancelled'):
            raise ValueError('Invalid run state')
        with self.transaction():
            if owner is not None:self._owned(run, owner, fence)
            self.db.execute('UPDATE durable_runs SET state=? WHERE id=?', (state,run))
            self._event(run,None,state,dict(reason=reason))

    def reserve(self, run, owner, fence, **amounts):
        with self.transaction():
            self._reserve(run, owner, fence, **amounts)

    def _reservation_totals(self, run, amounts, request_budget=None):
        row = self.run(run)
        used = row['consumed']
        for key, amount in amounts.items():
            if key not in used or type(amount) is not int or amount < 0:
                raise ValueError('Invalid budget charge')
            if used[key]+amount > row['budgets'][key]:
                message = 'Persistent '+key+' budget exhausted'
                if request_budget is None:
                    raise BudgetExhausted(message)
                limit = row['budgets'][key]
                remaining = limit - used[key]
                raise BudgetExhausted(
                    f'{message} (required {amount}, remaining {remaining}, limit {limit})',
                    budget=dict(resource=key, required=amount, remaining=remaining, limit=limit,
                                request=dict(request_budget)),
                )
            used[key] += amount
        return used

    def check_request_budget(self, run, amounts, request_budget):
        """Read-only early check. The fenced claim independently enforces the same charges."""
        self._reservation_totals(run, amounts, request_budget)

    def _reserve(self, run, owner, fence, *, request_budget=None, **amounts):
        """Internal to an existing journal transaction (including atomic checkpoints)."""
        self._owned(run, owner, fence)
        used = self._reservation_totals(run, amounts, request_budget)
        self.db.execute('UPDATE durable_runs SET consumed=? WHERE id=?', (canonical(used),run))
        self._event(run,None,'budget_reserved',amounts)

    def extend_budget(self, run, additions, reason):
        """Explicit operator budget adjustment, audited; never clears usage/authority/quarantine."""
        if not reason.strip() or not additions:raise ValueError('Budget extension needs a reason')
        with self.transaction():
            row=self.run(run);limits=row['budgets']
            for key,amount in additions.items():
                if key not in limits or type(amount) is not int or amount <= 0:raise ValueError('Invalid budget extension')
                limits[key]+=amount
            self.db.execute('UPDATE durable_runs SET budgets=? WHERE id=?',(canonical(limits),run))
            self._event(run,None,'operator_budget_extension',dict(additions=additions,reason=reason))

    def add(self, run, task, spec):
        encoded, digest = canonical(spec), fingerprint(spec)
        idem = spec['invocation']['idempotency_key'] or task
        with self.transaction():
            old = self.db.execute('SELECT spec,digest FROM durable_tasks WHERE run=? AND id=?', (run,task)).fetchone()
            if old:
                if old != (encoded,digest):raise RecoveryRequired('Task/checkpoint operation identity changed')
                return
            if self.run(run)['state']=='completed':raise RecoveryRequired('Completed run is sealed')
            duplicate = self.db.execute('SELECT id FROM durable_tasks WHERE run=? AND idem=?',(run,idem)).fetchone()
            if duplicate:raise ValueError('Duplicate task idempotency key: '+duplicate[0])
            self.db.execute('INSERT INTO durable_tasks VALUES(?,?,?,?,?,?,0,NULL,NULL)',
                            (run,task,encoded,digest,idem,'waiting'))
            self._event(run,task,'scheduled',dict(spec_digest=digest))

    def tasks(self, run):
        with self.lock:
            rows = self.db.execute('SELECT id,spec,digest,state,attempts,receipt,error FROM durable_tasks WHERE run=? ORDER BY rowid',(run,)).fetchall()
        out = {}
        for ident, spec, digest, state, attempts, receipt, error in rows:
            if fingerprint(json.loads(spec)) != digest:raise RecoveryRequired('Task specification integrity mismatch')
            out[ident] = dict(id=ident,spec=json.loads(spec),digest=digest,state=state,attempts=attempts,receipt=receipt,error=error)
        return out

    def claim(self, run, task, owner, fence, *, request_budget=None, charges=None):
        with self.transaction():
            cur_state = self._owned(run,owner,fence)
            if cur_state == 'paused':raise RecoveryRequired('Run paused before claim')
            if cur_state == 'cancelled':raise RecoveryRequired('Run cancelled before claim')
            row = self.tasks(run)[task]
            if row['state'] != 'waiting':return False
            spec = row['spec']
            tasks = self.tasks(run)
            if any(d not in tasks or tasks[d]['state'] != 'completed' for d in spec['dependencies']):
                raise RecoveryRequired('Task dependencies are not completed')
            if row['attempts'] >= spec['operation']['max_attempts']:
                raise BudgetExhausted('Operation retry budget exhausted')
            for resource in spec['resources']:
                held = self.db.execute('SELECT run,task FROM durable_resources WHERE key=?',(resource,)).fetchone()
                if held: return False
            if request_budget is not None:
                self._reserve(run,owner,fence,request_budget=request_budget,**charges)
                self._event(run,task,'model_request_budget_reserved',
                            dict(fence=fence, reservation=request_budget, charges=charges))
            attempt = row['attempts']+1
            self.db.execute("UPDATE durable_runs SET state='running' WHERE id=? AND state IN ('waiting','resuming')",(run,))
            self.db.execute("UPDATE durable_tasks SET state='running',attempts=?,error=NULL WHERE run=? AND id=?",(attempt,run,task))
            self.db.execute('INSERT INTO durable_attempts VALUES(?,?,?,?,?,?,NULL,NULL)',(run,task,attempt,fence,'running',time.time()))
            for resource in spec['resources']:
                self.db.execute('INSERT INTO durable_resources VALUES(?,?,?,?)',(resource,run,task,fence))
            self._event(run,task,'running',dict(attempt=attempt,fence=fence))
            return True

    def finish(self, run, task, owner, fence, result, refs):
        with self.transaction():
            self._owned(run,owner,fence)
            row = self.tasks(run)[task]
            attempt = self.db.execute('SELECT fence,state FROM durable_attempts WHERE run=? AND task=? AND attempt=?',
                                      (run,task,row['attempts'])).fetchone()
            if row['state'] != 'running' or attempt != (fence,'running'):
                raise OwnershipLost('Late task completion refused')
            payload = dict(task=task, spec_digest=row['digest'], result=result, evidence_refs=list(refs),
                           attempt=row['attempts'], fence=fence)
            # Receipt and completion are atomic, including parent/target validation.
            receipt = self.evidence.append(run,self.run(run)['target'],'coordinator','operation_receipt',payload,refs)
            self.db.execute("UPDATE durable_tasks SET state='completed',receipt=? WHERE run=? AND id=?",(receipt,run,task))
            self.db.execute("UPDATE durable_attempts SET state='completed',ended=? WHERE run=? AND task=? AND attempt=?",(time.time(),run,task,row['attempts']))
            self.db.execute('DELETE FROM durable_resources WHERE run=? AND task=?',(run,task))
            self._event(run,task,'completed',dict(receipt=receipt))
            return receipt

    def fail(self, run, task, owner, fence, exc):
        with self.transaction():
            self._owned(run,owner,fence)
            row = self.tasks(run)[task]
            if row['state'] != 'running':return
            # Exceptions do not prove that an external operation did not happen.
            state = 'unknown' if isinstance(exc,(ConnectionError,TimeoutError,MemoryError,RecoveryRequired)) or row['spec']['operation']['effect'] not in ('read','compute') else 'failed'
            error = canonical(dict(type=type(exc).__name__,reason=str(exc)[:2000]))
            self.db.execute('UPDATE durable_tasks SET state=?,error=? WHERE run=? AND id=?',(state,error,run,task))
            self.db.execute('UPDATE durable_attempts SET state=?,ended=?,error=? WHERE run=? AND task=? AND attempt=?',(state,time.time(),error,run,task,row['attempts']))
            if state == 'failed':self.db.execute('DELETE FROM durable_resources WHERE run=? AND task=?',(run,task))
            self._event(run,task,state,json.loads(error))

    def task_events(self, run, task):
        """Return ordered durable_events rows for one (run, task) pair."""
        with self.lock:
            rows = self.db.execute(
                'SELECT seq,event,payload FROM durable_events WHERE run=? AND task=? ORDER BY seq ASC',
                (run, task),
            ).fetchall()
        out = []
        for seq, event, payload in rows:
            try:
                parsed = json.loads(payload) if payload else {}
            except ValueError:
                parsed = {}
            out.append((seq, event, parsed if isinstance(parsed, dict) else {}))
        return out

    def task_last_event_seq(self, run, task):
        """Return the latest durable_events seq for one (run, task) pair, or None."""
        with self.lock:
            row = self.db.execute(
                'SELECT max(seq) FROM durable_events WHERE run=? AND task=?',
                (run, task),
            ).fetchone()
        return row[0] if row and type(row[0]) is int else None

    def latest_reassignment_seq(self, run, event_name, *, role=None, evidence_ref=None):
        """Return the latest durable_events seq for an operator reassignment event, or None."""
        with self.lock:
            rows = self.db.execute(
                'SELECT seq,payload FROM durable_events WHERE run=? AND task IS NULL AND event=? ORDER BY seq DESC',
                (run, event_name),
            ).fetchall()
        for seq, payload in rows:
            try:
                parsed = json.loads(payload) if payload else {}
            except ValueError:
                continue
            if not isinstance(parsed, dict):
                continue
            if role is not None and parsed.get('role') != role:
                continue
            if evidence_ref is not None and parsed.get('evidence_ref') != evidence_ref:
                continue
            return seq
        return None

    def proven_pre_dispatch_abort_info(self, run, task, *, fence=None):
        """Return proof metadata ONLY when an inference task is durably proven pre-dispatch aborted.

        Requires:
        - task key starts with 'routing-call/' or 'routing-v2/'
        - task row is absent OR (state == 'waiting' and attempts == 0 and receipt is None)
        - zero rows in durable_attempts for (run, task)
        - durable_events lifecycle has NO completed/unknown/failed/reconciled_complete/superseded_pre_dispatch
          and its latest lifecycle event is 'pre_dispatch_aborted' or 'pre_claim_aborted' with a valid int fence
        """
        if not isinstance(task, str) or not task.startswith(('routing-call/', 'routing-v2/')):
            return None
        with self.lock:
            row = self.tasks(run).get(task)
            if row is not None:
                if row['state'] != 'waiting' or row['attempts'] != 0 or row['receipt'] is not None:
                    return None
            att_cnt = self.db.execute(
                'SELECT count(*) FROM durable_attempts WHERE run=? AND task=?',
                (run, task),
            ).fetchone()[0]
            if att_cnt != 0:
                return None
            events = self.task_events(run, task)
        lifecycle = [
            (seq, ev, pl) for seq, ev, pl in events
            if ev not in ('scheduled', 'resource_discovered', 'reconciliation')
        ]
        if not lifecycle:
            return None
        disallowed = frozenset(('completed', 'unknown', 'failed', 'reconciled_complete', 'superseded_pre_dispatch'))
        if any(ev in disallowed for _seq, ev, _pl in lifecycle):
            return None
        last_seq, last_ev, last_pl = lifecycle[-1]
        if last_ev not in ('pre_dispatch_aborted', 'pre_claim_aborted'):
            return None
        abort_fence = last_pl.get('fence')
        if type(abort_fence) is not int or abort_fence < 1:
            return None
        if fence is not None and abort_fence != fence:
            return None
        return dict(
            proven=True,
            event=last_ev,
            abort_seq=last_seq,
            abort_fence=abort_fence,
            stage=last_pl.get('stage'),
        )

    def superseded_pre_dispatch_info(self, run, task):
        """Return metadata ONLY when an inference task was formally superseded after proven pre-dispatch abort.

        Supports both scheduled tasks transitioned to terminal ok=False/request_not_sent=True/
        superseded_pre_dispatch=True receipts and pre-claim-aborted tasks retired before row creation.
        """
        if not isinstance(task, str) or not task.startswith(('routing-call/', 'routing-v2/')):
            return None
        with self.lock:
            row = self.tasks(run).get(task)
            att_cnt = self.db.execute(
                'SELECT count(*) FROM durable_attempts WHERE run=? AND task=?',
                (run, task),
            ).fetchone()[0]
            if att_cnt != 0:
                return None
            events = self.task_events(run, task)
            lifecycle = [
                (seq, ev, pl) for seq, ev, pl in events
                if ev not in ('scheduled', 'resource_discovered', 'reconciliation')
            ]
            if len(lifecycle) < 2 or lifecycle[-1][1] != 'superseded_pre_dispatch':
                return None
            disallowed = frozenset(('completed', 'unknown', 'failed', 'reconciled_complete'))
            if any(ev in disallowed for _seq, ev, _pl in lifecycle[:-1]):
                return None
            prev_seq, prev_ev, prev_pl = lifecycle[-2]
            if prev_ev not in ('pre_dispatch_aborted', 'pre_claim_aborted'):
                return None
            abort_fence = prev_pl.get('fence')
            if type(abort_fence) is not int or abort_fence < 1:
                return None
            if row is None:
                if prev_ev != 'pre_claim_aborted' or lifecycle[-1][2].get('pre_claim_no_row') is not True:
                    return None
                return dict(
                    superseded=True,
                    receipt=None,
                    pre_claim_no_row=True,
                    abort_seq=prev_seq,
                    abort_fence=abort_fence,
                    superseded_seq=lifecycle[-1][0],
                    result=dict(ok=False, request_not_sent=True, superseded_pre_dispatch=True, kind='superseded_pre_dispatch'),
                )
            if row['state'] != 'completed' or row['attempts'] != 0 or row['receipt'] is None:
                return None
            try:
                rcpt = self.receipt(run, task)
            except RecoveryRequired:
                return None
            if (not isinstance(rcpt, dict)
                    or rcpt.get('ok') is not False
                    or rcpt.get('request_not_sent') is not True
                    or rcpt.get('superseded_pre_dispatch') is not True):
                return None
            return dict(
                superseded=True,
                receipt=row['receipt'],
                pre_claim_no_row=False,
                abort_seq=prev_seq,
                abort_fence=abort_fence,
                superseded_seq=lifecycle[-1][0],
                result=rcpt,
            )

    def supersede_pre_dispatch_task(self, run, task, owner, fence, result, refs, reason):
        """Atomically retire a proven pre-dispatch-aborted unstarted inference task without fabricating success.

        Strictly fenced to the live owner. Refuses any task with attempts > 0, state != 'waiting',
        existing durable_attempts, or missing fenced pre_dispatch_aborted/pre_claim_aborted proof.
        Also retires pre-claim-aborted tasks that have no durable_tasks row yet by recording an
        immutable fenced superseded_pre_dispatch event (pre_claim_no_row=True).
        """
        with self.transaction():
            return self._supersede_pre_dispatch_task(run, task, owner, fence, result, refs, reason)

    def _supersede_pre_dispatch_task(self, run, task, owner, fence, result, refs, reason):
        if not isinstance(task, str) or not task.startswith(('routing-call/', 'routing-v2/')):
            raise RecoveryRequired('Pre-dispatch supersession refused for non-inference task: ' + str(task))
        if not refs or not reason:
            raise RecoveryRequired('Independent supersession evidence required')
        clean_refs = list(dict.fromkeys(refs))
        self._owned(run, owner, fence)
        row = self.tasks(run).get(task)
        if row is None:
            if self.superseded_pre_dispatch_info(run, task) is not None:
                return None
            info = self.proven_pre_dispatch_abort_info(run, task)
            if info is None or info.get('event') != 'pre_claim_aborted':
                raise RecoveryRequired('Pre-dispatch supersession refused: missing pre-claim abort proof: ' + task)
            self._event(
                run,
                task,
                'superseded_pre_dispatch',
                dict(
                    receipt=None,
                    pre_claim_no_row=True,
                    fence=fence,
                    reason=reason,
                    evidence_refs=clean_refs,
                    prior_abort_seq=info['abort_seq'],
                    prior_abort_fence=info['abort_fence'],
                ),
            )
            return None
        if row['state'] == 'completed':
            if self.superseded_pre_dispatch_info(run, task) is not None:
                return row['receipt']
            raise RecoveryRequired('Task already completed; cannot supersede pre-dispatch: ' + task)
        info = self.proven_pre_dispatch_abort_info(run, task)
        if info is None:
            raise RecoveryRequired('Pre-dispatch supersession refused: task lacks fenced pre-dispatch abort proof: ' + task)
        final_result = dict(result or {})
        final_result.update(
            ok=False,
            request_not_sent=True,
            superseded_pre_dispatch=True,
        )
        final_result.setdefault('kind', 'superseded_pre_dispatch')
        op_name = row['spec'].get('invocation', {}).get('operation')
        if op_name == 'routing.inference.v2':
            final_result.setdefault('schema', 'rea.inference-outcome/2')
            final_result['status'] = 'not_sent'
            final_result['kind'] = 'superseded_pre_dispatch'
            final_result['decision_accepted'] = False
            final_result['terminal'] = None
        payload = dict(
            task=task,
            spec_digest=row['digest'],
            result=final_result,
            evidence_refs=clean_refs,
            attempt=0,
            fence=fence,
            reconciliation=reason,
        )
        receipt = self.evidence.append(run, self.run(run)['target'], 'coordinator', 'operation_receipt', payload, clean_refs)
        self.db.execute(
            "UPDATE durable_tasks SET state='completed',receipt=?,error=NULL WHERE run=? AND id=?",
            (receipt, run, task),
        )
        self.db.execute('DELETE FROM durable_resources WHERE run=? AND task=?', (run, task))
        self._event(
            run,
            task,
            'superseded_pre_dispatch',
            dict(
                receipt=receipt,
                fence=fence,
                reason=reason,
                evidence_refs=clean_refs,
                prior_abort_seq=info['abort_seq'],
                prior_abort_fence=info['abort_fence'],
            ),
        )
        return receipt

    def record_pre_dispatch_abort(self, run, task, owner, fence, *, stage='pre_dispatch', cause=None, metadata=None):
        """Record a fenced durable proof that an unstarted inference task aborted pre-claim/pre-dispatch."""
        if not isinstance(task, str) or not task.startswith(('routing-call/', 'routing-v2/')):
            raise RecoveryRequired('Pre-dispatch abort proof refused for non-inference task key: ' + str(task))
        with self.transaction():
            self._owned(run, owner, fence)
            existing = self.tasks(run).get(task)
            if existing is not None:
                if existing['state'] != 'waiting' or existing['attempts'] != 0 or existing['receipt'] is not None:
                    raise RecoveryRequired('Pre-dispatch abort proof refused: inference task already started or settled')
            payload = dict(
                attempt=0,
                fence=fence,
                stage=str(stage),
                cause_type=type(cause).__name__ if cause is not None else 'Unknown',
                reason=str(cause)[:2000] if cause is not None else '',
                refunded={},
            )
            if isinstance(metadata, dict) and metadata:
                payload['metadata'] = dict(metadata)
            self._event(run, task, 'pre_claim_aborted', payload)

    def abort_pre_dispatch(self, run, task, owner, fence, refunded_charges, abort):
        """Atomically revert an unstarted inference or metered-decision claim proven aborted before spawn/send.

        Strictly allowlisted to inference operations (and metered agent.decision wrappers
        carrying a fenced, verified metered pre-dispatch proof at the same fence) and
        fenced to the live owner. Preserves append-only audit history in durable_events
        while returning durable_tasks to waiting and refunding only reservations actually
        made by this unstarted attempt.
        """
        with self.transaction():
            self._owned(run, owner, fence)
            tasks = self.tasks(run)
            row = tasks[task]
            if row['state'] != 'running' or row['receipt'] is not None:
                raise OwnershipLost('Pre-dispatch abort refused: task not in active running state')
            op_name = row['spec'].get('invocation', {}).get('operation')
            if op_name not in ('routing.inference', 'routing.inference.v2', 'agent.decision'):
                raise RecoveryRequired('Pre-dispatch abort refused for non-inference operation: ' + str(op_name))
            meta = getattr(abort, 'metadata', None)
            extra_meta = {}
            if op_name == 'agent.decision':
                if (getattr(abort, 'pre_dispatch_proven', False) is not True
                        or getattr(abort, 'stage', None) != 'decision_pre_dispatch'
                        or not isinstance(meta, dict)):
                    raise RecoveryRequired('Pre-dispatch abort refused for agent.decision without proven metered abort')
                metered_tk = meta.get('metered_task_key')
                issued_key = meta.get('issued_key')
                req_id = meta.get('request_id')
                dec_attempt = meta.get('attempt')
                if (not isinstance(metered_tk, str)
                        or not metered_tk.startswith(('routing-call/', 'routing-v2/'))
                        or not isinstance(issued_key, str) or not issued_key
                        or type(req_id) is not int or req_id < 1
                        or dec_attempt not in (0, 1)):
                    raise RecoveryRequired('Pre-dispatch abort refused for agent.decision: incomplete logical identity')
                checked_keys = list(meta.get('checked_task_keys') or [metered_tk])
                if metered_tk not in checked_keys:
                    checked_keys.insert(0, metered_tk)
                for tk in checked_keys:
                    if not isinstance(tk, str) or not tk.startswith(('routing-call/', 'routing-v2/')):
                        raise RecoveryRequired('Pre-dispatch abort refused: invalid metered task key')
                    mt = tasks.get(tk)
                    if mt is not None and (mt['state'] != 'waiting' or mt['attempts'] != 0 or mt['receipt'] is not None):
                        raise RecoveryRequired('Decision pre-dispatch abort refused: metered inference task is not unstarted')
                ev_rows = self.db.execute(
                    'SELECT event,payload FROM durable_events WHERE run=? AND task=? ORDER BY seq ASC',
                    (run, metered_tk),
                ).fetchall()
                lifecycle = [
                    (ev, json.loads(pl) if pl else {})
                    for ev, pl in ev_rows
                    if ev not in ('scheduled', 'resource_discovered', 'reconciliation')
                ]
                if (not lifecycle or lifecycle[-1][0] not in ('pre_dispatch_aborted', 'pre_claim_aborted')
                        or lifecycle[-1][1].get('fence') != fence):
                    raise RecoveryRequired('Decision pre-dispatch abort refused: missing fenced metered pre-dispatch proof')
                extra_meta = dict(
                    decision_key=task,
                    issued_key=issued_key,
                    request_id=req_id,
                    metered_task_key=metered_tk,
                    checked_task_keys=checked_keys,
                    attempt=dec_attempt,
                )
            attempt = row['attempts']
            if type(attempt) is not int or attempt < 1:
                raise OwnershipLost('Pre-dispatch abort refused: invalid attempt ordinal')
            att_row = self.db.execute(
                'SELECT fence,state FROM durable_attempts WHERE run=? AND task=? AND attempt=?',
                (run, task, attempt),
            ).fetchone()
            if att_row != (fence, 'running'):
                raise OwnershipLost('Pre-dispatch abort refused: attempt ownership mismatch')
            refund = {}
            if refunded_charges:
                run_row = self.run(run)
                used = run_row['consumed']
                for key, amount in refunded_charges.items():
                    if key not in used or type(amount) is not int or amount < 0:
                        raise ValueError('Invalid pre-dispatch refund charge: ' + str(key))
                    if amount == 0:
                        continue
                    if used[key] < amount:
                        raise RecoveryRequired('Pre-dispatch refund exceeds consumed budget: ' + str(key))
                    used[key] -= amount
                    refund[key] = amount
                if refund:
                    self.db.execute('UPDATE durable_runs SET consumed=? WHERE id=?', (canonical(used), run))
            self.db.execute(
                'DELETE FROM durable_attempts WHERE run=? AND task=? AND attempt=?',
                (run, task, attempt),
            )
            self.db.execute('DELETE FROM durable_resources WHERE run=? AND task=?', (run, task))
            self.db.execute(
                "UPDATE durable_tasks SET state='waiting',attempts=?,error=NULL WHERE run=? AND id=?",
                (attempt - 1, run, task),
            )
            cause = getattr(abort, 'cause', abort)
            event_payload = dict(
                attempt=attempt,
                fence=fence,
                stage=getattr(abort, 'stage', 'pre_dispatch'),
                cause_type=type(cause).__name__,
                reason=str(cause)[:2000],
                refunded=refund,
            )
            if extra_meta:
                event_payload['metadata'] = extra_meta
            self._event(
                run,
                task,
                'decision_pre_dispatch_aborted' if op_name == 'agent.decision' else 'pre_dispatch_aborted',
                event_payload,
            )

    def transition_task(self, run, task, state, reason, owner, fence):
        if state not in ('waiting','approval_required','failed','unknown'):
            raise ValueError('Invalid recovery state')
        with self.transaction():
            self._owned(run,owner,fence)
            self.db.execute('UPDATE durable_tasks SET state=?,error=? WHERE run=? AND id=?',(state,reason,run,task))
            if state == 'waiting':self.db.execute('DELETE FROM durable_resources WHERE run=? AND task=?',(run,task))
            self._event(run,task,'reconciliation',dict(state=state,reason=reason))

    def receipt(self, run, task):
        row = self.tasks(run)[task]
        if row['state'] != 'completed':raise RecoveryRequired('Task is not completed')
        entries = self.evidence.read(run,self.run(run)['target'])
        record = next((e for e in entries if e['id']==row['receipt']),None)
        if (record is None or record['kind'] != 'operation_receipt'
                or record['payload']['task'] != task or record['payload']['spec_digest'] != row['digest']
                or record['parents'] != record['payload']['evidence_refs']):
            raise RecoveryRequired('Missing or invalid completion receipt')
        ids = {e['id'] for e in entries}
        if not set(record['parents']) <= ids:raise RecoveryRequired('Missing receipt evidence')
        return record['payload']['result']

    def release_attested_resources(self, run, task, owner, fence, attestation, resources):
        """Trusted Lab client only. Release reservations, never uncertain outcome.

        Transport authentication/proof checks happen before entering this atomic
        local evidence transaction. No task retry or completion is authorized.
        """
        with self.transaction():
            self._owned(run,owner,fence)
            row=self.tasks(run)[task]
            if row['state'] not in ('unknown','approval_required') or row['receipt']:
                raise RecoveryRequired('Uncertain task without receipt required for resource release')
            if sorted(resources)!=sorted(row['spec']['resources']) or not resources:
                raise RecoveryRequired('Local resource ownership does not match attested operation')
            previous=self.db.execute("SELECT payload FROM durable_events WHERE run=? AND task=? AND event='resources_released' ORDER BY seq DESC LIMIT 1",(run,task)).fetchone()
            sha=fingerprint(attestation)
            if previous:
                previous=json.loads(previous[0])
                if previous['attestation_sha256']!=sha:raise RecoveryRequired('Different release attestation')
                return previous['evidence_ref']
            held=[r[0] for r in self.db.execute('SELECT key FROM durable_resources WHERE run=? AND task=? ORDER BY key',(run,task))]
            if held!=sorted(resources):raise OwnershipLost('Local resource reservation changed')
            ref=self.evidence.append(run,self.run(run)['target'],'lab-resource-reconciler','lab_resource_release',attestation,[])
            self.db.execute('DELETE FROM durable_resources WHERE run=? AND task=?',(run,task))
            self._event(run,task,'resources_released',dict(evidence_ref=ref,attestation_sha256=sha,resources=resources,outcome_unchanged=True))
            return ref

    def reconcile_complete(self, run, task, owner, fence, result, refs, reason):
        if not refs or not reason:raise RecoveryRequired('Independent reconciliation evidence required')
        with self.transaction():
            self._reconcile_complete(run,task,owner,fence,result,refs,reason)

    def _reconcile_complete(self,run,task,owner,fence,result,refs,reason):
        self._owned(run,owner,fence)
        row=self.tasks(run)[task]
        if row['state'] not in ('unknown','approval_required','failed') or not row['attempts']:
            raise RecoveryRequired('Task has no uncertain attempt to reconcile')
        if not refs or not reason:raise RecoveryRequired('Independent reconciliation evidence required')
        payload=dict(task=task,spec_digest=row['digest'],result=result,evidence_refs=list(refs),
                     attempt=row['attempts'],fence=fence,reconciliation=reason)
        receipt=self.evidence.append(run,self.run(run)['target'],'coordinator','operation_receipt',payload,refs)
        self.db.execute("UPDATE durable_tasks SET state='completed',receipt=?,error=NULL WHERE run=? AND id=?",(receipt,run,task))
        self.db.execute('DELETE FROM durable_resources WHERE run=? AND task=?',(run,task))
        self._event(run,task,'reconciled_complete',dict(receipt=receipt,reason=reason))

    def reconcile_import(self,run,task,owner,fence,importer):
        """Trusted importer performs only local validation/writes; no network in transaction."""
        with self.transaction():
            self._owned(run,owner,fence)
            result,refs,reason=importer()
            self._reconcile_complete(run,task,owner,fence,result,refs,reason)

    def checkpoint(self, run, key, payload, owner, fence):
        with self.transaction():
            self._checkpoint(run, key, payload, owner, fence)

    def _checkpoint(self, run, key, payload, owner, fence):
        self._owned(run,owner,fence)
        revision = self.db.execute('SELECT coalesce(max(revision),0)+1 FROM durable_checkpoints WHERE run=? AND key=?',(run,key)).fetchone()[0]
        envelope = dict(run=run,target=self.run(run)['target'],config=self.run(run)['config'],key=key,revision=revision,state=payload)
        self.db.execute('INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)',(run,key,revision,canonical(envelope),fingerprint(envelope)))
        self._event(run,None,'checkpoint',dict(key=key,revision=revision))

    def load_checkpoint(self, run, key):
        with self.lock:
            row = self.db.execute('SELECT payload,digest FROM durable_checkpoints WHERE run=? AND key=? ORDER BY revision DESC LIMIT 1',(run,key)).fetchone()
        if not row:return None
        value = json.loads(row[0]); info = self.run(run)
        if fingerprint(value) != row[1] or value['run'] != run or value['target'] != info['target'] or value['config'] != info['config'] or value['key'] != key:
            raise RecoveryRequired('Checkpoint integrity/configuration mismatch')
        return value['state']

    def approve(self, run, task, reason):
        """Explicit operator action on a concrete recorded task; cannot expand authority."""
        if not reason.strip():raise ValueError('Approval needs a reason')
        with self.transaction():
            row = self.tasks(run)[task]
            self.db.execute('INSERT OR REPLACE INTO durable_approvals VALUES(?,?,?,?)',(run,task,row['digest'],reason))
            self._event(run,task,'operator_approval',dict(spec_digest=row['digest'],reason=reason))

    def approved(self, run, task):
        with self.lock:
            row = self.db.execute('SELECT digest FROM durable_approvals WHERE run=? AND task=?',(run,task)).fetchone()
            return row is not None and row[0] == self.tasks(run)[task]['digest']


def cancel_run(state_path, run_id, *, reason='operator_cancelled'):
    """Persist durable operator cancellation with immutable SQLite evidence, checkpoint, and event lineage.

    Completed runs remain sealed and cannot be retroactively cancelled.
    Cancelled runs cannot be resumed; operators must start a new run.
    """
    from datetime import datetime, timezone
    from rea_orchestrator import EvidenceStore
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 240:
        raise ValueError('Invalid cancellation reason')
    store = EvidenceStore(state_path)
    store.run_limits = getattr(store, 'run_limits', {})
    store.run_limits[run_id] = (4096, 64 * 1024**2)
    try:
        journal = TaskStore(store)
        with journal.transaction():
            row = journal.run(run_id)
            if row['state'] == 'completed':
                raise RecoveryRequired('Tamamlanmış RUN iptal edilemez')
            if row['state'] == 'cancelled':
                cp = journal.load_checkpoint(run_id, 'operator-cancelled')
                return dict(run_id=run_id, state='cancelled', already_cancelled=True,
                            cancellation=cp.get('result') if isinstance(cp, dict) else None)
            ts = datetime.now(timezone.utc).isoformat()
            prev_state = row['state']
            alive = bool(row['owner'] and owner_alive(row['owner']) is not False)
            payload = dict(
                schema='rea.run-cancelled/1',
                run_id=run_id,
                target_sha256=row['target'],
                previous_state=prev_state,
                timestamp_utc=ts,
                reason=reason.strip(),
                operator_authorized=True,
                owner_alive_at_cancel=alive,
            )
            ev_id = store.append(run_id, row['target'], 'operator', 'operator_run_cancelled', payload)
            if not alive:
                journal._interrupt(run_id, 'Cancelled by operator: ' + reason.strip())
                journal.db.execute('UPDATE durable_runs SET owner=NULL,heartbeat=NULL WHERE id=?', (run_id,))
            journal.db.execute("UPDATE durable_runs SET state='cancelled' WHERE id=?", (run_id,))
            last_rev = journal.db.execute(
                'SELECT COALESCE(MAX(revision), 0) FROM durable_checkpoints WHERE run=? AND key=?',
                (run_id, 'operator-cancelled'),
            ).fetchone()[0]
            rev = last_rev + 1
            cp_state = dict(result=dict(payload, evidence_ref=ev_id))
            envelope = dict(run=run_id, target=row['target'], config=row['config'],
                            key='operator-cancelled', revision=rev, state=cp_state)
            journal.db.execute(
                'INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)',
                (run_id, 'operator-cancelled', rev, canonical(envelope), fingerprint(envelope)),
            )
            journal._event(run_id, None, 'operator_cancelled', dict(
                evidence_ref=ev_id, previous_state=prev_state, reason=reason.strip(), timestamp_utc=ts))
        return dict(run_id=run_id, state='cancelled', already_cancelled=False,
                    evidence_ref=ev_id, cancellation=dict(payload, evidence_ref=ev_id))
    finally:
        store.close()


def request_safe_pause(state_path, run_id, *, reason='operator_safe_pause'):
    """Persist a cooperative safe-boundary pause request with immutable SQLite audit lineage.

    Does NOT mutate durable_runs.state or interrupt an in-flight HTTP/tool step.
    The active coordinator finishes the current step, commits its operation_receipt,
    acknowledges the pause request at the next safe step boundary, and exits cleanly
    in durable state='paused' so resume replays completed receipts without duplication.
    """
    from datetime import datetime, timezone
    from rea_orchestrator import EvidenceStore
    if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 240:
        raise ValueError('Invalid safe pause reason')
    store = EvidenceStore(state_path)
    store.run_limits = getattr(store, 'run_limits', {})
    store.run_limits[run_id] = (4096, 64 * 1024**2)
    try:
        journal = TaskStore(store)
        with journal.transaction():
            row = journal.run(run_id)
            if row['state'] == 'completed':
                raise RecoveryRequired('Tamamlanmış RUN duraklatılamaz')
            if row['state'] == 'cancelled':
                raise RecoveryRequired('İptal edilmiş RUN duraklatılamaz')
            existing_cp = journal.load_checkpoint(run_id, 'operator-pause-request')
            existing_res = existing_cp.get('result') if isinstance(existing_cp, dict) else None
            if (isinstance(existing_res, dict)
                    and existing_res.get('active') is True
                    and existing_res.get('requested_fence') == row['fence']):
                return dict(
                    run_id=run_id,
                    already_requested=True,
                    evidence_ref=existing_res.get('evidence_ref'),
                    pause_request=existing_res,
                )
            ts = datetime.now(timezone.utc).isoformat()
            running_tasks = sorted(
                tid for tid, t in journal.tasks(run_id).items() if t.get('state') == 'running'
            )
            payload = dict(
                schema='rea.safe-pause-request/1',
                run_id=run_id,
                target_sha256=row['target'],
                previous_state=row['state'],
                requested_fence=row['fence'],
                running_tasks=running_tasks,
                timestamp_utc=ts,
                reason=reason.strip(),
                operator_authorized=True,
                mode='after_current_safe_step',
            )
            ev_id = store.append(run_id, row['target'], 'operator', 'operator_pause_requested', payload)
            last_rev = journal.db.execute(
                'SELECT COALESCE(MAX(revision), 0) FROM durable_checkpoints WHERE run=? AND key=?',
                (run_id, 'operator-pause-request'),
            ).fetchone()[0]
            rev = last_rev + 1
            record = dict(payload, active=True, acknowledged=False, evidence_ref=ev_id)
            envelope = dict(
                run=run_id, target=row['target'], config=row['config'],
                key='operator-pause-request', revision=rev, state=dict(result=record),
            )
            journal.db.execute(
                'INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)',
                (run_id, 'operator-pause-request', rev, canonical(envelope), fingerprint(envelope)),
            )
            journal._event(run_id, None, 'operator_pause_requested', dict(
                evidence_ref=ev_id, requested_fence=row['fence'],
                running_tasks=running_tasks, reason=reason.strip(), timestamp_utc=ts,
            ))
        return dict(run_id=run_id, already_requested=False, evidence_ref=ev_id, pause_request=record)
    finally:
        store.close()
