"""Experimental local orchestration. Trusted cooperative workers only; no model execution."""
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid

from rea_analysis import signature, digest_file
from rea_lab_platform import get_platform


class AnalysisStopped(RuntimeError):
    pass


class CapabilityUnavailable(RuntimeError):
    """Only this explicit failure permits a registered alternative strategy."""


class EvidenceStore:
    """Run-scoped append-only records; one connection serialized across worker threads."""
    def __init__(self, path, *, platform=None):
        self.platform=platform or get_platform()
        self.platform.require('private_storage')
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd=self.platform.storage.open_file(path,os.O_CREAT|os.O_RDWR)
        os.close(fd)
        self.condition = threading.Condition(threading.RLock())
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.execute('''CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY, run TEXT NOT NULL, target TEXT NOT NULL,
            agent TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
            parents TEXT NOT NULL, digest TEXT NOT NULL, timestamp_ns INTEGER NOT NULL,
            thread_id INTEGER NOT NULL)''')
        self.db.commit()

    def append(self, run, target, agent, kind, payload, parents=()):
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, allow_nan=False)
        size = len(encoded.encode('utf-8'))
        if size > 4 * 1024**2:
            raise ValueError('Evidence item exceeds 4 MiB')
        with self.condition:
            outer_transaction = self.db.in_transaction
            count, total = self.db.execute(
                'SELECT count(*),coalesce(sum(length(CAST(payload AS BLOB))),0) FROM evidence WHERE run=?',
                (run,)).fetchone()
            limits = getattr(self,'run_limits',{}).get(run,(128,16*1024**2))
            if count >= limits[0] or total + size > limits[1]:
                raise ValueError('Run evidence budget exhausted')
            for parent in parents:
                if not self.db.execute('SELECT 1 FROM evidence WHERE id=? AND run=? AND target=?',
                                       (parent, run, target)).fetchone():
                    raise ValueError('Evidence parent belongs to another target or run')
            cur = self.db.execute('INSERT INTO evidence VALUES (NULL,?,?,?,?,?,?,?,?,?)',
                (run, target, agent, kind, encoded, json.dumps(list(parents)),
                 hashlib.sha256(encoded.encode()).hexdigest(), time.monotonic_ns(), threading.get_native_id()))
            if not outer_transaction:
                self.db.commit()
            self.condition.notify_all()
            return cur.lastrowid

    def read(self, run, target, kind=None, *, through=None, provenance=False):
        with self.condition:
            rows = self.db.execute('SELECT * FROM evidence WHERE run=? AND target=?'+
                                   (' AND id<=?' if through is not None else '')+' ORDER BY id',
                                   (run,target,through) if through is not None else (run,target)).fetchall()
        result = []
        for row in rows:
            ident, _, _, agent, category, payload, parents, digest, timestamp, thread_id = row
            if hashlib.sha256(payload.encode()).hexdigest() != digest:
                raise ValueError('Evidence payload integrity mismatch')
            if kind is None or kind == category:
                result.append(dict(id=ident, agent=agent, kind=category, payload=json.loads(payload),
                                   parents=json.loads(parents), timestamp_ns=timestamp, thread_id=thread_id))
                if provenance:result[-1].update(run=run,target=target,source_sha256=digest)
        return result

    def close(self):
        with self.condition:
            self.db.close()


@dataclass(frozen=True)
class Task:
    name: str
    handler: object
    dependencies: tuple = ()
    resource: str = ''
    alternative: object = None
    invocation: object = None
    replay: object = None


class Context:
    def __init__(self, master, agent):
        self.master, self.agent = master, agent
        self.path = master.path
        coordinator=getattr(master,'coordinator',None)
        if coordinator is not None:
            self.operation_identity=getattr(coordinator.local,'operation_identity',None)

    def check(self):
        self.master.check()

    def publish(self, kind, payload, parents=()):
        self.check()
        return self.master.record(self.agent, kind, payload, parents)

    def evidence(self, kind=None):
        self.check()
        return self.master.store.read(self.master.run_id, self.master.digest, kind)

    def await_evidence(self, kind, producer=None):
        # Both peers must publish before awaiting. Scheduler needs two workers.
        with self.master.store.condition:
            while True:
                rows = self.evidence(kind)
                if rows:
                    return rows
                if producer and any(e['agent'] == producer for e in self.evidence('task_failed')):
                    raise CapabilityUnavailable(f'Evidence producer {producer} failed')
                self.master.store.condition.wait(timeout=0.05)


class MasterOrchestrator:
    def __init__(self, target, store, workers=2, timeout=120, stop=None):
        if not 2 <= workers <= 4 or not 0 < timeout <= 3600:
            raise ValueError('Workers must be 2–4; deadline must be 0–3600 seconds')
        self.path = Path(target).resolve(strict=True)
        self.before = signature(self.path)
        self.stop = stop if stop is not None else threading.Event()
        self.deadline = time.monotonic() + timeout
        self.store, self.workers = store, workers
        self.run_id = uuid.uuid4().hex
        self.digest = digest_file(self.path, self.check)
        self.check()

    def check(self):
        if self.stop.is_set():
            raise AnalysisStopped('Analysis cancelled')
        if time.monotonic() >= self.deadline:
            raise AnalysisStopped('Orchestration deadline expired')
        if signature(self.path) != self.before:
            raise AnalysisStopped('Target changed; all results from this run are invalid')

    def record(self, agent, kind, payload, parents=()):
        return self.store.append(self.run_id, self.digest, agent, kind, payload, parents)

    def _execute(self, task):
        ctx = Context(self, task.name)
        ctx.publish('task_started', {'task': task.name})
        try:
            task.handler(ctx)
        except CapabilityUnavailable as exc:
            failure = ctx.publish('failure', {'operation': task.name, 'reason': str(exc)[:2000]})
            if task.alternative is None:
                raise
            ctx.publish('strategy_change', {'reason': 'capability unavailable', 'attempt': 2,
                                           'strategy': 'registered alternative'}, [failure])
            task.alternative(ctx)
        ctx.publish('task_completed', {'task': task.name})

    @staticmethod
    def validate_plan(tasks):
        names = {t.name for t in tasks}
        if not tasks or len(tasks) > 16 or len(names) != len(tasks):
            raise ValueError('Plan requires 1–16 uniquely named tasks')
        done = set()
        for _ in tasks:
            for task in tasks:
                if not set(task.dependencies) <= names:
                    raise ValueError('Unknown dependency')
                if set(task.dependencies) <= done:
                    done.add(task.name)
        if done != names:
            raise ValueError('Cyclic task dependencies')

    def run(self, tasks):
        tasks = tuple(tasks)
        self.validate_plan(tasks)
        self.record('master', 'plan', {'tasks': [t.name for t in tasks], 'workers': self.workers,
            'implementation': 'rehkc-static-orchestration-phase1',
            'started_utc': datetime.now(timezone.utc).isoformat(),
            'target': str(self.path), 'target_signature': list(self.before)})
        pending = list(tasks)
        running, states, resources = {}, {}, set()
        aborted = None
        # Every submitted worker is joined before returning. Arbitrary noncooperative plugins are unsupported.
        with ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix='rea-specialist') as pool:
            try:
                while pending or running:
                    self.check()
                    for task in pending[:]:
                        if any(states.get(d) in ('failed', 'blocked') for d in task.dependencies):
                            states[task.name] = 'blocked'
                            self.record(task.name, 'task_blocked', {'reason': 'dependency failed'})
                            pending.remove(task)
                        elif (all(states.get(d) == 'completed' for d in task.dependencies)
                              and len(running) < self.workers
                              and (not task.resource or task.resource not in resources)):
                            pending.remove(task)
                            if task.resource:
                                resources.add(task.resource)
                            running[pool.submit(self._execute, task)] = task
                    if not running:
                        break
                    finished, _ = wait(running, timeout=0.05, return_when=FIRST_COMPLETED)
                    for future in finished:
                        task = running.pop(future)
                        resources.discard(task.resource)
                        try:
                            future.result()
                            states[task.name] = 'completed'
                        except AnalysisStopped:
                            raise
                        except Exception as exc:
                            states[task.name] = 'failed'
                            self.record(task.name, 'task_failed', {'error_type': type(exc).__name__,
                                                                  'reason': str(exc)[:2000]})
                self.check()
            except (Exception, KeyboardInterrupt) as exc:
                aborted = str(exc) or type(exc).__name__
                self.stop.set()
        if aborted:
            for task in tasks:
                if task.name not in states:
                    states[task.name] = 'cancelled'
        status = 'aborted' if aborted else ('completed' if all(s == 'completed' for s in states.values()) else 'partial')
        self.record('master', 'run_finished', {'status': status, 'reason': aborted, 'tasks': states})
        return {'run_id': self.run_id, 'target_sha256': self.digest, 'status': status,
                'reason': aborted, 'tasks': states, 'evidence': self.store.read(self.run_id, self.digest)}


@dataclass(frozen=True)
class ModelRoute:
    backend: str
    authentication: str
    reason: str


def select_model_route(available, *, complex_task=False, allow_cloud=False, cloud_backend=None):
    """Policy only: no credentials loaded and no network requests made."""
    auth = {'ollama': 'local', 'lmstudio': 'local',
            'chatgpt': 'existing_chatgpt_oauth', 'openai_api': 'explicit_api_key'}
    if complex_task and allow_cloud and cloud_backend in ('chatgpt', 'openai_api') and cloud_backend in available:
        return ModelRoute(cloud_backend, auth[cloud_backend], 'explicitly allowed complex task')
    for name in ('ollama', 'lmstudio'):
        if name in available:
            return ModelRoute(name, auth[name], 'local default')
    raise CapabilityUnavailable('No local model available; cloud authorization is not inferred')
