"""Opt-in crash-safe coordinator around the existing bounded thread scheduler."""
from dataclasses import replace
import hashlib
import json
import re
from pathlib import Path
import threading
import time
import uuid

from rea_operations import fingerprint, canonical
from rea_orchestrator import MasterOrchestrator, Task, Context, AnalysisStopped
from rea_task_store import TaskStore, RecoveryRequired, OwnershipLost, BudgetExhausted, process_identity


def code_identity():
    """Fail closed on code changes; upgrading checkpoints needs a future explicit migration."""
    root = Path(__file__).parent
    return fingerprint({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.glob('*.py'))})


class RunCoordinator:
    def __init__(self, target, evidence, registry, authority, *, run_id=None,
                 configuration=None, window_seconds=120, wall_seconds=86400, budgets=None, new_run_id=None):
        # Trusted linked workflows allocate IDs in a parent checkpoint before
        # creating a child. Resume still validates the entire immutable config.
        if new_run_id is not None and (run_id is not None or not re.fullmatch(r'[0-9a-f]{32}',new_run_id)):
            raise ValueError('Invalid new linked run identity')
        self.journal = TaskStore(evidence)
        self.registry, self.authority = registry, authority
        self.owner, self.fence = process_identity(), None
        self.local = threading.local()
        self.window_seconds = window_seconds
        self.stage = 0
        self.started = time.monotonic()
        self.closing = threading.Event()
        config = dict(registry=registry.manifest, authority=authority.document(),
                      configuration=configuration or {}, code_identity=code_identity())
        self.config = fingerprint(config)
        self.manifest_digest = fingerprint(dict(registry=registry.manifest,authority=authority.document()))
        self.master = MasterOrchestrator(target,evidence,timeout=window_seconds)
        self.master.coordinator = self
        self.master.run = self.run_tasks
        # Preserve the native check and let every existing Context.check() also enforce ownership.
        native_check = self.master.check
        def checked():
            native_check()
            if not getattr(self,'was_completed',False) and time.time() >= getattr(self,'wall_deadline',float('inf')):
                raise BudgetExhausted('Persistent wall-clock deadline expired')
            if self.fence is not None:self.journal.check_owner(self.run_id,self.owner,self.fence)
        self.master.check = checked
        native_record = self.master.record
        def record(agent, kind, payload, parents=()):
            if self.fence is None:raise OwnershipLost('Coordinator is closed')
            self.journal.check_owner(self.run_id,self.owner,self.fence)
            return native_record(agent,kind,payload,parents)
        self.master.record = record
        self.run_id = run_id or new_run_id or uuid.uuid4().hex
        self.master.run_id = self.run_id
        # Opt-in durable workflows have more journal receipts. Legacy runs retain their
        # 128-record/16-MiB limits; individual items remain capped at 4 MiB.
        evidence.run_limits=getattr(evidence,'run_limits',{})
        evidence.run_limits[self.run_id]=(4096,64*1024**2)
        if run_id is None:
            if not 1 <= wall_seconds <= 30*86400:raise ValueError('Wall budget must be 1 second–30 days')
            self.journal.create(self.run_id,self.master.digest,
                dict(path=str(self.master.path),wall_seconds=wall_seconds,configuration=config),self.config,budgets or {})
        else:
            row = self.journal.run(run_id)
            if (row['target'] != self.master.digest or row['document']['path'] != str(self.master.path)
                    or row['config'] != self.config or fingerprint(row['document']['configuration']) != self.config):
                raise RecoveryRequired('Target, tool/model configuration, authority or implementation changed')
            # Validate all old payload hashes and completed receipts BEFORE acquiring/executing anything.
            evidence.read(self.run_id,self.master.digest)
            for task, data in self.journal.tasks(self.run_id).items():
                if data['state']=='completed':self.journal.receipt(self.run_id,task)
            with self.journal.lock:
                keys = [r[0] for r in self.journal.db.execute('SELECT DISTINCT key FROM durable_checkpoints WHERE run=?',(run_id,))]
            for key in keys:self.journal.load_checkpoint(run_id,key)
        self.fence = self.journal.acquire(self.run_id,self.owner)
        try:
            row = self.journal.run(self.run_id)
            self.wall_deadline = row['deadline']
            self.was_completed = row['state']=='completed'
            if not self.was_completed:
                if time.time() >= row['deadline']:raise BudgetExhausted('Persistent wall-clock deadline expired')
                self.journal.reserve(self.run_id,self.owner,self.fence,active_ms=int(window_seconds*1000))
                self.journal.set_state(self.run_id,'resuming' if run_id else 'running','Coordinator window started',self.owner,self.fence)
        except BaseException:
            self.journal.release(self.run_id,self.owner,self.fence)
            self.fence = None
            raise
        self.watcher = threading.Thread(target=self._heartbeat,name='rea-journal-heartbeat',daemon=True)
        self.watcher.start()

    def _heartbeat(self):
        while not self.closing.wait(.5):
            try:
                self.master.check()
                self.journal.heartbeat(self.run_id,self.owner,self.fence)
            except (Exception,KeyboardInterrupt):
                self.master.stop.set()
                return

    def specification(self, invocation, dependencies=()):
        op = self.registry.resolve(invocation)
        # Resource key includes stable machine identity. Native lease remains the final gate.
        resources = [invocation.machine+'/'+op.resource] if op.resource else []
        return dict(invocation=invocation.document(),operation=op.document(),
                    dependencies=list(dependencies),resources=resources)

    def _recover(self, task, invocation, operation):
        rows = self.journal.tasks(self.run_id)
        row = rows[task]
        if row['state'] not in ('unknown','failed','approval_required') or not row['attempts']:return
        result = operation.recover(self.master,invocation,row) if operation.recover else dict(state='wait',reason='No trusted external reconciliation adapter')
        self.master.check()
        if result.get('state')=='complete':
            self.journal.reconcile_complete(self.run_id,task,self.owner,self.fence,result['result'],result['evidence_refs'],result['reason'])
        elif result.get('state')=='import':
            self.journal.reconcile_import(self.run_id,task,self.owner,self.fence,result['importer'])
        elif result.get('state')=='retry' and row['attempts'] < operation.max_attempts:
            self.journal.transition_task(self.run_id,task,'waiting',result.get('reason','Verified safe retry'),self.owner,self.fence)
        else:
            self.journal.transition_task(self.run_id,task,'approval_required',
                result.get('reason','External outcome unknown or retry budget exhausted'),self.owner,self.fence)

    def execute(self, task, invocation, *, dependencies=(), handler=None, charges=None):
        self.master.check()
        if fingerprint(dict(registry=self.registry.manifest,authority=self.authority.document())) != self.manifest_digest:
            raise RecoveryRequired('Operation registry or authority mutated after run creation')
        operation = self.registry.resolve(invocation)
        spec = self.specification(invocation,dependencies)
        self.journal.add(self.run_id,task,spec)
        visible={e['id'] for e in self.master.store.read(self.run_id,self.master.digest)}
        if any(type(ref) is not int or ref not in visible for ref in invocation.evidence_refs):
            raise RecoveryRequired('Operation cites missing/foreign evidence; execution refused')
        row = self.journal.tasks(self.run_id)[task]
        if row['state']=='completed':return self.journal.receipt(self.run_id,task)
        if self.was_completed:raise RecoveryRequired('Completed run is sealed; create a new run')
        if not self.authority.permits(invocation,operation):
            self.journal.transition_task(self.run_id,task,'approval_required','Outside task-scoped authority',self.owner,self.fence)
            raise RecoveryRequired('Operation requires expanded operator authority')
        if operation.effect=='destructive' and not self.journal.approved(self.run_id,task):
            self.journal.transition_task(self.run_id,task,'approval_required','Destructive operation requires concrete approval',self.owner,self.fence)
            raise RecoveryRequired('Destructive operation not approved')
        if row['state']=='approval_required':
            # Policy approvals never resolve uncertain completion. A trusted recovery adapter must.
            if not row['attempts']:
                self.journal.transition_task(self.run_id,task,'waiting','Concrete policy approval verified',self.owner,self.fence)
        self._recover(task,invocation,operation)
        row = self.journal.tasks(self.run_id)[task]
        if row['state']=='completed':return self.journal.receipt(self.run_id,task)
        if row['state'] != 'waiting':raise RecoveryRequired('Task outcome requires reconciliation: '+task)
        # Re-discover actual resources on EVERY new attempt, not just restore remembered VM/tool state.
        discovery = operation.discover(self.master,invocation)
        if not isinstance(discovery,dict) or discovery.get('ready') is not True:
            self.journal.transition_task(self.run_id,task,'approval_required','Resource discovery/identity failed',self.owner,self.fence)
            raise RecoveryRequired('Resource unavailable or identity unverified')
        self.journal.event(self.run_id,task,'resource_discovered',discovery)
        self.master.check()
        if not self.journal.claim(self.run_id,task,self.owner,self.fence):
            raise RecoveryRequired('Task/resource reserved by another operation; refusing overlap')
        prior_identity=getattr(self.local,'operation_identity',None)
        try:
            self.journal.reserve(self.run_id,self.owner,self.fence,attempts=1,**(charges or {}))
            ctx = Context(self.master,task)
            ctx.operation_identity = dict(run=self.run_id,task=task,idempotency_key=spec['invocation']['idempotency_key'] or task,
                                          fence=self.fence,machine=invocation.machine)
            self.local.operation_identity=ctx.operation_identity
            # Capture only this task's records; other parallel agents are excluded.
            before = {e['id'] for e in ctx.evidence()}
            ctx.check()
            result = (handler or operation.handler)(ctx,invocation.parameters)
            self.master.check()
            refs = [e['id'] for e in ctx.evidence() if e['id'] not in before and e['agent']==ctx.agent]
            refs = list(dict.fromkeys([*invocation.evidence_refs,*refs]))
            self.journal.finish(self.run_id,task,self.owner,self.fence,result,refs)
            return result
        except BaseException as exc:
            try:self.journal.fail(self.run_id,task,self.owner,self.fence,exc)
            except OwnershipLost:pass
            raise
        finally:
            self.local.operation_identity=prior_identity

    def run_tasks(self, tasks):
        """Reuse MasterOrchestrator.run, preserving its parallelism and resource rules.

        Callers supply stable Invocation contracts, never persist callbacks/pickle.
        A reconstructed trusted workflow resolves handlers from the checked registry.
        """
        self.master.check()
        tasks = tuple(tasks)
        MasterOrchestrator.validate_plan(tasks)
        stage = self.stage
        self.stage += 1
        ids = {t.name:f'stage-{stage:03d}/{t.name}' for t in tasks}
        for task in tasks:
            if task.invocation is None:raise ValueError('Durable tasks need a registered invocation')
            self.journal.add(self.run_id,ids[task.name],self.specification(task.invocation,[ids[d] for d in task.dependencies]))
        current = self.journal.tasks(self.run_id)
        completed = {name for name,ident in ids.items() if current[ident]['state']=='completed'}
        pending = []
        for task in tasks:
            if task.name in completed:
                self.journal.receipt(self.run_id,ids[task.name])
                if task.replay is not None:task.replay(Context(self.master,task.name))
                continue
            def work(ctx, t=task):
                ran=False
                def trusted(actual, parameters):
                    nonlocal ran
                    ran=True
                    # Keep legacy agent identity/peer communication and provider provenance.
                    actual.agent = t.name
                    return self.master._execute(t)
                result=self.execute(ids[t.name],t.invocation,dependencies=[ids[d] for d in t.dependencies],handler=trusted)
                if not ran and t.replay is not None:t.replay(ctx)
                return result
            pending.append(replace(task,handler=work,dependencies=tuple(d for d in task.dependencies if d not in completed),alternative=None))
        if pending:
            report = MasterOrchestrator.run(self.master,pending)
        else:
            report = dict(run_id=self.run_id,target_sha256=self.master.digest,status='completed',reason=None,tasks={},evidence=self.master.store.read(self.run_id,self.master.digest))
        states = self.journal.tasks(self.run_id)
        report['tasks'] = {name:states[ident]['state'] for name,ident in ids.items()}
        report['status'] = 'completed' if all(s=='completed' for s in report['tasks'].values()) else 'partial'
        if self.master.stop.is_set():report['status']='aborted'
        self.journal.checkpoint(self.run_id,'scheduler',dict(stage=stage,tasks=report['tasks']),self.owner,self.fence)
        if report['status']!='completed':
            raise RecoveryRequired('Incomplete durable stage: '+canonical(report['tasks']))
        return report

    def once(self, key, callback, *, charges=None):
        """Atomic local control/evidence checkpoint; callback MUST NOT perform external I/O.

        Used for workflow bookkeeping/comparisons, not analysis tool execution.
        """
        with self.journal.transaction():
            self.journal._owned(self.run_id,self.owner,self.fence)
            saved = self.journal.load_checkpoint(self.run_id,key)
            if saved is not None:return saved['result']
            if charges:self.journal._reserve(self.run_id,self.owner,self.fence,**charges)
            result = callback()
            envelope = dict(run=self.run_id,target=self.master.digest,config=self.config,key=key,
                            revision=1,state=dict(result=result))
            self.journal.db.execute('INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)',
                (self.run_id,key,1,canonical(envelope),fingerprint(envelope)))
            return result

    def close(self, *, completed=False, reason='Coordinator window ended'):
        if self.fence is None:return
        self.closing.set()
        self.watcher.join(timeout=2)
        try:
            # A cooperative cancellation may leave attempts without a completion receipt.
            self.master.stop.set()
            self.journal.interrupt(self.run_id,self.owner,self.fence)
            tasks = self.journal.tasks(self.run_id)
            state = 'completed' if (completed or self.was_completed) and tasks and all(t['state']=='completed' for t in tasks.values()) else 'paused'
            if any(t['state'] in ('approval_required','unknown') for t in tasks.values()):state='approval_required'
            elif any(t['state']=='failed' for t in tasks.values()):state='failed'
            self.journal.set_state(self.run_id,state,reason,self.owner,self.fence)
            self.journal.release(self.run_id,self.owner,self.fence)
        finally:self.fence=None

    def __enter__(self):return self
    def __exit__(self,kind,exc,tb):self.close(completed=kind is None,reason=str(exc) if exc else 'Coordinator completed')


def local_discovery(master, invocation):
    master.check()
    return dict(ready=invocation.machine=='local',machine=invocation.machine,
                target_sha256=master.digest,validation='fresh local target signature/hash at coordinator acquisition')


def local_read_recovery(master, invocation, row):
    master.check()
    if row['state']=='failed' and row.get('error'):
        try:error=json.loads(row['error'])
        except ValueError:error={}
        if error.get('type') not in ('AnalysisStopped','ConnectionError','TimeoutError','MemoryError','KeyboardInterrupt'):
            return dict(state='wait',reason='Deterministic failure; unchanged retry refused')
    return dict(state='retry',reason='Local read/compute only; no native process or remote side effect')
