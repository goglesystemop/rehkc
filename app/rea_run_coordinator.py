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
from rea_task_store import TaskStore, RecoveryRequired, OwnershipLost, BudgetExhausted, SafePauseReached, process_identity
from rea_task_contract import TaskContract, ContractViolation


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
        self._safe_pause_reason = None
        from rea_request_budget import POLICY as REQUEST_BUDGET_POLICY
        self.model_request_budget = (configuration or {}).get('model_request_budget')
        if self.model_request_budget not in (None, REQUEST_BUDGET_POLICY):
            raise RecoveryRequired('Unknown model request reservation policy')
        config = dict(registry=registry.manifest, authority=authority.document(),
                      configuration=configuration or {}, code_identity=code_identity())
        self.config = fingerprint(config)
        self.manifest_digest = fingerprint(dict(registry=registry.manifest,authority=authority.document()))
        self.master = MasterOrchestrator(target,evidence,timeout=window_seconds)
        self.master.coordinator = self
        requested=(configuration or {}).get('task_contract')
        self.task_contract=TaskContract.parse(requested,self.master.digest) if requested is not None else None
        raw_guest_os = (configuration or {}).get('lab_guest_os')
        if raw_guest_os is not None:
            if not isinstance(raw_guest_os, dict) or raw_guest_os.get('trusted') is not True:
                raise RecoveryRequired('RunCoordinator refused untrusted or malformed LAB guest OS context')
            self.guest_os_context = dict(raw_guest_os)
        else:
            self.guest_os_context = None
        self.master.guest_os_context = self.guest_os_context
        self._has_ida_sidecar = isinstance(((configuration or {}).get('lab_worker') or {}).get('ida_sidecar'), dict)
        self.master.run = self.run_tasks
        # Preserve the native check and let every existing Context.check() also enforce ownership.
        native_check = self.master.check
        contract_pin=self.task_contract
        def checked():
            native_check()
            if self.task_contract!=contract_pin:raise RecoveryRequired('Task contract mutated after run creation')
            if not getattr(self,'was_completed',False) and not getattr(self,'settled_negative',False) and time.time() >= getattr(self,'wall_deadline',float('inf')):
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
            from rea_api_provider_runtime import coordinate_run_creation_with_api_registry
            coordinate_run_creation_with_api_registry(
                configuration,
                lambda: self.journal.create(self.run_id,self.master.digest,
                    dict(path=str(self.master.path),wall_seconds=wall_seconds,configuration=config),self.config,budgets or {}),
            )
        else:
            row = self.journal.run(run_id)
            if row['state'] == 'cancelled':
                raise RecoveryRequired('Run was cancelled by operator; create a new run')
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
            from rea_inference_receipts import negative_tasks
            settled=self.journal.tasks(self.run_id)
            self.settled_negative=bool(settled and all(t['state']=='completed' for t in settled.values()) and negative_tasks(self.journal,self.run_id))
            if not self.was_completed and not self.settled_negative:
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
        if self.task_contract:
            try:self.task_contract.invocation(invocation,self.master.digest)
            except ContractViolation as exc:
                self.once('task-contract-denial/'+fingerprint(invocation.document()),lambda:
                    self.master.record('admission','task_contract_rejection',dict(
                        contract_sha256=self.task_contract.digest,invocation=invocation.document(),
                        reason=exc.code,native_dispatch=False)))
                raise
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

    def _check_safe_pause(self, boundary):
        """Honor a durable cooperative pause request cleanly before starting the next unstarted step."""
        if self._safe_pause_reason:
            raise SafePauseReached(self._safe_pause_reason)
        if self.fence is None or self.was_completed or self.settled_negative:
            return
        cp = self.journal.load_checkpoint(self.run_id, 'operator-pause-request')
        req = cp.get('result') if isinstance(cp, dict) else None
        if not (isinstance(req, dict) and req.get('active') is True and req.get('requested_fence') == self.fence):
            return
        from datetime import datetime, timezone
        ts = datetime.now(timezone.utc).isoformat()
        ack_id = None
        with self.journal.transaction():
            self.journal._owned(self.run_id, self.owner, self.fence)
            fresh_cp = self.journal.load_checkpoint(self.run_id, 'operator-pause-request')
            fresh = fresh_cp.get('result') if isinstance(fresh_cp, dict) else None
            if not (isinstance(fresh, dict) and fresh.get('active') is True and fresh.get('requested_fence') == self.fence):
                if self._safe_pause_reason:
                    raise SafePauseReached(self._safe_pause_reason)
                return
            completed_tasks = sorted(
                tid for tid, t in self.journal.tasks(self.run_id).items() if t.get('state') == 'completed'
            )
            req_ref = fresh.get('evidence_ref')
            parents = [req_ref] if type(req_ref) is int else []
            ack_payload = dict(
                schema='rea.safe-pause-reached/1',
                run_id=self.run_id,
                target_sha256=self.master.digest,
                pause_request_ref=req_ref,
                boundary=str(boundary),
                fence=self.fence,
                completed_tasks_count=len(completed_tasks),
                reason=fresh.get('reason', 'operator_safe_pause'),
                timestamp_utc=ts,
            )
            ack_id = self.master.store.append(
                self.run_id, self.master.digest, 'coordinator',
                'operator_safe_pause_reached', ack_payload, parents,
            )
            last_rev = self.journal.db.execute(
                'SELECT COALESCE(MAX(revision), 0) FROM durable_checkpoints WHERE run=? AND key=?',
                (self.run_id, 'operator-pause-request'),
            ).fetchone()[0]
            rev = last_rev + 1
            updated = dict(
                fresh, active=False, acknowledged=True, acknowledged_ref=ack_id,
                acknowledged_fence=self.fence, boundary=str(boundary), acknowledged_utc=ts,
            )
            envelope = dict(
                run=self.run_id, target=self.master.digest, config=self.config,
                key='operator-pause-request', revision=rev, state=dict(result=updated),
            )
            self.journal.db.execute(
                'INSERT INTO durable_checkpoints VALUES(?,?,?,?,?)',
                (self.run_id, 'operator-pause-request', rev, canonical(envelope), fingerprint(envelope)),
            )
            self.journal._event(self.run_id, str(boundary), 'operator_safe_pause_reached', dict(
                evidence_ref=ack_id, pause_request_ref=req_ref, boundary=str(boundary),
                completed_tasks_count=len(completed_tasks), fence=self.fence, timestamp_utc=ts,
            ))
        self._safe_pause_reason = (
            f"Güvenli adım sınırında duraklatıldı (sonraki adım: {boundary}; kanıt #{ack_id})"
        )
        raise SafePauseReached(self._safe_pause_reason)

    def execute(self, task, invocation, *, dependencies=(), handler=None, charges=None, request_budget=None):
        is_inference_op = invocation.operation in ('routing.inference', 'routing.inference.v2')
        reserved_amounts = dict(attempts=1, **(charges or {}))
        def _record_pre_claim_if_unstarted(stop_exc):
            if not is_inference_op or self.fence is None:
                return
            existing = self.journal.tasks(self.run_id).get(task)
            if existing is None or (existing['state'] == 'waiting' and not existing['attempts'] and existing['receipt'] is None):
                self.journal.record_pre_dispatch_abort(
                    self.run_id, task, self.owner, self.fence,
                    stage='coordinator_pre_claim', cause=stop_exc,
                )
        try:
            self.master.check()
            if self.settled_negative and task not in self.journal.tasks(self.run_id):
                raise RecoveryRequired('Settled negative run is read-only; create a new authorized run')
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
            self._check_safe_pause(task)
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
            # OS-FIRST enforcement at RunCoordinator dispatch boundary BEFORE discovery/claim/execution.
            if invocation.machine != 'local' and self.guest_os_context is not None:
                from rea_lab_os_context import adapter_kind_for_operation, require_guest_os_adapter
                adapter_kind = adapter_kind_for_operation(invocation.operation, has_ida_sidecar=self._has_ida_sidecar)
                if adapter_kind is not None:
                    try:
                        require_guest_os_adapter(self.guest_os_context, adapter_kind)
                    except RecoveryRequired:
                        self.journal.transition_task(self.run_id, task, 'approval_required', 'Guest OS adapter gate refused', self.owner, self.fence)
                        raise
            # Re-discover actual resources on EVERY new attempt, not just restore remembered VM/tool state.
            discovery = operation.discover(self.master,invocation)
            if not isinstance(discovery,dict) or discovery.get('ready') is not True:
                self.journal.transition_task(self.run_id,task,'approval_required','Resource discovery/identity failed',self.owner,self.fence)
                raise RecoveryRequired('Resource unavailable or identity unverified')
            self.journal.event(self.run_id,task,'resource_discovered',discovery)
            self.master.check()
        except (AnalysisStopped, BudgetExhausted, SafePauseReached) as pre_claim_stop:
            _record_pre_claim_if_unstarted(pre_claim_stop)
            raise
        try:
            if request_budget is None:
                claimed = self.journal.claim(self.run_id,task,self.owner,self.fence)
            else:
                if not is_inference_op:
                    raise ValueError('Request reservation requires an inference task')
                claimed = self.journal.claim(self.run_id,task,self.owner,self.fence,
                                             request_budget=request_budget,charges=reserved_amounts)
        except BudgetExhausted as stop_exc:
            _record_pre_claim_if_unstarted(stop_exc)
            raise
        if not claimed:
            raise RecoveryRequired('Task/resource reserved by another operation; refusing overlap')
        prior_identity=getattr(self.local,'operation_identity',None)
        is_abortable_op = is_inference_op or invocation.operation == 'agent.decision'
        reserved_ok = request_budget is not None
        handler_started = False
        try:
            if not reserved_ok:
                self.journal.reserve(self.run_id,self.owner,self.fence,**reserved_amounts)
                reserved_ok = True
            ctx = Context(self.master,task)
            ctx.operation_identity = dict(run=self.run_id,task=task,idempotency_key=spec['invocation']['idempotency_key'] or task,
                                          fence=self.fence,machine=invocation.machine)
            self.local.operation_identity=ctx.operation_identity
            # Capture only this task's records; other parallel agents are excluded.
            before = {e['id'] for e in ctx.evidence()}
            ctx.check()
            handler_started = True
            result = (handler or operation.handler)(ctx,invocation.parameters)
            self.master.check()
            refs = [e['id'] for e in ctx.evidence() if e['id'] not in before and e['agent']==ctx.agent]
            refs = list(dict.fromkeys([*invocation.evidence_refs,*refs]))
            self.journal.finish(self.run_id,task,self.owner,self.fence,result,refs)
            return result
        except BaseException as exc:
            from rea_inference import PreDispatchAborted
            if isinstance(exc, PreDispatchAborted) and is_abortable_op:
                try:
                    self.journal.abort_pre_dispatch(
                        self.run_id, task, self.owner, self.fence,
                        reserved_amounts if reserved_ok else {}, exc,
                    )
                except OwnershipLost:
                    raise
                raise exc.cause from exc
            if (is_inference_op and not handler_started
                    and isinstance(exc, (AnalysisStopped, BudgetExhausted, SafePauseReached))):
                abort = PreDispatchAborted(exc, stage='coordinator_pre_handler')
                try:
                    self.journal.abort_pre_dispatch(
                        self.run_id, task, self.owner, self.fence,
                        reserved_amounts if reserved_ok else {}, abort,
                    )
                except OwnershipLost:
                    raise
                raise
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
            self._check_safe_pause(f'stage-{stage:03d}')
            report = MasterOrchestrator.run(self.master,pending)
        else:
            report = dict(run_id=self.run_id,target_sha256=self.master.digest,status='completed',reason=None,tasks={},evidence=self.master.store.read(self.run_id,self.master.digest))
        states = self.journal.tasks(self.run_id)
        report['tasks'] = {name:states[ident]['state'] for name,ident in ids.items()}
        report['status'] = 'completed' if all(s=='completed' for s in report['tasks'].values()) else 'partial'
        if self.master.stop.is_set():report['status']='aborted'
        self.journal.checkpoint(self.run_id,'scheduler',dict(stage=stage,tasks=report['tasks']),self.owner,self.fence)
        if report['status']!='completed':
            if self._safe_pause_reason:
                raise SafePauseReached(self._safe_pause_reason)
            raise RecoveryRequired('Incomplete durable stage: '+canonical(report['tasks']))
        return report

    def once(self, key, callback, *, charges=None, request_budget=None):
        """Atomic local control/evidence checkpoint; callback MUST NOT perform external I/O.

        Used for workflow bookkeeping/comparisons, not analysis tool execution.
        """
        with self.journal.transaction():
            self.journal._owned(self.run_id,self.owner,self.fence)
            saved = self.journal.load_checkpoint(self.run_id,key)
            if saved is not None:return saved['result']
            if charges:self.journal._reserve(self.run_id,self.owner,self.fence,request_budget=request_budget,**charges)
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
            from rea_inference_receipts import negative_tasks
            current_run_state = self.journal.run(self.run_id)['state']
            if current_run_state == 'cancelled':
                state = 'cancelled'
            else:
                state = 'completed' if (completed or self.was_completed) and tasks and all(t['state']=='completed' for t in tasks.values()) else 'paused'
                if any(t['state'] in ('approval_required','unknown') for t in tasks.values()):state='approval_required'
                elif any(t['state']=='failed' for t in tasks.values()):state='failed'
                # Opt-in v2 settles inference accounting without certifying a goal.
                # Legacy receipt shapes and completed runs are not reinterpreted.
                elif negative_tasks(self.journal,self.run_id):
                    state='failed'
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
