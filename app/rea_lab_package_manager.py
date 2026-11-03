"""Operator-only W4-A workflow on RunCoordinator and the enrolled Lab client."""

from rea_lab_registry import immutable_request
from rea_lab_windows_admin import OPERATIONS, PRIVILEGE, SCOPE, parameters, request_for, validate_submission
from rea_operations import Authority, Invocation, OperationRegistry, fingerprint
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired


class PackageManager:
    def __init__(self, lab):
        self.lab = lab
        self.machine = lab.capabilities['machine_id']
        self.request = request_for(self.machine)
        provider = lab.capabilities.get('providers', {})
        if (lab.input_scope != SCOPE or provider.get('request') != self.request
                or provider.get('request_sha256') != fingerprint(self.request)
                or set(lab.capabilities['operations']) != set(OPERATIONS)):
            raise ValueError('Sealed W4-A management enrollment required')
        self.registry = OperationRegistry()
        lab.register_durable_operations(self.registry, prefix='lab.package.')
        self.authority = Authority('operator', {self.machine: dict(operations=list(OPERATIONS), privileges=[PRIVILEGE])})

    def run(self, artifact, state, store, *, resume=None, rollback=False, reconcile=False):
        if reconcile and (not resume or not rollback):
            raise ValueError('Reconciliation requires explicit resume and rollback authorization')
        stage = parameters(self.request, artifact)
        validate_submission(OPERATIONS[0], stage)
        target = immutable_request(self.request, state)
        configuration = dict(input_scope=SCOPE, request=self.request, worker=self.lab.worker_identity,
                             operations=list(OPERATIONS), rollback_authorized=rollback)
        coordinator = RunCoordinator(target, store, self.registry, self.authority, run_id=resume,
                                     configuration=configuration, window_seconds=180, wall_seconds=3600)
        results = {}
        reason = None
        status = 'blocked'
        def apply(operation):
            params = stage if operation==OPERATIONS[0] else parameters(self.request)
            invocation = Invocation(operation, params, machine=self.machine)
            result = coordinator.execute(operation, invocation,
                handler=lambda ctx, _: self.lab.execute_package(ctx, invocation))
            results[operation] = result
            return result.get('state') if isinstance(result, dict) else None
        try:
            if reconcile:
                if coordinator.was_completed:
                    raise RecoveryRequired('A sealed completed run does not admit new writes')
                # The inspect operation independently checks the prior native state and
                # recorded ownership. A missing or ambiguous install cannot be replayed.
                apply(OPERATIONS[3])
                status = 'reconciled' if apply(OPERATIONS[4])=='rolled_back' else 'blocked'
            else:
                if apply(OPERATIONS[0]) != 'prepared' or apply(OPERATIONS[1]) != 'verified':
                    raise RecoveryRequired('Stage/verify has no successful postcondition')
                installed = apply(OPERATIONS[2])
                if installed=='verified' or (installed=='rollback_required' and results[OPERATIONS[2]].get('directory')):
                    inspected = apply(OPERATIONS[3])
                    if rollback and inspected in ('verified','rollback_required','rolled_back'):
                        status = 'completed' if apply(OPERATIONS[4])=='rolled_back' and installed=='verified' else (
                                 'reconciled' if results[OPERATIONS[4]]['state']=='rolled_back' else 'blocked')
                    elif installed==inspected=='verified':
                        status = 'completed'
                if status=='blocked':
                    reason='Package install/inspect/rollback postcondition needs review'
        except RecoveryRequired as exc:
            reason = str(exc)
        finally:
            coordinator.close(completed=status in ('completed','reconciled'), reason=reason or status)
        run = coordinator.run_id
        return dict(schema='rea.windows-package-report/1', status=status, reason=reason, run_id=run,
                    request_sha256=coordinator.master.digest, input_scope=SCOPE, results=results,
                    evidence=store.read(run, coordinator.master.digest), tasks=coordinator.journal.tasks(run),
                    durable_state=coordinator.journal.run(run)['state'])
