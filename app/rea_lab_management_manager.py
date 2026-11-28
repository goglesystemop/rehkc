"""Durable requirement → preparation → verified health workflow for an enrolled Lab."""
from contextlib import contextmanager
from pathlib import Path

from rea_lab_client import LabTools
from rea_lab_management_policy import (
    DELEGATED, PROVISIONER, QUERY, SCOPE, PRIVILEGES, admit, capabilities, operations, parameters, proposal_schema, schema,
)
from rea_lab_registry import immutable_request, load_json
from rea_model_adapter import validate
from rea_lab_service_broker_policy import CREATE, DELETE, INSPECT, START, STOP
from rea_operations import Authority, Invocation, Operation, OperationRegistry, fingerprint
from rea_run_coordinator import RunCoordinator, code_identity
from rea_task_store import RecoveryRequired

PLAN = 'lab.management.plan'


def plan_preparation(request, requirement, observation):
    """Only a bound catalog ID can become an approved preparation request."""
    try:
        validate({'tool_id': requirement}, proposal_schema(request))
    except ValueError as exc:
        raise PermissionError('Requirement is outside the enrolled package catalog') from exc
    if observation.get('state') != 'unavailable' or observation.get('scm', {}).get('winerror') != 1060:
        raise RecoveryRequired('A missing service must be established by a fresh scoped SCM query')
    admit(request, PROVISIONER, CREATE, CREATE, parameters(request))
    return dict(schema='rea.management-plan/1', requirement=requirement, state='approved',
                machine_id=request['machine_id'], grant_sha256=fingerprint(request['grant']),
                package_sha256=fingerprint(request['recipe']), request_sha256=fingerprint(request),
                discovery_ref=observation['evidence_ref'], steps=[CREATE, QUERY, START],
                postcondition='live Session 0 service identity, version and ready evidence')


class ManagementWorkflow:
    def __init__(self, delegate, provisioner, provisioner_pin):
        self.delegate = delegate
        self.provisioner = provisioner
        self.provisioner_pin = provisioner_pin
        self.request = delegate.capabilities['providers']['request']
        self.machine = self.request['machine_id']
        self.clients = {DELEGATED: delegate}
        self.check_client(delegate, DELEGATED)
        self.registry = OperationRegistry()
        for role in (PROVISIONER, DELEGATED):
            for operation in operations(role):
                self.register(role, operation)
        self.registry.register(Operation(PLAN, '1', schema(self.request), None, effect='compute', privilege=PRIVILEGES[DELEGATED],
                                         discover=lambda master, inv: dict(ready=master.digest == fingerprint(self.request))))
        self.authority = Authority('operator', {self.machine: dict(operations=list(self.registry.operations),
                                                        privileges=list(PRIVILEGES.values()))})

    def check_client(self, lab, role):
        caps = lab.capabilities
        provider = caps['providers']
        if (caps['machine_id'] != self.machine or provider['request'] != self.request
                or provider.get('input_scope') != SCOPE or provider.get('request_sha256') != fingerprint(self.request)
                or provider.get('management') != capabilities(role) or set(caps['operations']) != set(operations(role))):
            raise RecoveryRequired('Management Worker capability or immutable target mismatch')
        execution = caps['execution']
        service = execution['service']
        if execution['code_identity'] != code_identity():
            raise RecoveryRequired('Management Worker code differs from controller')
        if role == PROVISIONER:
            if (caps['worker_id'] != self.provisioner_pin['worker_id']
                    or execution['configuration_sha256'] != self.provisioner_pin['configuration_sha256']
                    or service['installation_manifest_sha256'] != self.provisioner_pin['manifest_sha256']
                    or service['name'] != self.request['pair'] + '-Broker' or service['sid'] != 'S-1-5-18'):
                raise RecoveryRequired('Provisioner worker, manifest or token does not match enrollment')
        elif caps['execution']['service']['sid'] != self.request['catalog']['manager_sid']:
            raise RecoveryRequired('Delegated worker token does not match enrollment')

    @contextmanager
    def client(self, role, master, task, invocation, recovery):
        if role == DELEGATED:
            yield self.delegate
        else:
            activation = getattr(self.provisioner, 'for_operation', None)
            session = activation(master, task, invocation, recovery) if activation else self.provisioner()
            with session as lab:
                self.check_client(lab, role)
                self.clients[role] = lab
                try:
                    yield lab
                finally:
                    del self.clients[role]

    def register(self, role, operation):
        def discover(master, inv):
            lab = self.clients[role]
            lab.bind(master)
            current = lab.transport.call('capabilities', {})
            self.check_client(lab, role)
            return dict(ready=current['worker_id'] == lab.capabilities['worker_id']
                        and current['manifest_sha256'] == lab.capabilities['manifest_sha256']
                        and current['execution'] == lab.capabilities['execution'])

        def recover(master, inv, row):
            return self.clients[role].recover(master, inv, row)

        self.registry.register(Operation(operation, '1', schema(self.request), None,
            privilege=PRIVILEGES[role], effect='read' if operation in (QUERY, INSPECT) else 'temporary',
            resource='scoped-scm', max_attempts=1, discover=discover, recover=recover,
            verification='validated Windows Worker receipt with postcondition and source evidence',
            rollback='separate typed reconcile of this owned service only'))

    def run(self, requirement, state, evidence, *, resume=None, cleanup=False, reconcile=False):
        if reconcile and (not resume or not cleanup):
            raise ValueError('Reconciliation requires an existing run and explicit cleanup')
        if requirement != self.request['recipe']['id']:
            raise PermissionError('Requirement is outside the enrolled package catalog')
        target = immutable_request(self.request, state)
        execution = self.delegate.capabilities['execution']
        delegate_pin = dict(worker=self.delegate.worker_identity, configuration_sha256=execution['configuration_sha256'],
                            installation_manifest_sha256=execution['service']['installation_manifest_sha256'])
        config = dict(requirement=requirement, delegate=delegate_pin, provisioner=self.provisioner_pin,
                      grant_sha256=fingerprint(self.request['grant']))
        coordinator = RunCoordinator(target, evidence, self.registry, self.authority, configuration=config,
                                     run_id=resume, window_seconds=240, wall_seconds=3600)
        results = {}
        status = 'blocked'
        reason = None
        params = parameters(self.request)

        def step(role, op, task=None, parent=None):
            task = task or op
            parent_ref = results[parent]['evidence_ref'] if parent else None
            inv = Invocation(op, params, machine=self.machine, evidence_refs=() if parent_ref is None else (parent_ref,))
            dependencies = () if parent is None else (parent,)
            # Cached tasks need no SCM activation or external lease.
            row = coordinator.journal.tasks(coordinator.run_id).get(task, {})
            if row.get('state') == 'completed':
                result = coordinator.execute(task, inv, dependencies=dependencies)
            else:
                with self.client(role, coordinator.master, task, inv, bool(row.get('attempts'))) as lab:
                    result = coordinator.execute(task, inv, dependencies=dependencies,
                                                 handler=lambda ctx, _: lab.execute_management(ctx, inv))
            results[task] = result
            return result

        def require(result, *allowed):
            if result.get('state') not in allowed:
                raise RecoveryRequired('SCM postcondition requires reconciliation: ' + str(result.get('reason', result.get('state'))))
            return result

        try:
            if not coordinator.was_completed:
                if reconcile:
                    observed = require(step(PROVISIONER, INSPECT, task=INSPECT+'/1'), 'inspected', 'deleted')
                    if observed['state'] != 'deleted':
                        if observed['scm']['status']['state'] == 4:
                            require(step(DELEGATED, STOP, task=STOP+'/1', parent=INSPECT+'/1'), 'stopped')
                        require(step(PROVISIONER, DELETE, task=DELETE+'/1', parent=INSPECT+'/1'), 'deleted')
                    status = 'reconciled'
                else:
                    missing = require(step(DELEGATED, QUERY), 'unavailable')
                    inv = Invocation(PLAN, params, machine=self.machine, evidence_refs=(missing['evidence_ref'],))

                    def plan(ctx, _):
                        value = plan_preparation(self.request, requirement, missing)
                        return dict(value, evidence_ref=ctx.publish('lab_preparation_plan', value, [missing['evidence_ref']]))

                    results[PLAN] = coordinator.execute(PLAN, inv, dependencies=(QUERY,), handler=plan)
                    require(step(PROVISIONER, CREATE, parent=PLAN), 'created')
                    require(step(DELEGATED, QUERY, task=QUERY+'/1', parent=CREATE), 'inspected')
                    ready = require(step(DELEGATED, START, parent=QUERY+'/1'), 'ready')
                    usage = require(step(DELEGATED, QUERY, task=QUERY+'/2', parent=START), 'inspected')
                    if usage.get('process') != ready['process'] or usage.get('ready') is not True:
                        raise RecoveryRequired('Dependent service use did not observe the verified tool process')
                    if cleanup:
                        require(step(DELEGATED, STOP, parent=QUERY+'/2'), 'stopped')
                        require(step(PROVISIONER, DELETE, parent=STOP), 'deleted')
                        status = 'completed'
                    else:
                        status = 'ready'
            else:
                status = 'completed'
        except (RecoveryRequired, OSError) as exc:
            reason = str(exc)
        finally:
            coordinator.close(completed=status in ('completed','reconciled'), reason=reason or status)
        return dict(schema='rea.windows-management-report/1', status=status, reason=reason, run_id=coordinator.run_id,
            results=results, evidence=evidence.read(coordinator.run_id, coordinator.master.digest),
            durable_state=coordinator.journal.run(coordinator.run_id)['state'])


def native_workflow(provisioner_root, delegate_root):
    """Bounded on-demand launch through a verified operator-owned SCM enrollment."""
    from rea_lab_scm import SCM, STOPPED
    from rea_lab_windows_service_install import OwnedServices
    owned = OwnedServices(provisioner_root)
    low = OwnedServices(delegate_root)
    if (owned.manifest['analysis_profile'] != PROVISIONER or low.manifest['analysis_profile'] != DELEGATED
            or owned.manifest['delegate_sid'] != low.manifest['roles']['executor']['sid']):
        raise PermissionError('Matching operator-owned W4-C enrollments required')
    high_profile = load_json(owned.root/'client/client.json', private=True)
    high_pin = dict(worker_id=high_profile['expected_worker_id'], manifest_sha256=owned.state['manifest_sha256'],
                    configuration_sha256=owned.manifest['roles']['executor']['configuration_sha256'])

    @contextmanager
    def activation():
        from rea_lab_platform import get_platform
        with get_platform().storage.lock(owned.root/'client/activation.lock', blocking=False):
            with SCM() as scm:
                if any(scm.status(name)['state'] != STOPPED for name in owned.names.values()):
                    raise RecoveryRequired('Provisioner already active; existing session must be reconciled')
            try:
                owned.start('executor')
                owned.start('control')
                with client_for(owned.root) as lab:
                    yield lab
            finally:
                try:
                    owned.stop('control')
                finally:
                    owned.stop('executor')

    return client_for(low.root), activation, high_pin


@contextmanager
def client_for(root):
    import time
    profile = load_json(Path(root)/'client/client.json', private=True)
    deadline = time.monotonic() + 15
    while True:
        try:
            lab = LabTools(profile)
            break
        except (OSError, EOFError, RecoveryRequired):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)
    try:
        yield lab
    finally:
        lab.close()
