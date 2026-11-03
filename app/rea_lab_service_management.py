"""Native W4-C service handlers with disjoint SCM tokens and a sealed handoff."""
import hashlib
import json
from pathlib import Path
import shutil
import time

from rea_lab_management_policy import (
    BACKEND, DELEGATED, PROVISIONER, QUERY, RIGHTS, SERVICE_MASK, SCOPE, PRIVILEGES,
    admit, capabilities, operations, parameters, request_for, schema,
)
from rea_lab_scm import SCM, RUNNING, OpenService, CloseService
from rea_lab_service_broker import EXPECTED_ACES, SERVICE_DACL, ServiceBroker, scm_rights
from rea_lab_service_broker_policy import BUDGET, CREATE, INSPECT, KIND, SYSTEM, virtual_sid
from rea_lab_windows_security import observation_lock, publish_readable, read_verified, token_has_sid
from rea_operations import Operation, canonical, fingerprint
from rea_task_store import RecoveryRequired
from rea_win32 import c

MAX_MANIFEST = 1024 * 1024


class ServiceManagement(ServiceBroker):
    def __init__(self, config, platform):
        profile = config['management']
        self.role = profile['profile']
        self.request = profile['request']
        self.catalog = self.request['catalog']
        self.platform = platform
        self.storage = platform.storage
        self.store = platform.lifecycle.store
        self.root = Path(self.request['root'])
        self.active = self.root / 'active'
        self.quarantine = self.root / 'quarantine'
        self.shared = self.root / 'handoff'
        self.state_pin = profile['active_identity']
        self.owner = profile['owner']
        self.readers = profile['runtime_readers']
        self.test = profile['test']
        self.name = self.catalog['service_name']
        self.delegate = self.catalog['manager_sid']
        self.broker_sid = virtual_sid(self.request['pair'] + '-Broker')
        self.metadata = platform.lifecycle.execution_metadata()
        self.target = fingerprint(self.request)
        high = self.role == PROVISIONER
        role_name = self.request['pair'] + '-Broker' if high else self.catalog['manager_name']
        expected_sid = SYSTEM if high else self.delegate
        expected_account = 'LocalSystem' if high else 'NT SERVICE\\' + role_name
        if (not operations(self.role) or platform.name != 'windows-native-service'
                or self.metadata['name'] != role_name or self.metadata['sid'] != expected_sid
                or self.metadata['account'] != expected_account or self.metadata['session_id'] != 0
                or high and not token_has_sid(self.broker_sid)
                or self.test not in ('normal', 'cut_create', 'cut_partial', 'control_cut')
                or high and Path(config['root']) != self.root / 'executor/state'
                or set(config['targets']) != {self.target}
                or self.request != request_for(self.store.machine_id, self.request['pair'], self.root,
                    self.catalog['files'], self.request['grant'], self.request['recipe'], self.request['delegated_pair'])):
            raise PermissionError('Pinned Windows management enrollment, role or token mismatch')
        rights = scm_rights()
        if (rights['create_service']['granted'] != high or not high and any(
                rights[key]['granted'] for key in ('global_write_dacl', 'existing_change_config', 'existing_delete'))):
            raise PermissionError('Unexpected SCM rights on management role')
        self.native_identity = dict(provider='windows-service-management', input_scope=SCOPE, request=self.request,
            request_sha256=self.target, management=capabilities(self.role), rights=rights)

    def register(self, registry):
        for operation in operations(self.role):
            def handler(ctx, params, name=operation):
                return self.execute(ctx, name, params)
            registry.register(Operation(operation, '1', schema(self.request), handler, privilege=PRIVILEGES[self.role],
                effect='read' if operation in (QUERY, INSPECT) else 'temporary', resource=operation, max_attempts=1,
                discover=lambda master, inv: dict(ready=master.digest == self.target),
                verification='pinned enrollment, package manifest, SCM fingerprint, ownership and typed postcondition',
                rollback='reconcile using the journal before quarantining the enrolled service'))

    def authorize(self, operation, task, params):
        admit(self.request, self.role, operation, task, params)

    def operation_lock(self):
        return observation_lock(self.shared/'gate', owner=self.owner, readers=[self.delegate])

    def service_aces(self):
        return EXPECTED_ACES | {(self.delegate, SERVICE_MASK)}

    def service_dacl(self):
        return SERVICE_DACL + f'(A;;{SERVICE_MASK:#x};;;{self.delegate})'

    def package(self):
        request = self.request
        deadline = time.monotonic() + request['grant']['budget']['max_seconds']
        manifest = read_verified(self.shared/'runtime.json', self.owner, [self.delegate], max_bytes=MAX_MANIFEST)
        files = json.loads(manifest)
        if (fingerprint(files) != request['recipe']['runtime_sha256']
                or any(files.get(name) != sha for name, sha in self.catalog['files'].items())):
            raise PermissionError('Management runtime closure manifest does not match approved package')
        total = 0
        for relative, digest in files.items():
            if time.monotonic() >= deadline:
                raise TimeoutError('Management package verification deadline expired')
            raw = read_verified(self.root/relative, self.owner, self.readers)
            total += len(raw)
            if total > request['grant']['budget']['max_staged_bytes'] or hashlib.sha256(raw).hexdigest() != digest:
                raise PermissionError('Management runtime SHA256 or package byte budget mismatch: '+relative)
        return dict(runtime_sha256=fingerprint(files), bytes=total, files=len(files), acl_verified=True,
                    version=request['recipe']['version'], backend=BACKEND)

    def state_identity(self, path):
        identity = self.storage.package_directory(path, owner=self.catalog['sid'], readers=[self.delegate])
        if {key: value for key, value in identity.items() if key != 'acl'} != self.state_pin:
            raise PermissionError('Enrolled service state directory identity changed')
        return identity

    def quarantine_state(self, identity):
        self.storage.quarantine_package_directory(self.active, self.quarantine, identity,
                                                  owner=self.catalog['sid'], readers=[self.delegate])

    def health(self):
        value = json.loads(read_verified(self.active/'health.json', self.catalog['sid'], [self.delegate],
                                         max_bytes=BUDGET['readiness_bytes']))
        if (value.get('schema') != 'rea.service-fixture-health/1'
                or value.get('generation') != self.catalog['generation']
                or value.get('version') != self.request['recipe']['version']):
            raise PermissionError('Service health generation or version differs from approved package')
        return value

    def process_query_attestation(self, health):
        if self.role == DELEGATED:
            return health.get('manager_process_acl'), self.delegate
        return super().process_query_attestation(health)

    def publish(self, ctx, state, **details):
        record = dict(schema='rea.windows-management-state/1', state=state, input_scope=SCOPE,
            service_name=self.name, service_sid=self.catalog['sid'], generation=self.catalog['generation'],
            package_sha256=self.request['recipe']['runtime_sha256'], recipe=self.request['recipe'],
            management_profile=self.role, service=self.metadata,
            provenance=dict(target_sha256=self.target, operation_identity=ctx.operation_identity,
                machine_id=self.store.machine_id, worker_id=self.store.worker_id,
                grant_sha256=fingerprint(self.request['grant'])), **details)
        if state == 'ready':
            record.update(evidence_level='operation_verified', tool_version=self.health()['version'])
        return dict(record, evidence_ref=ctx.publish(KIND, record))

    def registration_created(self, ctx, scm):
        self.publish(ctx, 'registration_created', scm=self.probe(scm), scm_call='CreateServiceW', winerror=0)
        if self.test == 'cut_partial':
            self.cut_window(ctx)

    @staticmethod
    def cut_window(ctx):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            ctx.check()
            time.sleep(.05)

    def publish_ownership(self, ctx, snapshot):
        super().publish_ownership(ctx, snapshot)
        witness = dict(schema='rea.service-ownership-handoff/1', target_sha256=self.target,
            machine_id=self.store.machine_id, operation_identity=ctx.operation_identity,
            worker_id=self.store.worker_id, scm_sha256=snapshot['fingerprint'])
        publish_readable(self.shared/'ownership.json', canonical(witness).encode(), owner=SYSTEM,
                         readers=[self.delegate])

    def handoff(self):
        witness = json.loads(read_verified(self.shared/'ownership.json', SYSTEM, [self.delegate], max_bytes=4096))
        if (witness['schema'] != 'rea.service-ownership-handoff/1' or witness['target_sha256'] != self.target
                or witness['machine_id'] != self.store.machine_id or witness['operation_identity']['task'] != CREATE):
            raise RecoveryRequired('Protected provisioning ownership handoff does not match request')
        return witness

    def ownership(self, ctx):
        if self.role == PROVISIONER:
            return super().ownership(ctx)
        return self.handoff()['scm_sha256']

    def right_probes(self, scm):
        result = {}
        for key, mask in RIGHTS.items():
            h = OpenService(scm.handle, self.name, mask)
            if h:
                CloseService(h)
                result[key] = dict(granted=True, winerror=0)
            else:
                result[key] = dict(granted=False, winerror=c.get_last_error())
        if any(row != (dict(granted=True, winerror=0) if RIGHTS[key] & SERVICE_MASK
                       else dict(granted=False, winerror=5)) for key, row in result.items()):
            raise PermissionError('SCM delegated access differs from the enrolled mask')
        return result

    def after_start(self, ctx):
        if self.test == 'control_cut':
            self.cut_window(ctx)

    def apply(self, ctx, operation):
        if operation == CREATE:
            if shutil.disk_usage(self.root).free < self.request['grant']['budget']['min_free_bytes']:
                raise RecoveryRequired('Management disk reserve not met')
        if self.role == DELEGATED and operation == QUERY:
            with SCM() as scm:
                observed = self.observed(scm)
                if observed['state'] == 'absent':
                    return self.publish(ctx, 'unavailable', scm=observed, evidence_level='unavailable')
                if observed.get('fingerprint') != self.ownership(ctx):
                    raise RecoveryRequired('Service query differs from provisioning handoff')
                process, sid_source = self.process(observed) if observed['status']['state'] == RUNNING else (None, None)
                return self.publish(ctx, 'inspected', scm=observed, evidence_level='metadata_observed',
                    ownership=self.handoff(), rights=self.right_probes(scm), process=process,
                    sid_source=sid_source, ready=process is not None)
        return super().apply(ctx, operation)
