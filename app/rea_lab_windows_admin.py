"""W4-A sealed, data-only package preparation on an isolated Windows Worker."""
import base64
import binascii
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import time

from rea_model_adapter import object_schema
from rea_operations import Operation, canonical, fingerprint
from rea_task_store import RecoveryRequired

PROFILE = 'package-private-v1'
SCOPE = 'windows_package_request'
KIND = 'windows_package_observation'
PRIVILEGE = 'prepare_private_package'
STATES = ('prepared', 'applied', 'verified', 'rollback_required', 'rolled_back', 'unknown')
OPERATIONS = tuple('lab.package.' + name for name in ('stage', 'verify', 'install_scoped', 'inspect', 'rollback'))
FIXTURE = {
    'README.txt': 'REA W4-A source-known data fixture. No executable content.\n',
    'package.json': '{"id":"rea-w4a-fixture","version":"1.0.0"}\n',
}
ARTIFACT = canonical(dict(schema='rea.package-data/1', files=FIXTURE)).encode()
LIMIT = 4096
BUDGET = dict(artifact_bytes=LIMIT, output_bytes=4096, scratch_reserve_bytes=65536, timeout_seconds=18,
              max_runs=16, max_files=2)
CATALOG = dict(schema='rea.package-catalog/1', id='rea-w4a-fixture', version='1.0.0',
               source='reviewed REA data fixture', artifact_sha256=hashlib.sha256(ARTIFACT).hexdigest(),
               architecture='AMD64', profile=PROFILE, method='atomic-data-files/1',
               destination='executor/state/packages/<run>/active',
               privilege=PRIVILEGE, budget=BUDGET, services=[], registry=[],
               files={name: hashlib.sha256(value.encode()).hexdigest() for name, value in FIXTURE.items()},
               rollback='move only the journal-owned private directory to a retained quarantine')
TEST_FAULTS = frozenset({'cut', 'partial', 'wrong_postcondition', 'disk', 'denied', 'timeout', 'reboot', 'rollback_error'})


def request_for(machine):
    if not re.fullmatch('[0-9a-f]{32}', machine):
        raise ValueError('Invalid Worker machine identity')
    return dict(schema='rea.windows-package-request/1', input_scope=SCOPE,
                machine_id=machine, catalog=CATALOG,
                authority=dict(principal='operator', operations=list(OPERATIONS), privilege=PRIVILEGE,
                               scope='one sealed fixture in one private Worker profile'))


def parameters(request, artifact=None):
    value = dict(grant_sha256=fingerprint(request['authority']))
    if artifact is not None:
        value['artifact_b64'] = base64.b64encode(artifact).decode('ascii')
    return value


def validate_submission(operation, params):
    if operation != OPERATIONS[0]:
        return
    try:
        raw = base64.b64decode(params['artifact_b64'], validate=True)
    except (KeyError, ValueError, binascii.Error) as exc:
        raise ValueError('Invalid package encoding') from exc
    if len(raw) > LIMIT or base64.b64encode(raw).decode('ascii') != params['artifact_b64']:
        raise ValueError('Noncanonical or overbudget package transfer')
    if hashlib.sha256(raw).hexdigest() != CATALOG['artifact_sha256']:
        raise ValueError('Package artifact SHA256 mismatch')
    return raw


def test_faults(value):
    if (not isinstance(value, dict) or len(value) > len(TEST_FAULTS) + 1
            or any(not re.fullmatch('[0-9a-f]{32}', k) or v not in TEST_FAULTS for k, v in value.items())):
        raise ValueError('Only sealed isolated test fixtures can inject faults')
    return value


class WindowsPackage:
    sandbox = None
    ida = None

    def __init__(self, config, backend):
        self.platform = backend
        self.storage = backend.storage
        self.store = getattr(backend.lifecycle, 'store', None)
        if backend.name != 'windows-native-service' or self.store is None:
            raise ValueError('W4-A requires an isolated native SCM Executor')
        self.request = request_for(self.store.machine_id)
        profile = config['package']
        if set(profile) != {'request', 'test_faults'} or profile['request'] != self.request:
            raise ValueError('Sealed package request/catalog identity mismatch')
        self.faults = test_faults(profile['test_faults'])
        self.target = fingerprint(self.request)
        if set(config['targets']) != {self.target} or platform.machine().upper() != CATALOG['architecture']:
            raise ValueError('Wrong package target or Windows architecture')
        self.root = self.storage.private_directory(Path(config['root']) / 'packages')
        self.native_identity = dict(provider='windows-private-package', input_scope=SCOPE,
                                    request=self.request, request_sha256=self.target)

    def close(self):
        pass

    def register(self, registry):
        grant = fingerprint(self.request['authority'])
        for operation in OPERATIONS:
            props = dict(grant_sha256=dict(type='string', enum=[grant]))
            if operation == OPERATIONS[0]:
                props['artifact_b64'] = dict(type='string', maxLength=((LIMIT+2)//3)*4)
            def handler(ctx, params, name=operation):
                return self.execute(ctx, name, params)
            registry.register(Operation(operation, '1', object_schema(props), handler, privilege=PRIVILEGE,
                resource='package-reconciliation' if operation in OPERATIONS[3:] else 'package-preparation',
                effect='read' if operation in (OPERATIONS[1], OPERATIONS[3]) else 'temporary', max_attempts=1,
                discover=lambda master, invocation: dict(ready=master.digest == self.target),
                verification='sealed package request, NTFS owner/ACL, handle SHA256 and typed postcondition',
                rollback='quarantine only the journal-owned install directory with matching NTFS identity'))

    def previous(self, run, name):
        with self.store.lock:
            found = self.store.db.execute('SELECT id FROM lab_operations WHERE run=? AND task=?',
                                          (run, name)).fetchone()
        if not found:
            raise RecoveryRequired('Required package operation is absent: '+name)
        row = self.store.operation(found[0])
        if row['input']['operation'] != name or row['input']['target_sha256'] != self.target or row['realm'] != 'operator':
            raise RecoveryRequired('Package predecessor identity mismatch')
        return row

    def observations(self, row):
        with self.store.lock:
            return [json.loads(v[0])['payload'] for v in self.store.db.execute(
                'SELECT event FROM lab_observations WHERE operation=? ORDER BY id', (row['id'],))]

    def require(self, run, name, state):
        row = self.previous(run, name)
        if row['state'] != 'completed' or self.store.fetch(row['id'])['body']['result']['state'] != state:
            raise RecoveryRequired('Package predecessor has no matching verified receipt: '+name)
        return row

    def publish(self, ctx, state, **details):
        record = dict(schema='rea.windows-package-state/1', state=state, input_scope=SCOPE,
                      package_id=CATALOG['id'], version=CATALOG['version'],
                      artifact_sha256=CATALOG['artifact_sha256'], method=CATALOG['method'],
                      provenance=dict(target_sha256=self.target, operation_identity=ctx.operation_identity,
                                      machine_id=self.store.machine_id,
                                      grant_sha256=fingerprint(self.request['authority'])), **details)
        if len(canonical(record).encode())>BUDGET['output_bytes']:
            raise RecoveryRequired('Package observation exceeds its sealed output budget')
        return dict(record, evidence_ref=ctx.publish(KIND, record))

    def check_file(self, path, digest, budget):
        raw, identity = self.storage.package_file(path, budget)
        actual = hashlib.sha256(raw).hexdigest()
        if actual != digest:
            raise ValueError('Package file SHA256 postcondition failed')
        return raw, dict(identity, sha256=actual, bytes=len(raw))

    def put(self, directory, path, raw, digest, check, budget=LIMIT):
        temporary, stream = self.storage.temporary_file(directory, prefix='incoming-')
        try:
            with stream:
                stream.write(raw)
                self.storage.flush_file(stream)
            self.check_file(temporary, digest, budget)
            check()
            self.storage.publish_object(temporary, path)  # no replace
        finally:
            temporary.unlink(missing_ok=True)
        return self.check_file(path, digest, budget)

    def owned_install(self, run, directory):
        row = self.previous(run, OPERATIONS[2])
        if row['state'] not in ('completed', 'unknown'):
            raise RecoveryRequired('Install must be terminal or recovered unknown before reconciliation')
        owned = [e for e in self.observations(row) if e['state']=='prepared' and e.get('directory') == str(directory)]
        if len(owned) != 1:
            raise RecoveryRequired('Install directory ownership was not committed; manual reconciliation required')
        published={}
        for observation in self.observations(row):
            if observation['state']=='applied':
                published.update(observation['files'])
        return row, owned[0]['directory_identity'], published

    def installed_files(self, directory, identity):
        actual = self.storage.package_directory(directory)
        if actual != identity:
            raise PermissionError('Install directory identity/ACL changed')
        names = {entry.name for entry in directory.iterdir()}
        if not names <= CATALOG['files'].keys():
            raise PermissionError('Foreign file in install directory; rollback refused')
        return {name: self.check_file(directory/name, CATALOG['files'][name], LIMIT)[1]
                for name in sorted(names)}

    def execute(self, ctx, operation, params):
        run = ctx.operation_identity['run']
        if ctx.operation_identity['task'] != operation or ctx.master.digest != self.target:
            raise RecoveryRequired('Package operation must have its sealed task identity')
        started = time.monotonic()
        def check():
            ctx.check()
            if time.monotonic()-started >= BUDGET['timeout_seconds']:
                raise TimeoutError('Package operation budget expired')
        with self.storage.lock(self.root/'package.lock'):
            check()
            if not (self.root/run).exists():
                if operation!=OPERATIONS[0]:
                    raise RecoveryRequired('Stage must create the package workspace first')
                if sum(p.is_dir() for p in self.root.iterdir()) >= BUDGET['max_runs']:
                    raise RecoveryRequired('Package scratch run quota exhausted')
            workspace = self.storage.private_directory(self.root/run)
            return self.apply(ctx, operation, params, workspace, check, started)

    def apply(self, ctx, operation, params, workspace, check, started):
        run = ctx.operation_identity['run']
        fault = self.faults.get(run)
        staged = workspace/'package.dat'
        active = workspace/'active'
        quarantine = workspace/'quarantine'
        if operation == OPERATIONS[0]:
            raw = validate_submission(operation, params)
            _, info = self.put(workspace, staged, raw, CATALOG['artifact_sha256'], check)
            return self.publish(ctx, 'prepared', staged=info)
        if operation == OPERATIONS[1]:
            self.require(run, OPERATIONS[0], 'prepared')
            _, info = self.check_file(staged, CATALOG['artifact_sha256'], LIMIT)
            return self.publish(ctx, 'verified', staged=info)
        if operation == OPERATIONS[2]:
            self.require(run, OPERATIONS[1], 'verified')
            raw, _ = self.check_file(staged, CATALOG['artifact_sha256'], LIMIT)
            if json.loads(raw) != dict(schema='rea.package-data/1', files=FIXTURE):
                raise RecoveryRequired('Reviewed package format/postcondition mismatch')
            free = shutil.disk_usage(workspace).free
            if free < BUDGET['scratch_reserve_bytes'] or fault == 'disk':
                return self.publish(ctx, 'rollback_required', reason='disk_budget', directory_created=False,
                                    injected=fault == 'disk', free_bytes=free, exit_code=None)
            if fault == 'denied':
                return self.publish(ctx, 'rollback_required', reason='access_denied', directory_created=False,
                                    injected=True, exit_code=None)
            identity = self.storage.create_package_directory(active)
            self.publish(ctx, 'prepared', directory=str(active), directory_identity=identity)
            written = {}
            code = 0
            try:
                for name, value in FIXTURE.items():
                    if written and fault in ('partial', 'rollback_error', 'timeout', 'wrong_postcondition'):
                        if fault == 'timeout':
                            raise TimeoutError('Injected fixture timeout')
                        if fault == 'wrong_postcondition':
                            break
                        raise OSError(errno.EIO, 'Injected fixture partial write')
                    check()
                    _, written[name] = self.put(workspace, active/name, value.encode(), CATALOG['files'][name], check)
                    self.publish(ctx, 'applied', files=written, directory=str(active))
                    if len(written)==1 and fault=='cut':
                        deadline = time.monotonic()+7
                        while time.monotonic()<deadline:
                            check()
                            time.sleep(.05)
                code = 3010 if fault == 'reboot' else 0
                observed = self.installed_files(active, identity)
                if code == 3010:
                    return self.publish(ctx, 'rollback_required', reason='reboot_required', reboot_pending=True,
                                        injected=True, exit_code=code, files=observed)
                if set(observed) != CATALOG['files'].keys() or observed != written:
                    raise ValueError('Installed package postcondition missing or changed')
                check()
                return self.publish(ctx, 'verified', exit_code=code, directory=str(active),
                                    directory_identity=identity, files=observed, registry=[], services=[],
                                    resources=dict(bytes=sum(f['bytes'] for f in observed.values()),
                                                   elapsed_seconds=time.monotonic()-started, free_bytes_before=free))
            except (OSError, TimeoutError, ValueError) as exc:
                return self.publish(ctx, 'rollback_required', reason=type(exc).__name__, detail=str(exc)[:300],
                                    exit_code=code, files=written, directory=str(active), directory_identity=identity,
                                    injected=bool(fault))
        row, identity, published = self.owned_install(run, active)
        try:
            if quarantine.exists():
                if active.exists():
                    raise RecoveryRequired('Conflicting active and quarantine directories')
                files = self.installed_files(quarantine, identity)
                if any(published.get(name)!=info for name,info in files.items()):
                    raise RecoveryRequired('Quarantined file ownership cannot be attested')
                return self.publish(ctx, 'rolled_back', install_operation_id=row['id'], files=files,
                                    quarantine=str(quarantine), directory_identity=identity)
            files = self.installed_files(active, identity)
            if any(published.get(name)!=info for name,info in files.items()):
                raise RecoveryRequired('Active file ownership cannot be attested')
            if operation == OPERATIONS[3]:
                status = 'rollback_required'
                if row['state']=='completed':
                    prior = self.store.fetch(row['id'])['body']['result']
                    if prior['state']=='verified' and prior['files']==files:
                        status = 'verified'
                return self.publish(ctx, status, install_operation_id=row['id'], files=files,
                                    install_native_state=row['state'], directory_identity=identity)
            if fault == 'rollback_error':
                raise OSError(errno.EACCES, 'Injected fixture rollback failure')
            check()
            self.storage.quarantine_package_directory(active, quarantine, identity)
            if active.exists() or self.installed_files(quarantine, identity) != files:
                raise RecoveryRequired('Rollback postcondition uncertain')
            return self.publish(ctx, 'rolled_back', install_operation_id=row['id'], files=files,
                                quarantine=str(quarantine), directory_identity=identity)
        except (OSError, ValueError, RecoveryRequired) as exc:
            return self.publish(ctx, 'unknown', reason='reconciliation_required', detail=str(exc)[:300],
                                install_operation_id=row['id'], injected=fault=='rollback_error')


def validate_receipt(capabilities, document, receipt, body):
    provider = capabilities.get('providers', {})
    request = provider.get('request')
    pinned = capabilities.get('execution', {})
    execution = receipt.get('execution', {})
    service = execution.get('service', {})
    result = body.get('result', {})
    events = body['observations']
    if (not request or request != request_for(document['machine_id'])
            or fingerprint(request) != document['target_sha256']
            or document['task_id'] != document['operation']
            or document['parameters'].get('grant_sha256') != fingerprint(request['authority'])
            or execution.get('code_identity') != pinned.get('code_identity')
            or execution.get('configuration_sha256') != pinned.get('configuration_sha256')
            or not service.get('sid') or service['sid'] != pinned.get('service', {}).get('sid')
            or service.get('role') != 'executor' or service.get('session_id') != 0
            or not events or not isinstance(result, dict)
            or result != dict(events[-1]['payload'], evidence_ref=events[-1]['id'])):
        raise RecoveryRequired('Package receipt/configuration/service chain mismatch')
    identity = dict(run=document['run_id'], task=document['task_id'], operation_id=document['operation_id'],
                    worker_session=receipt['worker_session'])
    for event in events:
        value = event['payload']
        if (value.get('schema')!='rea.windows-package-state/1' or value.get('state') not in STATES
                or value.get('artifact_sha256') != request['catalog']['artifact_sha256']
                or value.get('input_scope') != SCOPE or value.get('package_id')!=CATALOG['id']
                or value.get('version')!=CATALOG['version'] or value.get('method')!=CATALOG['method']
                or value['provenance'] != dict(target_sha256=document['target_sha256'], operation_identity=identity,
                    machine_id=document['machine_id'], grant_sha256=fingerprint(request['authority']))):
            raise RecoveryRequired('Package observation provenance mismatch')
    if document['operation']==OPERATIONS[2] and result['state']=='verified':
        if (result.get('exit_code') != 0 or set(result.get('files', {})) != CATALOG['files'].keys()
                or any(result['files'][name].get('sha256') != digest for name, digest in CATALOG['files'].items())
                or result.get('services') != [] or result.get('registry') != []):
            raise RecoveryRequired('Package success postcondition mismatch')
