"""Sealed W4-B management admission. Request data never selects an executable."""
import hashlib
from pathlib import PureWindowsPath
import re
import struct
import subprocess
import time

from rea_operations import fingerprint
from rea_model_adapter import object_schema
from rea_task_store import RecoveryRequired

PROFILE = 'service-broker-test-v1'
SCOPE = 'windows_service_request'
KIND = 'windows_service_observation'
SYSTEM = 'S-1-5-18'
PRIVILEGE = 'manage_owned_test_service'
CREATE, INSPECT, START, STOP, DELETE = OPERATIONS = tuple(
    'lab.service.' + name for name in ('create_scoped', 'inspect', 'start_scoped', 'stop_scoped', 'delete_scoped'))
FIXTURE = 'rea_lab_service_fixture_native.py'
FIXTURE_EXE = 'fixture-python.exe'
PRIVILEGES = ['SeChangeNotifyPrivilege']
BUDGET = dict(wait_seconds=15, delete_seconds=3, readiness_bytes=4096, max_objects=1, read_tasks=8, fixture_lifetime_seconds=90)


def virtual_sid(name):
    words = struct.unpack('<5I', hashlib.sha1(name.upper().encode('utf-16-le')).digest())
    return 'S-1-5-80-' + '-'.join(map(str, words))


def request_for(machine, pair, root, files, expiry):
    if not re.fullmatch('[a-f0-9]{32}', machine) or not re.fullmatch('REA-Test-[a-f0-9]{32}', pair):
        raise ValueError('Invalid broker enrollment identities')
    root = PureWindowsPath(root)
    if not root.is_absolute() or not re.fullmatch('[A-Za-z]:',root.drive) or not re.fullmatch('REA-Lab-[a-f0-9]{32}', root.name) or '..' in root.parts:
        raise ValueError('Invalid broker enrollment root')
    if type(expiry) is not int or expiry <= 1:
        raise ValueError('Invalid broker grant expiry')
    service = pair+'-Fixture'
    pins = {name:files[name] for name in ('runtime\\'+FIXTURE_EXE, 'runtime\\app\\'+FIXTURE)}
    if any(not re.fullmatch('[a-f0-9]{64}', value) for value in pins.values()):
        raise ValueError('Broker package hash required')
    generation = pair.removeprefix('REA-Test-')
    catalog = dict(id='rea-w4b-benign-service', version='1', generation=generation, profile=PROFILE,
                   service_name=service, sid=virtual_sid(service), account='NT SERVICE\\'+service,
                   image_path=subprocess.list2cmdline([str(root/'runtime'/FIXTURE_EXE), '-I', '-S', '-B',
                      str(root/'runtime/app'/FIXTURE), '--name', service, '--state', str(root/'active')]),
                   files=pins, budget=BUDGET, start=3, type=16, dependencies=[], privileges=PRIVILEGES)
    grant = dict(principal='operator', privileges=[PRIVILEGE], operations=list(OPERATIONS),
                 machine_id=machine, generation=generation, catalog_sha256=fingerprint(catalog),
                 expires_utc=expiry)
    return dict(schema='rea.windows-service-request/1', input_scope=SCOPE, machine_id=machine,
                root=str(root), pair=pair, catalog=catalog, grant=grant,
                expired_test_grant=dict(grant,expires_utc=1))


def parameters(request, *, expired=False):
    return dict(generation=request['catalog']['generation'],
                grant_sha256=fingerprint(request['expired_test_grant' if expired else 'grant']))


def schema(request):
    return object_schema(dict(generation=dict(type='string',enum=[request['catalog']['generation']]),
        grant_sha256=dict(type='string',enum=[parameters(request)['grant_sha256'],
                                           parameters(request,expired=True)['grant_sha256']])))


def admit(request, operation, task, params, *, now=None):
    now = time.time() if now is None else now
    if operation not in OPERATIONS or (task!=operation and (
            operation!=INSPECT or not re.fullmatch(re.escape(INSPECT)+r'/[1-8]',task))):
        raise PermissionError('Outside sealed service operation/task scope')
    for expired in (False, True):
        if params==parameters(request,expired=expired):
            grant=request['expired_test_grant' if expired else 'grant']
            if now >= grant['expires_utc']:
                raise PermissionError('Expired immutable service grant')
            return
    raise PermissionError('Stale grant or service generation')


def delete_pending(before, observed):
    """Interpret a probe only after our pinned DeleteService returned success."""
    if observed['state']=='marked_for_delete':
        return observed.get('winerror')==1072
    if observed['state']!='present' or observed['status']['state']!=1:
        return False
    # A held SCM handle can keep the object visible with demand start
    # replaced by disabled. Require every other configuration field to match.
    pinned=before['config']
    config=observed['config']
    return (config.get('start') in (pinned['start'],4)
            and dict(config,start=pinned['start'])==pinned)


def validate_receipt(caps, doc, receipt, body):
    request = caps.get('providers', {}).get('request', {})
    execution = receipt.get('execution', {})
    service = execution.get('service', {})
    pin = caps.get('execution', {})
    rows = body['observations']
    result = body.get('result')
    if (request.get('input_scope')!=SCOPE or fingerprint(request)!=doc['target_sha256']
            or doc['parameters']!=parameters(request)
            or execution.get('configuration_sha256')!=pin.get('configuration_sha256')
            or execution.get('code_identity')!=pin.get('code_identity')
            or service!=pin.get('service') or service.get('sid')!=SYSTEM or not service.get('name','').endswith('-Broker')
            or not rows or result!=dict(rows[-1]['payload'],evidence_ref=rows[-1]['id'])):
        raise RecoveryRequired('Service broker receipt, grant or code pin mismatch')
    identity=dict(run=doc['run_id'],task=doc['task_id'],operation_id=doc['operation_id'],
                  worker_session=receipt['worker_session'])
    for row in rows:
        value=row['payload']
        if (value.get('generation')!=request['catalog']['generation']
                or value.get('service_name')!=request['catalog']['service_name']
                or value.get('package_sha256')!=fingerprint(request['catalog']['files'])
                or value.get('broker')!=service or value.get('input_scope')!=SCOPE
                or value.get('provenance')!=dict(target_sha256=doc['target_sha256'],operation_identity=identity,
                    machine_id=doc['machine_id'],worker_id=receipt['worker_id'],
                    grant_sha256=doc['parameters']['grant_sha256'])):
            raise RecoveryRequired('Service operation evidence provenance mismatch')
