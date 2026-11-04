"""Operator enrollment and versioned capabilities for Windows preparation."""
from pathlib import PureWindowsPath
import re
import time

from rea_lab_service_broker_policy import (
    CREATE, DELETE, INSPECT, START, STOP, request_for as fixture_request, virtual_sid,
)
from rea_model_adapter import object_schema
from rea_operations import fingerprint

PROVISIONER = 'service-provisioner-v1'
DELEGATED = 'service-delegation-v1'
PROFILES = (PROVISIONER, DELEGATED)
SCOPE = 'windows_management_request'
QUERY = 'lab.service.inspect_delegated'
PROVISION_OPS = (CREATE, INSPECT, DELETE)
DELEGATED_OPS = (QUERY, START, STOP)
PRIVILEGES = {PROVISIONER: 'provision_enrolled_service', DELEGATED: 'operate_delegated_service'}
SERVICE_MASK = 0x20035  # READ_CONTROL, QUERY_CONFIG, QUERY_STATUS, START, STOP
RIGHTS = dict(query_config=1, change_config=2, query_status=4, start=0x10, stop=0x20,
              delete=0x10000, read_control=0x20000, write_dac=0x40000, write_owner=0x80000)
BACKEND = 'reviewed-python-service/1'
CATEGORIES = (
    'package.transfer', 'package.install', 'tool.version', 'service.create', 'service.operate',
    'configuration.write', 'registry.write', 'installer.run', 'driver.install', 'tool.health',
    'service.rollback', 'package.rollback',
)
SUPPORTED = ('package.transfer', 'tool.version', 'service.create', 'service.operate',
             'tool.health', 'service.rollback')
OP_CATEGORIES = {
    CREATE: ('package.transfer', 'service.create'), INSPECT: ('service.rollback',),
    DELETE: ('service.rollback',), QUERY: ('service.operate',),
    START: ('service.operate', 'tool.health', 'tool.version'), STOP: ('service.operate',),
}
ID = r'[a-z][a-z0-9_.-]{0,63}'
UUID = r'[a-f0-9]{32}'
SHA = r'[a-f0-9]{64}'


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def validate_grant(grant):
    if not isinstance(grant, dict) or set(grant) != {
            'schema', 'id', 'version', 'principal', 'machines', 'isolation', 'rollback', 'not_before', 'expires', 'budget'}:
        raise ValueError('Versioned operator management grant required')
    if (grant['schema'] != 'rea.lab-management-grant/1' or not matches(UUID, grant['id'])
            or type(grant['version']) is not int or grant['version'] < 1
            or grant['principal'] != 'operator' or grant['isolation'] != 'research_lab'
            or grant['rollback'] != 'owned_reversible'
            or any(type(grant[key]) is not int for key in ('not_before', 'expires'))
            or not 0 <= grant['not_before'] < grant['expires'] <= grant['not_before'] + 30 * 86400):
        raise ValueError('Invalid grant identity, lifetime, or rollback/isolation scope')
    budget = grant['budget']
    if (not isinstance(budget, dict) or set(budget) != {'max_staged_bytes', 'min_free_bytes', 'max_seconds'}
            or any(type(budget[k]) is not int or not lower <= budget[k] <= upper for k, lower, upper in (
                ('max_staged_bytes', 1, 512 * 1024**2), ('min_free_bytes', 0, 2**40), ('max_seconds', 25, 180)))):
        raise ValueError('Invalid per-deployment resource budget')
    machines = grant['machines']
    if not isinstance(machines, dict) or not 1 <= len(machines) <= 32:
        raise ValueError('Grant requires enrolled machines')
    for ident, scope in machines.items():
        if (not matches(UUID, ident) or not isinstance(scope, dict)
                or set(scope) != {'categories', 'catalog', 'service_prefix'}):
            raise ValueError('Invalid enrolled machine scope')
        categories, catalog = scope['categories'], scope['catalog']
        if (not isinstance(categories, list) or not categories or any(x not in CATEGORIES for x in categories)
                or len(set(categories)) != len(categories) or not isinstance(catalog, dict)
                or not 1 <= len(catalog) <= 64 or any(not matches(ID, key) or not matches(SHA, pin)
                                                       for key, pin in catalog.items())
                or not matches(r'REA-Test-[a-f0-9]{8}', scope['service_prefix'])):
            raise ValueError('Invalid categories, approved package pins, or SCM namespace')
    return grant


def validate_recipe(recipe):
    if (not isinstance(recipe, dict) or set(recipe) != {
            'schema', 'id', 'version', 'source', 'backend', 'runtime_sha256', 'rollback'}
            or recipe['schema'] != 'rea.lab-management-package/1' or not matches(ID, recipe['id'])
            or not matches(r'[0-9]+\.[0-9]+\.[0-9]+', recipe['version'])
            or recipe['source'] != 'operator-reviewed-local-runtime' or recipe['backend'] != BACKEND
            or not matches(SHA, recipe['runtime_sha256']) or recipe['rollback'] != 'owned_service_quarantine'):
        raise ValueError('Only an approved reviewed Python service recipe is implemented')
    return recipe


def validate_enrollment(machine, pair, grant, recipe, delegated_pair):
    validate_grant(grant)
    validate_recipe(recipe)
    scope = grant['machines'].get(machine)
    if (not scope or not matches(r'REA-Test-[a-f0-9]{32}', pair) or not pair.startswith(scope['service_prefix'])
            or scope['catalog'].get(recipe['id']) != fingerprint(recipe)
            or not matches(r'REA-Test-[a-f0-9]{32}', delegated_pair) or pair == delegated_pair):
        raise PermissionError('Machine, service namespace or package outside operator grant')
    if not set(SUPPORTED) <= set(scope['categories']):
        raise PermissionError('Service preparation requires the complete reversible lifecycle grant')


def request_for(machine, pair, root, files, grant, recipe, delegated_pair):
    validate_enrollment(machine, pair, grant, recipe, delegated_pair)
    base = fixture_request(machine, pair, root, files, grant['expires'])
    delegate = delegated_pair + '-Executor'
    catalog = base['catalog']
    # Derive the fixed argument vector from the validated W4-B fixture template.
    catalog['image_path'] += ' --manager ' + delegate + ' --package-version ' + recipe['version']
    catalog['profile'] = PROVISIONER
    catalog['manager_name'] = delegate
    catalog['manager_sid'] = virtual_sid(delegate)
    return dict(schema='rea.windows-management-request/1', input_scope=SCOPE, machine_id=machine,
                root=str(PureWindowsPath(root)), pair=pair, catalog=catalog, grant=grant,
                recipe=recipe, delegated_pair=delegated_pair)


def operations(profile):
    return PROVISION_OPS if profile == PROVISIONER else DELEGATED_OPS if profile == DELEGATED else ()


def parameters(request):
    return dict(generation=request['catalog']['generation'], grant_sha256=fingerprint(request['grant']))


def proposal_schema(request):
    # An advisory planning surface. Native admission still requires the operator grant
    # and a separately imported observation of absence.
    return object_schema(dict(tool_id=dict(type='string', enum=[request['recipe']['id']])))


def schema(request):
    return object_schema({key: dict(type='string', enum=[value]) for key, value in parameters(request).items()})


def admit(request, profile, operation, task, params, *, now=None):
    grant = request['grant']
    now = time.time() if now is None else now
    if not grant['not_before'] <= now < grant['expires']:
        raise PermissionError('Management grant not active')
    if params != parameters(request):
        raise PermissionError('Stale management grant or service generation')
    if operation not in operations(profile) or not (
            task == operation or (operation in (QUERY, INSPECT, DELETE, STOP) and matches(re.escape(operation) + r'/[1-8]', task))):
        raise PermissionError('Operation outside provisioning or delegated scope')
    if not set(OP_CATEGORIES[operation]) <= set(grant['machines'][request['machine_id']]['categories']):
        raise PermissionError('Operation category outside management grant')


def capabilities(profile):
    available = ({'package.transfer', 'service.create', 'service.rollback'} if profile == PROVISIONER
                 else {'tool.version', 'service.operate', 'tool.health'} if profile == DELEGATED else set())
    return dict(profile=profile, backends={category: BACKEND if category in available else None
                                         for category in CATEGORIES},
        native_operations=list(operations(profile)), routine_scm_mask=SERVICE_MASK,
        delegated_delete=False, isolation='research_lab', unknown_execution=False)


def validate_receipt(caps, document, receipt, body):
    from rea_task_store import RecoveryRequired
    provider = caps['providers']
    request = provider['request']
    profile = provider['management']['profile']
    rows = body['observations']
    result = body.get('result')
    pin = caps['execution']
    execution = receipt.get('execution', {})
    service = execution.get('service', {})
    expected = ((request['pair'] + '-Broker', 'S-1-5-18') if profile == PROVISIONER
                else (request['catalog']['manager_name'], request['catalog']['manager_sid']))
    if (document['operation'] not in operations(profile) or request['input_scope'] != SCOPE
            or request['machine_id'] != document['machine_id']
            or fingerprint(request) != document['target_sha256'] or document['parameters'] != parameters(request)
            or execution.get('configuration_sha256') != pin.get('configuration_sha256')
            or execution.get('code_identity') != pin.get('code_identity')
            or service != pin['service'] or (service.get('name'), service.get('sid')) != expected
            or service.get('role') != 'executor' or service.get('session_id') != 0
            or not rows or result != dict(rows[-1]['payload'], evidence_ref=rows[-1]['id'])):
        raise RecoveryRequired('Management receipt role, grant, or code/configuration pin mismatch')
    identity = dict(run=document['run_id'], task=document['task_id'], operation_id=document['operation_id'],
                    worker_session=receipt['worker_session'])
    for row in rows:
        value = row['payload']
        if (value.get('schema') != 'rea.windows-management-state/1' or value.get('input_scope') != SCOPE
                or value.get('generation') != request['catalog']['generation']
                or value.get('service_name') != request['catalog']['service_name']
                or value.get('service_sid') != request['catalog']['sid']
                or value.get('management_profile') != profile or value.get('service') != service
                or value.get('recipe') != request['recipe']
                or value.get('package_sha256') != request['recipe']['runtime_sha256']
                or value.get('provenance') != dict(target_sha256=document['target_sha256'], operation_identity=identity,
                    machine_id=document['machine_id'], worker_id=receipt['worker_id'],
                    grant_sha256=document['parameters']['grant_sha256'])):
            raise RecoveryRequired('Management observation provenance mismatch')
    terminal = {
        CREATE: ('created',), INSPECT: ('inspected', 'deleted'), DELETE: ('deleted', 'marked_for_delete'),
        QUERY: ('unavailable', 'inspected'), START: ('ready',), STOP: ('stopped',),
    }
    state = result['state']
    if state not in (*terminal[document['operation']], 'reconciliation_required'):
        raise RecoveryRequired('Management receipt lacks a typed terminal observation')
    if state == 'ready' and (result.get('evidence_level') != 'operation_verified' or result.get('ready') is not True
            or result.get('tool_version') != request['recipe']['version']
            or result.get('process', {}).get('sid') != request['catalog']['sid']
            or result.get('process', {}).get('session_id') != 0):
        raise RecoveryRequired('Runtime health receipt is incomplete')
