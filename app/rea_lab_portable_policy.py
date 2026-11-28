"""Versioned offline portable CLI catalog and bounded ZIP transfer."""
import base64
import hashlib
import io
from pathlib import PureWindowsPath
import re
import stat
import time
import zipfile

from rea_lab_management_policy import validate_grant
from rea_model_adapter import object_schema
from rea_operations import fingerprint

PROFILE = 'portable-cli-v1'
SCOPE = 'portable_pe'
PACKAGE_KIND = 'windows_portable_package'
KIND = 'portable_pe_observation'
PRIVILEGE = 'prepare_portable_tool'
ACTION = 'manalyze_pe'
ANALYSIS = 'analysis.' + ACTION
STAGE, VERIFY, INSTALL, HEALTH, INSPECT, ROLLBACK = OPERATIONS = tuple(
    'lab.portable.' + name for name in ('stage','verify','install','health','inspect','rollback'))
CHUNK = 768 * 1024
MAX_B64 = 4 * ((CHUNK + 2)//3)
RELAY_LIMIT = MAX_B64 + 8192
CATEGORIES = ('package.transfer','package.install','tool.version','tool.health','package.rollback')
MANALYZE = dict(schema='rea.portable-catalog/1', id='manalyze', backend='windows-portable-zip/1',
    version='1.0.0', runtime_version='0.9', architecture='AMD64', minimum_windows_build=19045,
    source='https://github.com/JusticeRage/Manalyze/releases/download/v1.0.0/manalyze-v1.0.0-windows-x64.zip',
    publisher='JusticeRage/Manalyze', publisher_signature='unsigned executable; GitHub release asset digest',
    sha256='f3ec3b927b3f02c78c16e67176ceb12c3f65e1ef0867b7b5221cd6ae22ef79e6', bytes=2197331,
    chunks=['79a8034f2646313046fa45585a9498be11d453293b9e3f761b1f1b78b2fa98b5',
            '045c601de4f59051778e08ad934ebf4ea3b7451b0a0503d89a257f13052ceddc',
            '13738a91fac88708361da8bf90274f7d2593f9976f8742e29f3ebbc1ac34af56'],
    prefix='manalyze-v1.0.0-windows-x64/', executable='manalyze.exe', expanded_bytes=32*1024**2, max_files=128,
    executable_sha256='1fc26e70923f57015283acf99d32b194d8b724f69a1b8659916b417bdf7c13bf',
    version_args=['--version'], analysis_args=['--output=json','--dump=summary,pe,sections'],
    runtime_rules='bundled YARA rule data retained; plugin directory disabled for PE preflight')
CATALOG = {MANALYZE['id']: MANALYZE}
PE_LIMIT = 4*1024**2


def request_for(machine, grant, tool, target):
    validate_grant(grant)
    if not re.fullmatch('[a-f0-9]{64}', target):
        raise ValueError('SHA256-pinned approved PE required')
    entry = CATALOG[tool]
    scope = grant['machines'].get(machine, {})
    if (scope.get('catalog', {}).get(tool) != fingerprint(entry)
            or not set(CATEGORIES) <= set(scope.get('categories', ()))
            or grant['budget']['max_staged_bytes'] < entry['bytes'] + entry['expanded_bytes']):
        raise PermissionError('Portable package/source/budget outside machine grant')
    return dict(schema='rea.portable-request/1', machine_id=machine, target_sha256=target,
                grant=grant, catalog=entry, input_scope=SCOPE)


def parameters(request, index=None, raw=None):
    data = dict(grant_sha256=fingerprint(request['grant']))
    if index is not None:
        data.update(index=index, chunk_b64=base64.b64encode(raw).decode('ascii'))
    return data


def schema(request, operation):
    if operation == ANALYSIS:
        return object_schema({})
    props = dict(grant_sha256=dict(type='string', enum=[fingerprint(request['grant'])]))
    if operation == STAGE:
        props.update(index=dict(type='integer', maximum=len(request['catalog']['chunks'])-1),
                     chunk_b64=dict(type='string',maxLength=MAX_B64))
    return object_schema(props)


def admit(request, operation, task, params, *, now=None):
    from rea_model_adapter import validate
    validate(params, schema(request, operation))
    if operation == ANALYSIS:
        return None
    grant = request['grant']
    now = time.time() if now is None else now
    if not grant['not_before'] <= now < grant['expires']:
        raise PermissionError('Portable package grant not active')
    if operation not in OPERATIONS or task != (f'{STAGE}/{params["index"]}' if operation==STAGE else operation):
        raise PermissionError('Portable operation task identity mismatch')
    if operation == STAGE:
        raw = base64.b64decode(params['chunk_b64'],validate=True)
        idx = params['index']
        catalog = request['catalog']
        if (len(raw) != min(CHUNK,catalog['bytes']-idx*CHUNK)
                or hashlib.sha256(raw).hexdigest() != catalog['chunks'][idx]
                or parameters(request,idx,raw) != params):
            raise ValueError('Portable transfer chunk SHA256, size or encoding mismatch')
        return raw


def verified_archive(catalog, raw):
    if len(raw)!=catalog['bytes'] or hashlib.sha256(raw).hexdigest()!=catalog['sha256']:
        raise ValueError('Portable release asset SHA256 mismatch')
    return zipfile.ZipFile(io.BytesIO(raw))


def members(archive, catalog):
    result = {}
    seen = set()
    total = 0
    for info in archive.infolist():
        name = info.filename
        if not name.startswith(catalog['prefix']):
            raise ValueError('ZIP member outside release root')
        relative = name[len(catalog['prefix']):].removesuffix('/')
        if not relative and info.is_dir():
            continue
        parts = relative.split('/')
        if (any(not re.fullmatch('[A-Za-z0-9_. -]{1,100}',p) or p in ('.','..')
                or p[-1] in '. ' or PureWindowsPath(p).is_reserved() for p in parts)
                or relative.casefold() in seen or info.flag_bits & 1
                or stat.S_IFMT(info.external_attr >> 16) not in (0,stat.S_IFREG,stat.S_IFDIR)):
            raise ValueError('Unsafe or duplicate portable ZIP member')
        seen.add(relative.casefold())
        if info.is_dir():
            continue
        total += info.file_size
        if len(result) >= catalog['max_files'] or total > catalog['expanded_bytes']:
            raise ValueError('Portable ZIP expansion budget exceeded')
        result[relative] = info
    if catalog['executable'] not in result:
        raise ValueError('ZIP lacks catalog executable')
    files = {name.casefold() for name in result}
    if any('/'.join(name.split('/')[:i]).casefold() in files
           for name in result for i in range(1,len(name.split('/')))):
        raise ValueError('ZIP file/directory collision')
    return result


def validate_receipt(caps, doc, receipt, body):
    from rea_task_store import RecoveryRequired
    request = caps['providers']['request']
    pin = caps['execution']
    execution = receipt['execution']
    service = execution.get('service', {})
    result = body['result']
    rows = body['observations']
    identity = dict(run=doc['run_id'],task=doc['task_id'],operation_id=doc['operation_id'],
                    worker_session=receipt['worker_session'])
    if (request['target_sha256'] != doc['target_sha256'] or request['machine_id']!=doc['machine_id']
            or service!=pin.get('service') or service.get('role')!='executor' or service.get('session_id')!=0
            or not service.get('sid','').startswith('S-1-5-80-')
            or any(execution.get(k)!=pin.get(k) for k in ('code_identity','configuration_sha256'))
            or not rows or result!=dict(rows[-1]['payload'],evidence_ref=rows[-1]['id'])):
        raise RecoveryRequired('Portable tool receipt or role pin mismatch')
    for row in rows:
        value = row['payload']
        if (value.get('tool')!=request['catalog'] or value.get('operation')!=doc['operation']
                or value.get('provenance')!=dict(target_sha256=doc['target_sha256'],operation_identity=identity,
                    machine_id=doc['machine_id'],worker_id=receipt['worker_id'],service=service,
                    grant_sha256=fingerprint(request['grant']))):
            raise RecoveryRequired('Portable tool provenance mismatch')
    if doc['operation']==ANALYSIS and (result.get('state')!='operation_verified'
            or result.get('target_executed') is not False or not result.get('validated')):
        raise RecoveryRequired('Portable PE validation missing')
