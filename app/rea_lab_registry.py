"""W1 operator enrollment and metadata contracts. No executable tool capabilities."""
import hashlib
import ipaddress
import json
import ntpath
import os
from pathlib import Path
import re
import stat
import time
from rea_model_adapter import validate
from rea_operations import canonical,fingerprint
from rea_mcp_http import decode_json
from rea_lab_platform import get_platform

SECTIONS=('host','tools','services','processes')
OPERATIONS=('lab.host.inspect','lab.tools.discover','lab.services.inspect','lab.processes.inspect','lab.requirements.evaluate')
STATES=('metadata_observed','unknown','unavailable','blocked')
ID={'type':'string','pattern':'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}'}
UUID={'type':'string','pattern':'[a-f0-9]{32}'}
TEXT={'type':'string','maxLength':1024}
def obj(fields,required=None):return dict(type='object',properties=fields,required=list(fields) if required is None else required,additionalProperties=False)
def arr(item,limit=64):return dict(type='array',items=item,maxItems=limit)
def integer(low,high):return dict(type='integer',minimum=low,maximum=high)
TRANSPORT=obj(dict(mode={'type':'string','enum':['alias','endpoint']},ssh_alias=ID,host=TEXT,port=integer(1,65535),
    user={'type':'string','pattern':r'[A-Za-z0-9][A-Za-z0-9_.@\\-]{0,127}'},identity_file=TEXT,
    known_hosts_file=TEXT,host_key_sha256={'type':'string','pattern':r'SHA256:[A-Za-z0-9+/]{43}'},
    launcher={'type':'string','enum':['powershell.exe','pwsh.exe']}),['mode','known_hosts_file','host_key_sha256','launcher'])
PROFILE=obj(dict(schema={'type':'string','enum':['rea.lab-profile/1']},lab_id=UUID,machine_id=UUID,transport=TRANSPORT,
    catalog=obj(dict(roots=arr(TEXT,16),tools=arr(obj(dict(id=ID,paths=arr(TEXT,8)))),services=arr(ID),processes=arr(ID))),
    authority=obj(dict(principal=ID,operations=arr({'type':'string','enum':list(OPERATIONS)},5),privileges=arr({'type':'string','enum':['user']},1))),
    budgets=obj(dict(timeout_seconds=integer(1,30),ttl_seconds=integer(1,86400),attempts=integer(1,2),
        stdout_bytes=integer(1024,2*1024**2),stderr_bytes=integer(1024,65536),hash_file_bytes=integer(0,64*1024**2),hash_total_bytes=integer(0,256*1024**2))),
    isolation_class={'type':'string','enum':['research_lab']},disposable={'type':'boolean','enum':[False]},
    unknown_executable_execution={'type':'boolean','enum':[False]},provider=obj(dict(kind={'type':'string','enum':['proxmox','vmware','physical']},reference=TEXT))),
    ['schema','lab_id','machine_id','transport','catalog','authority','budgets','isolation_class','disposable','unknown_executable_execution'])
REQUEST=obj(dict(schema={'type':'string','enum':['rea.lab-request/1']},request_id=UUID,lab_id=UUID,
    requested_sections=dict(arr({'type':'string','enum':list(SECTIONS)},4),minItems=1),
    requirements=obj(dict(os={'type':'string','enum':['Windows']},architecture={'type':'string','enum':['AMD64','x86','ARM64']},
        tools=arr(ID),minimum_cpu=integer(0,1024),minimum_ram_bytes=integer(0,2**60),minimum_free_disk_bytes=integer(0,2**60)),[])))

def load_json(path,private=False):
    p=Path(path);fd=get_platform().storage.open_file(p,os.O_RDONLY,private=private,single_link=private)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>65536:raise ValueError('Bounded regular JSON file required')
        return decode_json(stream.read(65537))

def windows_path(value):
    drive,tail=ntpath.splitdrive(value)
    if (not re.fullmatch('[A-Za-z]:',drive) or not tail.startswith('\\') or any(c in value for c in '*?\x00\r\n')
        or '/' in value or ':' in tail or any(p in ('.','..') for p in tail.split('\\'))):raise ValueError('Literal local Windows path required')
    return ntpath.normcase(ntpath.normpath(value))

def validate_profile(profile):
    validate(profile,PROFILE);t=profile['transport']
    needed={'ssh_alias'} if t['mode']=='alias' else {'host','port','user'}
    forbidden={'host','port','user'} if t['mode']=='alias' else {'ssh_alias'}
    if not needed<=t.keys() or forbidden&t.keys():raise ValueError('Exclusive SSH alias or explicit endpoint required')
    if t['mode']=='endpoint':
        try:ipaddress.ip_address(t['host'])
        except ValueError:
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',t['host']):raise ValueError('Invalid SSH host')
    for k in ('known_hosts_file','identity_file'):
        if k in t and (not Path(t[k]).is_absolute() or any(ord(c)<32 for c in t[k])):raise ValueError('Absolute credential/known-hosts reference required')
    catalog=profile['catalog'];roots=[windows_path(p).rstrip('\\') for p in catalog['roots']]
    if not roots:raise ValueError('At least one approved root required')
    names=[]
    for tool in catalog['tools']:
        names.append(tool['id'])
        if not tool['paths']:raise ValueError('Tool requires approved candidate paths')
        for path in tool['paths']:
            p=windows_path(path)
            if not any(p.startswith(root+'\\') for root in roots):raise ValueError('Catalog path outside approved roots')
    for values in (names,catalog['services'],catalog['processes'],profile['authority']['operations']):
        if len(set(values))!=len(values):raise ValueError('Duplicate catalog/grant IDs')
    return profile

def validate_request(request,profile):
    validate(request,REQUEST)
    if request['lab_id']!=profile['lab_id'] or len(set(request['requested_sections']))!=len(request['requested_sections']):raise ValueError('Wrong lab or duplicate sections')
    if 'host' not in request['requested_sections']:raise ValueError('Host observation is required')
    required=request['requirements'];known={t['id'] for t in profile['catalog']['tools']}
    if set(required.get('tools',[]))-known or (required.get('tools') and 'tools' not in request['requested_sections']):raise ValueError('Requirements outside requested catalog')
    return request

def immutable_request(request,state):
    raw=canonical(request).encode();sha=hashlib.sha256(raw).hexdigest();root=Path(state).resolve().parent/'lab-requests'
    storage=get_platform().storage;storage.private_directory(root)
    path=root/(sha+'.json')
    try:fd=storage.open_file(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode=0o400)
    except FileExistsError:
        if canonical(load_json(path,private=True)).encode()!=raw:raise ValueError('Immutable request corrupted')
    else:
        with os.fdopen(fd,'wb') as f:f.write(raw);storage.flush_file(f)
        storage.flush_directory(root)
    return path

def freshness(snapshot,ttl,now=None):
    now=time.time() if now is None else now;age=now-snapshot['received_utc']
    # Controller clock only. Remote wall time cannot make an old observation fresh.
    return dict(fresh=0<=age<ttl,age_seconds=age,ttl_seconds=ttl)

def assess(request,snapshots,profile,now=None):
    blockers=[];missing=[];requirements=request['requirements'];known={s['section']:s for s in snapshots}
    for section in request['requested_sections']:
        if section not in known:blockers.append(section+': observation missing')
        elif not freshness(known[section],profile['budgets']['ttl_seconds'],now)['fresh']:blockers.append(section+': stale observation')
    host=known.get('host',{}).get('data',{})
    for field,expected in [('os',requirements.get('os')),('architecture',requirements.get('architecture'))]:
        if expected and host.get(field)!=expected:
            (missing if host.get(field) else blockers).append(field+': requirement unmet or unknown')
    for requirement,field in [('minimum_cpu','cpu_count'),('minimum_ram_bytes','ram_bytes'),('minimum_free_disk_bytes','free_disk_bytes')]:
        if requirements.get(requirement,0):
            value=host.get(field)
            if type(value) is not int:blockers.append(field+': unknown')
            elif value<requirements[requirement]:missing.append(field+': below minimum')
    tools={r['id']:r for r in known.get('tools',{}).get('data',{}).get('items',[])}
    for ident in requirements.get('tools',[]):
        state=tools.get(ident,{}).get('state','unknown')
        if state=='unavailable':missing.append(ident+': absent from approved candidates')
        elif state!='metadata_observed':blockers.append(ident+': '+state)
    return dict(status='indeterminate' if blockers else 'missing' if missing else 'metadata_suitable',
        scope='metadata_only',runtime_verified=False,blockers=blockers,missing=missing,
        freshness={s['section']:freshness(s,profile['budgets']['ttl_seconds'],now) for s in snapshots})


def assess_tool_preparation(tool, observation, *, ttl, package_worker=None, authorized=False, now=None):
    """Deterministic decision over current authenticated observations.

    The caller supplies Worker capabilities from its pinned enrollment and passes
    runtime verification as a separate observation, never as a package receipt.
    """
    from rea_lab_windows_admin import CATALOG, OPERATIONS as PACKAGE_OPS, SCOPE, request_for
    if not isinstance(tool,str) or not re.fullmatch(ID['pattern'],tool):
        raise ValueError('Tool identifier must come from the operator catalog')
    level='unknown'
    if observation and observation.get('tool_id')==tool and freshness(observation,ttl,now)['fresh']:
        level=observation.get('state','unknown')
        if level not in (*STATES,'probe_verified','operation_verified'):
            level='unknown'
        if level in ('probe_verified','operation_verified') and (
                observation.get('evidence_type')!='runtime' or type(observation.get('evidence_ref')) is not int
                or observation['evidence_ref']<=0):
            level='unknown'
    status=({'unavailable':'missing','probe_verified':'ready_verified','operation_verified':'ready_verified'}
            .get(level,level))
    preparation='not_needed' if status=='ready_verified' else 'blocked'
    package=None
    if status=='missing' and tool==CATALOG['id'] and isinstance(package_worker,dict):
        provider=package_worker.get('providers',{})
        try:
            request=request_for(package_worker['machine_id'])
        except (KeyError,TypeError,ValueError):
            request=None
        if (request and provider.get('input_scope')==SCOPE and provider.get('request')==request
                and provider.get('request_sha256')==fingerprint(request)
                and set(package_worker.get('operations',{}))==set(PACKAGE_OPS)):
            package=CATALOG['id']
            preparation='available' if authorized is True else 'authorization_required'
    return dict(tool_id=tool,status=status,evidence_level=level,preparation=preparation,package_id=package,
                runtime_verified=status=='ready_verified')
