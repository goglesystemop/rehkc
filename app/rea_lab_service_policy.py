"""Platform-neutral sealed service policy. No OS calls or dynamic code selectors."""
import hashlib
from pathlib import PureWindowsPath
import re

def service_names(pair,*,broker=False):
    if pair!='REA-Lab' and not re.fullmatch(r'REA-Test-[a-f0-9]{16,32}',pair):raise ValueError('Only new REA service pairs are allowed')
    if broker and not re.fullmatch(r'REA-Test-[a-f0-9]{32}',pair):raise ValueError('Broker requires a fresh test pair')
    return {'executor':pair+('-Broker' if broker else '-Executor'),'control':pair+'-Control'}

def validate_manifest(value):
    if value.get('schema')!='rea.windows-services/1':raise ValueError('Unknown REA service manifest')
    from rea_lab_management_policy import PROFILES, PROVISIONER
    profile = value.get('analysis_profile')
    from rea_procmon import PROBE_PROFILE
    broker=profile in ('service-broker-test-v1', PROVISIONER, PROBE_PROFILE)
    names=service_names(value['pair'],broker=broker);root=PureWindowsPath(value['root'])
    if not root.is_absolute() or not re.fullmatch('[A-Za-z]:',root.drive) or '..' in root.parts or not re.fullmatch('REA-Lab-[a-f0-9]{32}',root.name):raise ValueError('New private REA service root required')
    if type(value['test_profile']) is not bool or value['test_profile']!=(value['pair']!='REA-Lab'):raise ValueError('Test registry requires an isolated test pair')
    if value.get('analysis_profile') not in (None,'ida-read-v1','tshark-offline-v1','frida-owned-v1','frida-semantic-v1','package-private-v1','service-broker-test-v1','portable-cli-v1','x64dbg-owned-v1',PROBE_PROFILE,*PROFILES) or value.get('analysis_profile') and not value['test_profile']:
        raise ValueError('Versioned analysis rollout requires an isolated service profile')
    if type(value['drain_seconds']) is not int or not 2<=value['drain_seconds']<=120:raise ValueError('Bounded drain must be 2..120 seconds')
    if broker:
        from rea_lab_service_broker_policy import virtual_sid
        if value.get('automatic') is not False or value.get('fixture_sid')!=virtual_sid(value['pair']+'-Fixture'):
            raise ValueError('Broker enrollment must be manual with a pinned fixture SID')
    if profile in PROFILES and (value.get('automatic') is not False
            or (profile == PROVISIONER and not re.fullmatch(r'S-1-5-80(?:-\d+){5}', value.get('delegate_sid','')))):
        raise ValueError('Management profiles require manual demand-start and enrolled delegate')
    sids=[]
    for role,name in names.items():
        data=value['roles'][role]
        if broker and role=='executor':
            from rea_lab_service_broker_policy import SYSTEM,virtual_sid
            if (data['name'],data['account'],data['sid'],data.get('service_sid'))!=(name,'LocalSystem',SYSTEM,virtual_sid(name)):
                raise ValueError('Dedicated broker account and service SID pin required')
        elif data['name']!=name or data['account']!='NT SERVICE\\'+name or not re.fullmatch(r'S-1-5-80(?:-\d+){5}',data['sid']):
            raise ValueError('Virtual account/SID pin invalid')
        sids.append(data['sid'])
        if not re.fullmatch('[a-f0-9]{64}',data['config_sha256']):raise ValueError('Role config hash required')
        path=PureWindowsPath(data['config'])
        if '..' in path.parts or not path.is_relative_to(root/role):raise ValueError('Role configuration outside new private profile')
    if len(set(sids))!=2:raise ValueError('Control and executor identities must be different')
    for name,sha in value['files'].items():
        path=PureWindowsPath(name)
        if path.is_absolute() or path.drive or any(p in ('.','..') or ':' in p for p in path.parts) or not path.is_relative_to(PureWindowsPath('runtime')) or not re.fullmatch('[a-f0-9]{64}',sha):raise ValueError('Runtime file pin invalid')
    required={PureWindowsPath(p) for p in ('runtime/python.exe','runtime/python311.dll','runtime/python311._pth','runtime/app/rea_lab_windows_service.py')}
    if not required.issubset({PureWindowsPath(p) for p in value['files']}):raise ValueError('Incomplete pinned Python/service runtime')
    return value

def file_sha256(path):
    with open(path,'rb') as source:return hashlib.file_digest(source,'sha256').hexdigest()
