"""Opt-in W4-D profiles under the existing operator; trusted source bundle only."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
import time
import traceback
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_lab_management_policy import SUPPORTED
from rea_lab_platform import get_platform
from rea_lab_portable_policy import CATEGORIES, MANALYZE, request_for
from rea_lab_windows_service_install import (
    OwnedServices, PartialInstallError, enroll_management, install, management_runtime_pin,
)
from rea_operations import canonical, fingerprint
from rea_semantic_fixture import SHA256
from windows_ida_service_live import permanent_status
from windows_services_live import Client, wait, write


def connection(installed):
    client=Client(installed)
    caps=wait(client.ready,timeout=35)
    return dict(root=installed['root'],manifest_sha256=installed['manifest_sha256'],
        relay_sha256=hashlib.sha256((ROOT/'app/rea_lab_ssh_relay.py').read_bytes()).hexdigest(),
        client_profile_sha256=hashlib.sha256(Path(installed['client_profile']).read_bytes()).hexdigest(),
        expected_worker_id=caps['worker_id'],expected_machine_id=caps['machine_id'],
        expected_worker_manifest=caps['manifest_sha256'],
        configuration_sha256=caps['execution']['configuration_sha256'])


def enroll(work, config):
    machine=config['machine_id']
    now=int(time.time())
    python=Path(sys.executable).parent
    storage=get_platform().storage
    mode=config['mode']
    before=permanent_status()
    recipe=None
    if mode!='portable':
        recipe=dict(schema='rea.lab-management-package/1',id='w4d-isolated-service',version='1.0.0',
            source='operator-reviewed-local-runtime',backend='reviewed-python-service/1',
            runtime_sha256=management_runtime_pin(ROOT,python),rollback='owned_service_quarantine')
    grant=dict(schema='rea.lab-management-grant/1',id=uuid.uuid4().hex,version=1,principal='operator',
        machines={machine:dict(categories=sorted(set(CATEGORIES+SUPPORTED)),service_prefix='REA-Test-'+uuid.uuid4().hex[:8],
            catalog={MANALYZE['id']:fingerprint(MANALYZE),**({recipe['id']:fingerprint(recipe)} if recipe else {})})},
        isolation='research_lab',rollback='owned_reversible',not_before=now-5,expires=now+7200,
        budget=dict(max_staged_bytes=128*1024**2,min_free_bytes=256*1024**2,max_seconds=155))
    owned={}
    paths={}
    result={}
    try:
        if mode=='portable':
            data=base64.b64decode(config['fixture'],validate=True)
            if hashlib.sha256(data).hexdigest()!=SHA256:
                raise ValueError('Only the reviewed PE fixture is allowed in this test')
            target=work/'approved.exe'
            write(target,data)
            try:
                item=install(ROOT,python,target,pair='REA-Test-'+uuid.uuid4().hex,
                             portable=request_for(machine,grant,MANALYZE['id'],SHA256),drain_seconds=25)
            except PartialInstallError as exc:
                OwnedServices(exc.root).uninstall()
                raise
            owned['portable']=OwnedServices(item['root'])
            paths['portable']=item
        else:
            target=work/'enrollment.dat'
            write(target,b'REA W4-C enrollment placeholder')
            high,low=enroll_management(ROOT,python,target,machine,grant,recipe,
                                        test='cut_create' if mode=='activation-cut' else 'normal')
            paths.update(provisioner=high,delegate=low)
            owned.update(provisioner=OwnedServices(high['root']),delegate=OwnedServices(low['root']))
        write(work/'state.json',canonical(dict(mode=mode,paths=paths,before=before)).encode())
        for role, service in owned.items():
            service.start('executor')
            service.start('control')
            result[role]=connection(paths[role])
            if role=='provisioner':
                request=paths[role]['delegate_enrollment']['request']
                row=result[role]
                write(service.root/'client/remote-provisioner.json',canonical(dict(machine_id=machine,
                    worker_id=row['expected_worker_id'],worker_manifest=row['expected_worker_manifest'],
                    request_sha256=fingerprint(request))).encode())
                service.stop('control')
                service.stop('executor')
        return dict(status='passed',clients=result,mode=mode,permanent_before=before,grant_sha256=fingerprint(grant))
    except BaseException:
        for service in reversed(list(owned.values())):
            service.uninstall()
        raise


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--work',type=Path,required=True)
    p.add_argument('--config',type=Path,required=True)
    args=p.parse_args()
    get_platform().storage.private_directory(args.work)
    try:
        result=enroll(args.work,json.loads(args.config.read_text()))
    except Exception as exc:
        result=dict(status='blocked',error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc())
    write(args.work/'report.json',canonical(result).encode())
    return 0 if result['status']=='passed' else 2


if __name__=='__main__':
    raise SystemExit(main())
