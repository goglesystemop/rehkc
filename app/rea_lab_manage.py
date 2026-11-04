"""Opt-in Lab inventory and sealed W4-A private data package workflows."""
import argparse
import json
from pathlib import Path
from rea_lab_registry import load_json
from rea_lab_manager import LabManager
from rea_orchestrator import EvidenceStore

def package(argv):
    from rea_lab_client import LabTools
    from rea_lab_package_manager import PackageManager
    from rea_lab_windows_admin import LIMIT
    parser=argparse.ArgumentParser(description='Prepare the sealed W4-A package')
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--artifact',type=Path,required=True)
    parser.add_argument('--state',type=Path,required=True)
    parser.add_argument('--resume')
    parser.add_argument('--rollback',action='store_true',help='Authorize this run to quarantine its owned install')
    parser.add_argument('--reconcile',action='store_true')
    args=parser.parse_args(argv)
    protected={args.profile.resolve(),args.artifact.resolve()}
    enrollment=load_json(args.profile,private=True)
    if enrollment.get('schema')!='rea.lab-ssh-client/1':
        parser.error('Sealed pinned SSH enrollment required')
    registry=Path(enrollment['registry_profile'])
    protected.add(registry.resolve())
    transport=load_json(registry,private=True)['transport']
    protected.update(Path(transport[key]).resolve() for key in ('known_hosts_file','identity_file') if key in transport)
    for suffix in ('','-journal','-wal','-shm'):
        if Path(str(args.state)+suffix).resolve() in protected:raise ValueError('State/input collision')
    with args.artifact.open('rb') as stream:
        artifact=stream.read(LIMIT+1)
    lab=LabTools(enrollment)
    try:
        manager=PackageManager(lab)
        store=EvidenceStore(args.state)
        try:report=manager.run(artifact,args.state,store,resume=args.resume,rollback=args.rollback,reconcile=args.reconcile)
        finally:store.close()
    finally:lab.close()
    print(json.dumps(report,indent=2,ensure_ascii=False))
    return 0 if report['status'] in ('completed','reconciled') else 2


def service(argv):
    from rea_lab_client import LabTools
    from rea_lab_broker_manager import BrokerManager
    parser=argparse.ArgumentParser(description='Run the sealed test-service lifecycle and remove the service')
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--state',type=Path,required=True)
    parser.add_argument('--resume')
    parser.add_argument('--reconcile',action='store_true')
    args=parser.parse_args(argv)
    profile=load_json(args.profile,private=True)
    if profile.get('schema')!='rea.lab-ssh-client/1':
        parser.error('Sealed pinned SSH enrollment required')
    registry=Path(profile['registry_profile'])
    protected={args.profile.resolve(),registry.resolve()}
    transport=load_json(registry,private=True)['transport']
    protected.update(Path(transport[key]).resolve() for key in ('known_hosts_file','identity_file') if key in transport)
    if any(Path(str(args.state)+suffix).resolve() in protected for suffix in ('','-journal','-wal','-shm')):
        raise ValueError('State/input collision')
    lab=LabTools(profile)
    try:
        manager=BrokerManager(lab)
        store=EvidenceStore(args.state)
        try:report=manager.run(args.state,store,resume=args.resume,reconcile=args.reconcile)
        finally:store.close()
    finally:lab.close()
    print(json.dumps(report,indent=2,ensure_ascii=False))
    return 0 if report['status'] in ('completed','reconciled') else 2

def enroll_service(argv):
    import sys
    from rea_lab_platform import get_platform
    from rea_lab_windows_service_install import enroll_management, OwnedServices, write_private
    parser = argparse.ArgumentParser(description='Enroll operator-approved service preparation and delegation')
    parser.add_argument('--machine-id', required=True, help='Machine ID from the Lab Registry and operator grant')
    parser.add_argument('--grant', type=Path, required=True)
    parser.add_argument('--recipe', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    grant = load_json(args.grant, private=True)
    recipe = load_json(args.recipe, private=True)
    root = get_platform().storage.private_directory(args.work)
    target = root/'enrollment.dat'
    write_private(target, b'REA W4-C enrollment placeholder')
    high, low = enroll_management(Path(__file__).resolve().parents[1], Path(sys.executable).parent, target,
                                  args.machine_id, grant, recipe)
    delegate = OwnedServices(low['root'])
    # Retain the enrollment references even if subsequent low-role startup fails.
    result = dict(provisioner_root=high['root'], delegate_root=low['root'], tool=recipe['id'],
                  delegate_manifest_sha256=low['manifest_sha256'], provisioner_manifest_sha256=high['manifest_sha256'])
    write_private(root/'management-enrollment.json', json.dumps(result).encode())
    delegate.start('executor')
    delegate.start('control')
    print(json.dumps(result, indent=2))
    return 0


def prepare_service(argv):
    from rea_lab_management_manager import ManagementWorkflow, native_workflow
    parser = argparse.ArgumentParser(description='Prepare a catalog-enrolled Windows Lab service')
    parser.add_argument('--provisioner-root', type=Path, required=True)
    parser.add_argument('--delegate-root', type=Path, required=True)
    parser.add_argument('--tool', required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--resume')
    parser.add_argument('--cleanup', action='store_true')
    parser.add_argument('--reconcile', action='store_true')
    args = parser.parse_args(argv)
    if any(args.state.resolve().is_relative_to(root.resolve())
           for root in (args.provisioner_root, args.delegate_root)):
        parser.error('Evidence state must be outside the protected service profiles')
    delegate, provisioner, pin = native_workflow(args.provisioner_root, args.delegate_root)
    with delegate as lab:
        store = EvidenceStore(args.state)
        try:
            report = ManagementWorkflow(lab, provisioner, pin).run(args.tool, args.state, store, resume=args.resume,
                                                                 cleanup=args.cleanup, reconcile=args.reconcile)
        finally:
            store.close()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report['status'] in ('ready','completed','reconciled') else 2


def portable(argv):
    from rea_lab_client import LabTools
    from rea_lab_portable_manager import PortableWorkflow
    from rea_lab_portable_policy import MANALYZE
    parser=argparse.ArgumentParser(description='Prepare and verify an enrolled portable PE analysis tool')
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--target',type=Path,required=True)
    parser.add_argument('--inventory',type=Path)
    parser.add_argument('--archive',type=Path)
    parser.add_argument('--state',type=Path,required=True)
    parser.add_argument('--resume')
    parser.add_argument('--rollback',action='store_true')
    args=parser.parse_args(argv)
    if not args.rollback and args.inventory is None:
        parser.error('Provide the approved W1 tools inventory')
    profile=load_json(args.profile,private=True)
    if profile.get('schema')!='rea.lab-ssh-client/1':
        parser.error('Pinned SSH enrollment required')
    inventory=load_json(args.inventory,private=True) if args.inventory else None
    registry=Path(profile['registry_profile'])
    protected={path.resolve() for path in (args.profile,args.target,args.inventory,args.archive,registry) if path}
    transport=load_json(registry,private=True)['transport']
    protected.update(Path(transport[key]).resolve() for key in ('known_hosts_file','identity_file') if key in transport)
    if any(Path(str(args.state)+suffix).resolve() in protected for suffix in ('','-journal','-wal','-shm')):
        parser.error('Evidence state overlaps a protected workflow input')
    archive=None
    if args.archive:
        with args.archive.open('rb') as stream:
            archive=stream.read(MANALYZE['bytes']+1)
    lab=LabTools(profile)
    store=EvidenceStore(args.state)
    try:
        report=PortableWorkflow(lab).run(args.target,store,inventory,archive,resume=args.resume,rollback=args.rollback)
    finally:
        lab.close()
        store.close()
    print(json.dumps(report,indent=2,ensure_ascii=False))
    return 0 if report['status']=='completed' else 2


def remote_service(argv):
    from rea_lab_client import LabTools
    from rea_lab_management_manager import ManagementWorkflow
    from rea_lab_remote_management import RemoteProvisioner
    parser=argparse.ArgumentParser(description='Run a scoped Windows service workflow via the pinned operator')
    parser.add_argument('--delegate',type=Path)
    parser.add_argument('--provisioner',type=Path,required=True)
    parser.add_argument('--activation-document',type=Path)
    parser.add_argument('--tool')
    parser.add_argument('--configuration-sha256')
    parser.add_argument('--state',type=Path)
    parser.add_argument('--resume')
    parser.add_argument('--cleanup',action='store_true')
    parser.add_argument('--reconcile',action='store_true')
    args=parser.parse_args(argv)
    high=load_json(args.provisioner,private=True)
    provisioner=RemoteProvisioner(high)
    if args.activation_document:
        status=provisioner.reconcile(load_json(args.activation_document,private=True))
        print(json.dumps(status,indent=2))
        return 0
    if not (args.delegate and args.tool and args.configuration_sha256 and args.state):
        parser.error('Workflow requires catalog tool, configuration hash and state')
    low=LabTools(load_json(args.delegate,private=True))
    pin=dict(worker_id=high['expected_worker_id'],manifest_sha256=high['manifest_sha256'],
             configuration_sha256=args.configuration_sha256)
    store=EvidenceStore(args.state)
    try:
        report=ManagementWorkflow(low,provisioner,pin).run(args.tool,args.state,store,
                                    resume=args.resume,cleanup=args.cleanup,reconcile=args.reconcile)
    finally:
        low.close()
        store.close()
    print(json.dumps(report,indent=2,ensure_ascii=False))
    return 0 if report['status'] in ('ready','completed') else 2


def main(argv=None):
    import sys
    argv=sys.argv[1:] if argv is None else argv
    if argv[:1]==['prepare-portable']:
        return portable(argv[1:])
    if argv[:1]==['remote-service']:
        return remote_service(argv[1:])
    if argv[:1]==['enroll-service']:
        return enroll_service(argv[1:])
    if argv[:1]==['prepare-service']:
        return prepare_service(argv[1:])
    if argv[:1]==['service']:
        return service(argv[1:])
    if argv[:1]==['package']:
        return package(argv[1:])
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['inventory'])
    p.add_argument('--profile',type=Path,required=True);p.add_argument('--request',type=Path,required=True)
    p.add_argument('--state',type=Path,required=True);p.add_argument('--resume');a=p.parse_args(argv)
    manager=LabManager(load_json(a.profile,private=True),load_json(a.request))
    protected={p.resolve() for p in (a.profile,a.request)}
    protected.update(Path(manager.profile['transport'][k]).resolve() for k in ('known_hosts_file','identity_file') if k in manager.profile['transport'])
    for suffix in ('','-journal','-wal','-shm'):
        if Path(str(a.state)+suffix).resolve() in protected:raise ValueError('State/input collision')
    store=EvidenceStore(a.state)
    try:report=manager.run(a.state,store,a.resume)
    finally:store.close()
    print(json.dumps(report,indent=2,ensure_ascii=False))
    return 0 if report['workflow_status']=='completed' else 2

if __name__=='__main__':raise SystemExit(main())
