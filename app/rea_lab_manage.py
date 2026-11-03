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

def main(argv=None):
    import sys
    argv=sys.argv[1:] if argv is None else argv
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
