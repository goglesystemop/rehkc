"""Opt-in W1 inventory CLI. No installation, native analysis or Windows services."""
import argparse
import json
from pathlib import Path
from rea_lab_registry import load_json
from rea_lab_manager import LabManager
from rea_orchestrator import EvidenceStore

def main(argv=None):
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
