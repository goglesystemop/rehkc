"""Source-known local coordinator crash fixture; Windows metadata is SIMULATED."""
import argparse
import json
from pathlib import Path
import sys
import time
sys.dont_write_bytecode=True
from lab_inventory_fixtures import profile,request,Observer
from rea_lab_manager import LabManager
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--resume');p.add_argument('--cut',choices=['completed','inflight']);a=p.parse_args()
    o=Observer()
    if a.cut=='completed':
        real=RunCoordinator.execute
        def execute(self,task,*args,**kwargs):
            result=real(self,task,*args,**kwargs)
            if task.endswith('/host'):
                (a.root/'cut.json').write_text(json.dumps(dict(run_id=self.run_id)))
                while True:time.sleep(.05)
            return result
        RunCoordinator.execute=execute
    if a.cut=='inflight':
        def observe(section,catalog,check):
            if section=='host':
                # Run ID is observable in the durable ledger, not fabricated.
                (a.root/'inflight').touch()
                while True:time.sleep(.05)
        o.observe=observe
    store=EvidenceStore(a.root/'state.sqlite')
    try:r=LabManager(profile(),request(),o).run(a.root/'state.sqlite',store,a.resume)
    finally:store.close()
    (a.root/'result.json').write_text(json.dumps(dict(report=r,calls=o.calls)))

if __name__=='__main__':main()
