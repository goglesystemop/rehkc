"""Production CLI entry with ONE explicit test cut hook: pause after native submit.

No model response or native result is mocked. The independent production Worker
continues while this REA client waits; the controller kills only this process.
"""
import argparse
import json
from pathlib import Path
import sys
import time
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))


def main():
    p=argparse.ArgumentParser();p.add_argument('--config',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--resume');p.add_argument('--pause-after-submit',action='store_true');a=p.parse_args()
    config=json.loads(a.config.read_text())
    from rea_lab_client import LabTools
    if a.pause_after_submit:
        def wait(self,master,document):
            (a.work/('submitted-'+document['operation_id']+'.json')).write_text(json.dumps(document,indent=2))
            while True:time.sleep(.1)
        LabTools.wait=wait
    from rea_llm_orchestration import main as run
    args=[config['target'],'--state',str(a.work/'client.sqlite'),'--lab-config',config['client_profile'],
          '--goal',config['goal'],'--provider','lmstudio','--base','http://127.0.0.1:1234','--model',config['model'],
          '--context','16384','--output-tokens','1024','--timeout','1800']
    args+=['--resume',a.resume] if a.resume else ['--durable']
    run(args)


if __name__=='__main__':main()
