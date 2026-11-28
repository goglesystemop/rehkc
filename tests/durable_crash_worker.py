"""Trusted fault injection for real process recovery tests; never executes target bytes."""
import argparse
import json
from pathlib import Path
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_durable_analysis import registry_for,local_authority,static_tasks
from rea_operations import Operation,Invocation
from rea_model_adapter import object_schema
from rea_orchestrator import EvidenceStore,Task
from rea_run_coordinator import RunCoordinator,local_discovery,local_read_recovery


def main():
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('--resume');p.add_argument('--side-effect',action='store_true');p.add_argument('--after-receipt',action='store_true');p.add_argument('--before-claim',action='store_true');a=p.parse_args()
    root=a.root;store=EvidenceStore(root/'state.sqlite');registry=registry_for()
    def work(ctx,params):
        # Known test fixture side effect, ONLY in this temporary test directory.
        if a.side_effect:
            with (root/'effect-count').open('a') as stream:stream.write('attempt\n')
        ctx.publish('controlled_observation',{'target_sha256':ctx.master.digest,'simulation':a.side_effect})
        if not a.resume:
            (root/'ready').write_text('before-receipt')
            while True:ctx.check();time.sleep(.02)
        return {'verified':True}
    registry.register(Operation('fixture.controlled','1',object_schema({}),work,
        effect='persistent' if a.side_effect else 'read',resource='fixture',discover=local_discovery,
        recover=None if a.side_effect else local_read_recovery))
    c=RunCoordinator(root/'known.elf',store,registry,local_authority(registry),run_id=a.resume,
                     configuration={'side_effect':a.side_effect},window_seconds=20)
    (root/'run-id').write_text(c.run_id)
    try:
        if a.after_receipt and not a.resume:
            native_checkpoint=c.journal.checkpoint
            def checkpoint(run,key,*args):
                if key=='scheduler':
                    (root/'ready').write_text('after-receipt-before-checkpoint')
                    while True:c.master.check();time.sleep(.02)
                return native_checkpoint(run,key,*args)
            c.journal.checkpoint=checkpoint
        if a.before_claim and not a.resume:
            def claim(*args):
                (root/'ready').write_text('before-claim')
                while True:c.master.check();time.sleep(.02)
            c.journal.claim=claim
        c.master.run(static_tasks())
        result=c.master.run([
            Task('controlled',lambda ctx:work(ctx,{}),invocation=Invocation('fixture.controlled'))])
        c.close(completed=True)
        (root/'result.json').write_text(json.dumps(result))
    except Exception as exc:
        (root/'result.json').write_text(json.dumps({'status':'waiting','reason':str(exc)}))
        c.close(reason=str(exc))
    finally:store.close()


if __name__=='__main__':main()
