"""Real SIGKILL of fixture workers; no live model or Ghidra process."""
import json
from contextlib import closing
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_orchestrator import EvidenceStore
from rea_task_store import TaskStore
from test_claim_validation import SOURCE


class ContractRecoveryTests(unittest.TestCase):
    def scenario(self,gate):
        if not shutil.which('cc') or not shutil.which('objdump'):self.skipTest('Compiler/decoder missing')
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp);(work/'known.c').write_text(SOURCE)
            subprocess.run(['cc','-O0','-no-pie','-o',str(work/'known.elf'),str(work/'known.c')],check=True,capture_output=True)
            def start(run,cut):return subprocess.Popen([sys.executable,'-B',str(ROOT/'tests/task_contract_crash_worker.py'),str(work),run,cut],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            p=start('-',gate)
            try:
                until=time.monotonic()+15
                while not (work/'ready').exists():
                    if p.poll() is not None:self.fail(p.communicate()[1].decode())
                    if time.monotonic()>until:self.fail('Checkpoint gate deadline')
                    time.sleep(.02)
                run=(work/'run-id').read_text();p.kill();p.wait(timeout=5)
            finally:
                if p.poll() is None:p.kill();p.wait()
                p.stdout.close();p.stderr.close()
            snapshots=[]
            for repeat in range(2):
                p=start(run,'none');_,err=p.communicate(timeout=20);self.assertEqual(p.returncode,0,err.decode())
                with closing(EvidenceStore(work/'state.sqlite')) as store:
                    journal=TaskStore(store);r=journal.run(run);rows=store.read(run,r['target'])
                    snapshots.append(dict(ids=[e['id'] for e in rows],
                        tasks={key:(v['state'],v['attempts']) for key,v in journal.tasks(run).items()},
                        model_calls=r['consumed']['model_calls']))
            if gate=='native-pending':
                # An explicit retry of an unresolved run appends scheduler/error
                # diagnostics. It must not append observations or run the tool.
                self.assertEqual(snapshots[0]['tasks'],snapshots[1]['tasks'])
                self.assertEqual(snapshots[0]['model_calls'],snapshots[1]['model_calls'])
                self.assertEqual(snapshots[1]['ids'][:len(snapshots[0]['ids'])],snapshots[0]['ids'])
                new=[r for r in rows if r['id'] not in snapshots[0]['ids']]
                self.assertTrue(new)
                self.assertTrue({r['kind'] for r in new}<={'plan','task_started','task_failed','run_finished'})
            else:self.assertEqual(snapshots[0],snapshots[1])
            self.assertEqual((work/'model-dispatch').read_text(),'initial\nrepair\n')
            self.assertEqual(snapshots[0]['model_calls'],2)
            repaired=[e for e in rows if e['kind']=='agent_decision']
            if gate=='repair-pending':
                self.assertFalse(repaired);self.assertFalse((work/'native-dispatch').exists())
                self.assertEqual([e['payload']['state'] for e in rows if e['kind']=='model_repair_outcome'],['unknown'])
            else:
                self.assertEqual(len(repaired),1)
                self.assertEqual(repaired[0]['payload']['decision']['claims'][0]['arguments'],[3])
                self.assertEqual(len((work/'native-dispatch').read_text().splitlines()),1)
                if gate=='native-pending':
                    self.assertFalse((work/'decoder-dispatch').exists());self.assertFalse([e for e in rows if e['kind']=='tool_result'])
                    self.assertTrue(any(state=='approval_required' for state,attempt in snapshots[0]['tasks'].values()))
                else:
                    self.assertEqual((work/'decoder-dispatch').read_text(),'decode\n')
                    self.assertEqual(len([e for e in rows if e['kind']=='tool_result']),1)
                    self.assertEqual(len([e for e in rows if e['kind']=='claim_verdict']),1)
            self.assertEqual(json.loads((work/'result.json').read_text())['run_id'],run)

    def test_completed_repair_is_not_repeated_on_resume(self):self.scenario('repaired')
    def test_completed_native_and_proof_are_not_repeated_on_resume(self):self.scenario('native-done')
    def test_ambiguous_native_is_not_redispatched(self):self.scenario('native-pending')
    def test_lost_repair_response_is_not_redispatched(self):self.scenario('repair-pending')


if __name__=='__main__':unittest.main()
