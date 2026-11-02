"""Real scheduler/SQLite/process recovery with explicitly simulated Windows metadata."""
import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from lab_inventory_fixtures import profile,request,Observer
from rea_lab_manager import LabManager
from rea_lab_ssh import AccessBlocked,InvalidObservation
from rea_orchestrator import EvidenceStore
from rea_task_store import RecoveryRequired

class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.path=self.root/'state.sqlite';self.store=EvidenceStore(self.path);self.addCleanup(self.store.close)
    def run_inventory(self,o=None,resume=None,p=None,r=None):return LabManager(p or profile(),r or request(),o or Observer()).run(self.path,self.store,resume)
    def test_real_durable_registry_workflow_and_scoped_receipts(self):
        o=Observer();r=self.run_inventory(o);self.assertEqual(r['workflow_status'],'completed');self.assertEqual(o.calls,['host','tools','services','processes'])
        self.assertEqual(r['current_assessment']['status'],'metadata_suitable');self.assertFalse(r['runtime_verified']);self.assertFalse(r['native_analysis_started'])
        self.assertEqual(len(r['snapshot_refs']),4);self.assertTrue(all(t['attempts']==1 for t in r['tasks'].values()))
        self.assertTrue(all(e['payload']['input_scope']=='lab_request' for e in r['evidence'] if e['kind']=='lab_inventory_snapshot'))
    def test_completed_resume_no_observation_or_evidence_changes(self):
        before=self.run_inventory();o=Observer();after=self.run_inventory(o,before['run_id'])
        self.assertFalse(o.calls);self.assertEqual(before['evidence'],after['evidence']);self.assertEqual(before['tasks'],after['tasks'])
    def test_expired_resume_still_reuses_receipts_but_current_suitability_unknown(self):
        before=self.run_inventory();o=Observer()
        with patch('rea_lab_registry.time.time',return_value=time.time()+301):after=self.run_inventory(o,before['run_id'])
        self.assertFalse(o.calls);self.assertEqual(before['evidence'],after['evidence']);self.assertEqual(after['current_assessment']['status'],'indeterminate')
        self.assertEqual(after['stored_assessment']['status'],'metadata_suitable')
    def test_refresh_is_new_request_and_run_preserves_previous_evidence(self):
        first=self.run_inventory();r=request();r['request_id']='d'*32;o=Observer();second=self.run_inventory(o,r=r)
        self.assertNotEqual(first['run_id'],second['run_id']);self.assertEqual(len(o.calls),4)
        self.assertEqual(first['evidence'],self.store.read(first['run_id'],first['request_sha256']))
    def test_blocked_access_is_not_live_or_successful_observation(self):
        o=Observer();o.fail=AccessBlocked('Authentication unavailable');r=self.run_inventory(o)
        self.assertEqual(r['workflow_status'],'blocked');self.assertFalse(r['snapshot_refs']);self.assertEqual(r['current_assessment']['status'],'indeterminate')
        self.assertEqual(r['tasks']['stage-000/host']['state'],'unknown')
    def test_explicit_bounded_read_retry_after_disconnect(self):
        o=Observer();o.fail=AccessBlocked('SSH lost');first=self.run_inventory(o);o2=Observer();second=self.run_inventory(o2,first['run_id'])
        self.assertEqual(second['workflow_status'],'completed');self.assertEqual(second['tasks']['stage-000/host']['attempts'],2)
        self.assertTrue(any(e['kind']=='lab_observation_incomplete' for e in second['evidence']))
    def test_repeated_failure_exhausts_attempt_budget(self):
        o=Observer();o.fail=AccessBlocked('SSH lost');one=self.run_inventory(o);self.run_inventory(o,one['run_id']);three=self.run_inventory(o,one['run_id'])
        self.assertEqual(three['tasks']['stage-000/host']['attempts'],2);self.assertEqual(three['workflow_status'],'blocked')
    def test_invalid_response_does_not_get_unchanged_automatic_retry(self):
        o=Observer();o.fail=InvalidObservation('bad schema');one=self.run_inventory(o);two=self.run_inventory(o,one['run_id'])
        self.assertEqual(two['tasks']['stage-000/host']['attempts'],1)
    def test_changed_profile_or_template_refuses_resume(self):
        first=self.run_inventory();p=profile();p['budgets']['ttl_seconds']=301
        with self.assertRaises(RecoveryRequired):self.run_inventory(resume=first['run_id'],p=p)
        o=Observer();o.template_sha256='a'*64
        with self.assertRaises(RecoveryRequired):self.run_inventory(o,first['run_id'])
    def test_authority_does_not_expand_to_other_operations(self):
        p=profile();p['authority']['operations']=['lab.host.inspect'];r=self.run_inventory(p=p)
        self.assertEqual(r['workflow_status'],'blocked');self.assertEqual(r['tasks']['stage-000/tools']['state'],'approval_required')
    def crash_probe(self,kind):
        # This test's child owns only its temporary fixture coordinator.
        root=self.root/kind;root.mkdir();cmd=[sys.executable,str(Path(__file__).with_name('lab_inventory_process.py')),'--root',str(root)]
        with (root/'child.log').open('w') as out:child=subprocess.Popen(cmd+['--cut',kind],stdout=out,stderr=out,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
        try:
            marker=root/('cut.json' if kind=='completed' else 'inflight');until=time.monotonic()+8
            while not marker.exists():
                if child.poll() is not None:self.fail((root/'child.log').read_text())
                if time.monotonic()>until:self.fail('fixture cut deadline')
                time.sleep(.02)
            child.kill();child.wait(timeout=5)
            with sqlite3.connect(root/'state.sqlite') as db:run=db.execute('SELECT id FROM durable_runs').fetchone()[0]
            subprocess.run(cmd+['--resume',run],stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=15,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
            return json.loads((root/'result.json').read_text())
        finally:
            if child.poll() is None:child.kill();child.wait()
    def test_real_sigkill_after_receipt_preserves_host_observation(self):
        r=self.crash_probe('completed');self.assertNotIn('host',r['calls']);self.assertEqual(r['report']['tasks']['stage-000/host']['attempts'],1)
    def test_real_sigkill_inflight_observation_uses_bounded_new_attempt(self):
        r=self.crash_probe('inflight');self.assertIn('host',r['calls']);self.assertEqual(r['report']['tasks']['stage-000/host']['attempts'],2)

if __name__=='__main__':unittest.main()
