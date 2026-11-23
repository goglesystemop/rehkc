"""Offscreen contract pinning/argv tests, no worker or model started."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from PyQt5.QtWidgets import QApplication
from rehkc_goal_ui import GoalDialog
from rea_task_contract import TaskContract


class GoalContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.app=QApplication.instance() or QApplication([])
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        env=patch.dict(os.environ,REHKC_DATA_DIR=str(self.root/'data'));env.start();self.addCleanup(env.stop)
        self.d=GoalDialog();self.addCleanup(self.d.close)
        self.target=self.root/'known.elf';self.target.write_bytes(b'inert fixture')
        self.engine=self.root/'engine';self.engine.write_bytes(b'not started')
        self.contract=TaskContract.create(hashlib.sha256(self.target.read_bytes()).hexdigest(),
            [dict(procedure='custom',arguments=[7])],'ghidra')
        self.file=self.root/'operator-contract.json';self.file.write_text(json.dumps(self.contract.document))
        self.d.target_edit.setText(str(self.target));self.d.engine_edit.setText(str(self.engine))
        self.d.goal_edit.setText('Read only');self.d.model.setText('not-called')
        self.d.contract_edit.setText(str(self.file))
    def start(self):
        with patch.object(self.d,'_launch'):self.d.start()
        self.assertIsNotNone(self.d.job_dir)

    def test_contract_pinned_in_record_and_private_copy(self):
        self.start();record=json.loads((self.d.job_dir/'run.json').read_text())
        self.assertEqual(record['task_contract'],self.contract.document)
        self.assertEqual(record['task_contract_sha256'],self.contract.digest)
        self.assertEqual(json.loads((self.d.job_dir/'task-contract.json').read_text()),self.contract.document)
        self.assertFalse(self.d.contract_edit.isEnabled())

    def test_foreign_target_contract_rejected_before_worker_or_job(self):
        doc=self.contract.document;doc['target_sha256']='0'*64;self.file.write_text(json.dumps(doc))
        with patch.object(self.d,'_launch') as launch:self.d.start()
        launch.assert_not_called();self.assertIsNone(self.d.job_dir)
        self.assertIn('target_mismatch',self.d.status_label.text())

    def test_worker_argv_uses_private_pinned_copy(self):
        self.start()
        with patch.object(self.d.process,'start'),patch.object(self.d.timer,'start'):self.d._launch()
        args=self.d.process.arguments()
        self.assertEqual(args[args.index('--task-contract')+1],str(self.d.job_dir/'task-contract.json'))

    def test_changing_original_source_file_does_not_change_pinned_task(self):
        self.start();self.file.write_text('{}')
        with patch.object(self.d.process,'start') as worker,patch.object(self.d.timer,'start'):self.d._launch()
        worker.assert_called_once();self.assertEqual(self.d.record['task_contract'],self.contract.document)

    def test_modified_private_copy_blocks_resume_before_worker(self):
        self.start();doc=self.contract.document;doc['functions'][0]['arguments']=[8]
        (self.d.job_dir/'task-contract.json').write_text(json.dumps(doc))
        with patch.object(self.d.process,'start') as worker:self.d._launch(resume=True)
        worker.assert_not_called();self.assertIn('şartları değişmiş',self.d.status_label.text())

    def test_reopen_record_keeps_contract_and_no_mutable_controls(self):
        self.start();path=self.d.job_dir/'run.json';self.d.new();self.d.open_record(path)
        self.assertEqual(self.d.record['task_contract'],self.contract.document)
        self.assertEqual(self.d.contract_edit.text(),str(path.parent/'task-contract.json'))
        self.assertFalse(self.d.contract_edit.isEnabled())


if __name__=='__main__':unittest.main()
