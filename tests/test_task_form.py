"""JSON-free form projection and record compatibility; no live model/worker."""
import hashlib,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'app'))
from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import Qt
from PyQt5.QtTest import QTest
from rehkc_task_form import TaskRequirementsForm
from rehkc_goal_ui import GoalDialog
from rea_task_contract import TaskContract


class FormTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.app=QApplication.instance() or QApplication([])
    def setUp(self):self.f=TaskRequirementsForm();self.addCleanup(self.f.close)
    def row(self,name='checksum',value='3',index=0):
        a,b=self.f.fields(index);a.setText(name);b.setText(value)
    def engine(self,name):self.f.engine.setCurrentIndex(self.f.engine.findData(name))
    def test_default_is_unconstrained_and_no_implicit_alternatives(self):
        self.assertIsNone(self.f.build('a'*64));self.assertEqual(self.f.engine.currentData(),'')
        self.assertTrue(all(not b.isChecked() and not b.isEnabled() for b in self.f.alternatives.values()))
    def test_single_input_builds_existing_contract(self):
        self.row();self.engine('ghidra');doc=self.f.build('a'*64)
        self.assertEqual(doc,TaskContract.create('a'*64,[dict(procedure='checksum',arguments=[3])],'ghidra').document)
        self.assertIn('checksum(3)',self.f.summary.text());self.assertIn('Ghidra',self.f.summary.text())
    def test_multiple_rows_bind_inputs_to_their_function(self):
        self.row('classify','2');self.f.add_row('checksum','3')
        self.assertEqual(self.f.build('a'*64)['functions'],[dict(procedure='classify',arguments=[2]),dict(procedure='checksum',arguments=[3])])
    def test_partial_pair_is_not_silently_dropped(self):
        for name,value in [('checksum',''),('','3')]:
            with self.subTest(name=name):
                self.row(name,value)
                with self.assertRaisesRegex(ValueError,'Satır 1'):self.f.build('a'*64)
    def test_extra_empty_row_is_an_error(self):
        self.row();self.f.add_row()
        with self.assertRaisesRegex(ValueError,'Satır 2'):self.f.build('a'*64)
    def test_invalid_or_out_of_range_input_is_rejected(self):
        for value in ['3.0','[3]','1,2','2147483648','-2147483649','$(id)','abc']:
            with self.subTest(value=value):
                self.row(value=value)
                with self.assertRaisesRegex(ValueError,'tam sayı'):self.f.build('a'*64)
    def test_zero_negative_and_int32_boundaries_are_valid(self):
        for value in ['0','-3','-2147483648','2147483647']:
            with self.subTest(value=value):
                self.row(value=value);self.assertEqual(self.f.build('a'*64)['functions'][0]['arguments'],[int(value)])
    def test_invalid_function_marked_by_shared_contract_validator(self):
        self.row('bad;command','3')
        with self.assertRaisesRegex(ValueError,'sembol'):self.f.build('a'*64)
        self.assertTrue(self.f.fields(0)[0].toolTip());self.assertTrue(self.f.fields(0)[0].styleSheet())
    def test_duplicate_pair_rejected_different_inputs_allowed(self):
        self.row();self.f.add_row('checksum','3')
        with self.assertRaisesRegex(ValueError,'iki kez'):self.f.build('a'*64)
        self.f.fields(1)[1].setText('4');self.assertEqual(len(self.f.build('a'*64)['functions']),2)
    def test_explicit_alternative_is_preserved_and_labeled(self):
        self.engine('ghidra');self.f.alternatives['radare2'].setChecked(True)
        self.assertEqual(self.f.build('a'*64)['alternative_engines'],['radare2'])
        self.assertIn('radare2',self.f.summary.text())
    def test_primary_cannot_also_be_its_own_alternative(self):
        self.engine('ghidra');self.assertFalse(self.f.alternatives['ghidra'].isEnabled())
        self.f.alternatives['radare2'].setChecked(True);self.engine('radare2')
        self.assertFalse(self.f.alternatives['radare2'].isChecked())
    def test_switch_to_free_clears_alternative_permission(self):
        self.engine('ghidra');self.f.alternatives['radare2'].setChecked(True);self.engine('')
        self.assertIsNone(self.f.build('a'*64));self.assertFalse(self.f.alternatives['radare2'].isChecked())
    def test_engine_only_requirement_is_supported(self):
        self.engine('ida');doc=self.f.build('a'*64)
        self.assertFalse(doc['functions']);self.assertEqual(doc['required_engine'],'ida')
    def test_locked_fields_cannot_be_edited_by_keyboard(self):
        self.row();self.f.set_locked(True)
        proc,arg=self.f.fields(0);QTest.keyClicks(proc,'changed');QTest.keyClicks(arg,'4')
        self.assertEqual(proc.text(),'checksum');self.assertEqual(arg.text(),'3')
        self.assertFalse(self.f.engine.isEnabled());self.assertFalse(self.f.add_button.isEnabled())
    def test_row_limit_and_remove_then_reset(self):
        for _ in range(20):self.f.add_row('func','0')
        self.assertEqual(self.f.table.rowCount(),16);self.assertFalse(self.f.add_button.isEnabled())
        self.f.remove_row();self.assertEqual(self.f.table.rowCount(),15)
        self.f.reset();self.assertEqual(self.f.table.rowCount(),1);self.assertIsNone(self.f.build('a'*64))
    def test_old_multi_argument_document_is_displayed_without_loss(self):
        doc=TaskContract.create('a'*64,[dict(procedure='old',arguments=[2,3])],'ghidra',['retdec']).document
        self.f.set_document(doc);self.f.set_locked(True)
        self.assertEqual(self.f.fields(0)[1].text(),'2, 3');self.assertIn('salt okunur',self.f.summary.text())
        self.assertEqual(self.f.original,doc);self.assertTrue(self.f.alternatives['retdec'].isChecked())


class GoalFormTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.app=QApplication.instance() or QApplication([])
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        env=patch.dict(os.environ,REHKC_DATA_DIR=str(self.root/'data'));env.start();self.addCleanup(env.stop)
        self.d=GoalDialog();self.addCleanup(self.d.close)
        self.target=self.root/'known.elf';self.target.write_bytes(b'inert fixture')
        self.engine=self.root/'engine';self.engine.write_bytes(b'never executed')
        self.d.target_edit.setText(str(self.target));self.d.engine_edit.setText(str(self.engine))
        self.d.goal_edit.setText('Inspect');self.d.model.setText('not-called')
    def fill(self):
        proc,arg=self.d.task_form.fields(0);proc.setText('checksum');arg.setText('3')
        self.d.task_form.engine.setCurrentIndex(self.d.task_form.engine.findData('ghidra'))
    def start(self):
        with patch.object(self.d,'_launch') as worker:self.d.start()
        self.assertIsNotNone(self.d.job_dir);worker.assert_called_once()
    def test_no_user_json_needed_and_generated_copy_is_pinned(self):
        self.fill();self.assertFalse(self.d.contract_edit.text());self.start()
        expected=TaskContract.create(hashlib.sha256(self.target.read_bytes()).hexdigest(),[dict(procedure='checksum',arguments=[3])],'ghidra').document
        self.assertEqual(self.d.record['task_contract'],expected)
        self.assertEqual(json.loads((self.d.job_dir/'task-contract.json').read_text()),expected)
        self.assertTrue(self.d.task_form.fields(0)[0].isReadOnly())
    def test_invalid_form_never_starts_worker_or_creates_job(self):
        self.fill();self.d.task_form.fields(0)[1].clear()
        with patch.object(self.d,'_launch') as worker:self.d.start()
        worker.assert_not_called();self.assertIsNone(self.d.job_dir);self.assertIn('Girdi gerekli',self.d.status_label.text())
    def test_new_form_record_reopens_in_locked_fields(self):
        self.fill();self.start();path=self.d.job_dir/'run.json';original=path.read_bytes()
        self.d.new();self.d.open_record(path)
        self.assertEqual(self.d.task_form.fields(0)[0].text(),'checksum');self.assertEqual(self.d.task_form.fields(0)[1].text(),'3')
        self.assertEqual(self.d.task_form.engine.currentData(),'ghidra');self.assertTrue(self.d.task_form.fields(0)[1].isReadOnly())
        self.assertEqual(path.read_bytes(),original)
    def test_resume_uses_saved_contract_even_if_widget_is_programmatically_changed(self):
        self.fill();self.start();doc=self.d.record['task_contract']
        self.d.task_form.fields(0)[1].setText('4')
        with patch.object(self.d.process,'start'),patch.object(self.d.timer,'start'):self.d._launch()
        args=self.d.process.arguments();file=Path(args[args.index('--task-contract')+1])
        self.assertEqual(json.loads(file.read_text()),doc)
    def test_form_and_legacy_file_are_not_silently_merged(self):
        self.fill();self.d.contract_edit.setText('/not-read.json')
        with patch.object(self.d,'_launch') as worker:self.d.start()
        worker.assert_not_called();self.assertIsNone(self.d.job_dir);self.assertIn('birlikte',self.d.status_label.text())
    def test_old_unconstrained_record_remains_unconstrained(self):
        self.start();path=self.d.job_dir/'run.json';before=path.read_bytes()
        self.d.new();self.d.open_record(path)
        self.assertNotIn('task_contract',self.d.record);self.assertFalse(self.d.task_form.has_requirements())
        self.assertEqual(path.read_bytes(),before)
    def test_old_multi_argument_record_resume_does_not_rebuild_or_truncate(self):
        doc=TaskContract.create(hashlib.sha256(self.target.read_bytes()).hexdigest(),[dict(procedure='old',arguments=[2,3])],'ghidra').document
        file=self.root/'old.json';file.write_text(json.dumps(doc));self.d.contract_edit.setText(str(file));self.start()
        path=self.d.job_dir/'run.json';before=path.read_bytes();self.d.new();self.d.open_record(path)
        self.assertEqual(self.d.record['task_contract'],doc);self.assertEqual(self.d.task_form.fields(0)[1].text(),'2, 3')
        with patch.object(self.d.process,'start'),patch.object(self.d.timer,'start'):self.d._launch()
        self.assertEqual(path.read_bytes(),before);self.assertEqual(self.d.record['task_contract'],doc)


if __name__=='__main__':unittest.main()
