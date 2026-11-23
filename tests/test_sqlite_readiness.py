"""No models: atomic schema publication, additive migration and GUI readiness."""
import json,os,sqlite3,sys,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'app'),str(ROOT/'tests')]
from rea_orchestrator import EvidenceStore
from rea_task_store import TaskStore,journal_schema_ready
from rea_model_evaluation import read_report
from rehkc_model_evaluation_ui import ModelEvaluationDialog
from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import QProcess

class ReadinessTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.app=QApplication.instance() or QApplication([])
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.path=self.root/'evaluation.sqlite'
 def store(self):
  store=EvidenceStore(self.path);self.addCleanup(store.close);return store
 def test_empty_file_pending_only_during_active_initialization(self):
  self.path.touch(mode=0o600)
  self.assertIsNone(read_report(self.path,initializing=True))
  with self.assertRaisesRegex(ValueError,'schema'):read_report(self.path)
 def test_evidence_only_never_queries_missing_task_tables(self):
  store=self.store();store.append('r','t','test','unchanged',dict(value=1));before=list(store.db.execute('select * from evidence'))
  self.assertIsNone(read_report(self.path,initializing=True))
  with self.assertRaises(ValueError):read_report(self.path)
  self.assertEqual(before,list(store.db.execute('select * from evidence')))
 def test_schema_ready_without_run_waits_only_for_active_writer(self):
  store=self.store();TaskStore(store);self.assertTrue(journal_schema_ready(store.db))
  self.assertIsNone(read_report(self.path,initializing=True))
  with self.assertRaisesRegex(ValueError,'One evaluation'):read_report(self.path)
 def test_failed_schema_creation_rolls_back_all_new_tables(self):
  store=self.store();before=list(store.db.execute('select * from evidence'))
  def auth(action,a,b,c,d):return sqlite3.SQLITE_DENY if action==sqlite3.SQLITE_CREATE_TABLE and a=='durable_tasks' else sqlite3.SQLITE_OK
  store.db.set_authorizer(auth)
  with self.assertRaises(sqlite3.DatabaseError):TaskStore(store)
  store.db.set_authorizer(None)
  self.assertFalse(store.db.in_transaction);self.assertFalse(journal_schema_ready(store.db))
  self.assertFalse(store.db.execute("select name from sqlite_master where name='durable_runs'").fetchall())
  self.assertEqual(before,list(store.db.execute('select * from evidence')))
  TaskStore(store);self.assertTrue(journal_schema_ready(store.db))
 def test_ddl_is_not_visible_until_whole_schema_commits(self):
  store=self.store();entered=threading.Event();release=threading.Event();errors=[]
  def auth(action,a,b,c,d):
   if action==sqlite3.SQLITE_CREATE_TABLE and a=='durable_tasks':entered.set();release.wait(5)
   return sqlite3.SQLITE_OK
  store.db.set_authorizer(auth)
  def write():
   try:TaskStore(store)
   except BaseException as exc:errors.append(exc)
  thread=threading.Thread(target=write);thread.start()
  try:
   self.assertTrue(entered.wait(5));self.assertIsNone(read_report(self.path,initializing=True))
   with sqlite3.connect(self.path) as reader:self.assertFalse(reader.execute("select name from sqlite_master where name='durable_runs'").fetchall())
  finally:release.set();thread.join(5);store.db.set_authorizer(None)
  self.assertFalse(thread.is_alive());self.assertEqual(errors,[]);self.assertTrue(journal_schema_ready(store.db))
 def test_old_import_migration_preserves_existing_rows(self):
  store=self.store();TaskStore(store);store.append('r','t','agent','old',dict(value='Türkçe'))
  store.db.execute('ALTER TABLE durable_imports DROP COLUMN document_sha');store.db.execute("INSERT INTO durable_imports VALUES('r','task','source','receipt','{}')");store.db.commit()
  before=list(store.db.execute('select * from evidence'));self.assertFalse(journal_schema_ready(store.db))
  TaskStore(store);self.assertTrue(journal_schema_ready(store.db));self.assertEqual(before,list(store.db.execute('select * from evidence')))
  self.assertEqual(store.db.execute('select run,task,source,receipt_sha,document,document_sha from durable_imports').fetchone(),('r','task','source','receipt','{}',''))
 def test_concurrent_initializers_preserve_evidence(self):
  store=self.store();store.append('r','t','agent','old',dict(x=1));other=EvidenceStore(self.path);self.addCleanup(other.close);errors=[]
  def start(s):
   try:TaskStore(s)
   except BaseException as exc:errors.append(exc)
  threads=[threading.Thread(target=start,args=(s,)) for s in (store,other)]
  for t in threads:t.start()
  for t in threads:t.join(7)
  self.assertFalse(any(t.is_alive() for t in threads));self.assertEqual(errors,[]);self.assertTrue(journal_schema_ready(store.db));self.assertEqual(store.db.execute('select count(*) from evidence').fetchone()[0],1)
 def test_corrupt_or_foreign_database_not_hidden_as_starting(self):
  self.path.write_bytes(b'not a SQLite file');self.path.chmod(0o600)
  with self.assertRaises(ValueError):read_report(self.path,initializing=True)
  self.path.unlink()
  with sqlite3.connect(self.path) as db:db.execute('create table foreign_data(x)')
  self.path.chmod(0o600)
  with self.assertRaises(ValueError):read_report(self.path,initializing=True)
 def test_gui_waits_without_starting_models_and_stops_waiting_after_exit(self):
  self.store();d=ModelEvaluationDialog();self.addCleanup(d.close);d.work=self.root
  with patch.object(d.process,'state',return_value=QProcess.Running),patch.object(d.process,'start') as start:
   d.refresh();start.assert_not_called();self.assertIn('hazırlanıyor',d.status.text());self.assertIsNone(d.run_id)
  d.refresh();self.assertIn('okunamadı',d.status.text())
if __name__=='__main__':unittest.main()
