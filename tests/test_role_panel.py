"""Role policy/Qt acceptance: catalogue fixtures, no inference or actual credentials."""
import copy,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
os.environ['QT_QPA_PLATFORM']='offscreen'
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from PyQt5.QtWidgets import QApplication
from rea_role_policy import local_catalog,validate_policy,cloud_proof,make_roles,ROLES
from rea_operations import fingerprint
from rehkc_role_panel import RolePanel
from rehkc_goal_ui import GoalDialog
from rea_task_store import RecoveryRequired


def entries(count=5):
    result=[]
    for i in range(count):
        p=dict(provider='lmstudio',base='http://127.0.0.1:1234',model='model-'+str(i),context=16384,
            runtime=dict(id='model-'+str(i),config=dict(context_length=16384)))
        result.append(dict(id=fingerprint(p),label=p['model']+' — loaded fixture',profile=p))
    return result


class PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.app=QApplication.instance() or QApplication([])
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.env=patch.dict(os.environ,REHKC_DATA_DIR=str(self.root/'data'));self.env.start();self.addCleanup(self.env.stop)
        self.panel=RolePanel(lambda:('lmstudio','http://127.0.0.1:1234','model-0'));self.addCleanup(self.panel.close)
        self.panel.set_catalog(entries())
    def test_all_current_roles_and_more_than_two_models(self):
        self.assertEqual(set(self.panel.rows),set(ROLES))
        self.assertEqual(self.panel.rows['planner']['model'].count(),5)
        self.assertIn('formdaki',self.panel.explanation())
    def test_notice_tracks_manual_model_provider_and_pin_without_cached_assignments(self):
        row=self.panel.rows['planner'];row['mode'].setCurrentIndex(1);row['model'].setCurrentIndex(3)
        self.assertIn('manuel seçim',self.panel.notice.text().splitlines()[0])
        self.assertIn('model-3',self.panel.notice.text().splitlines()[0])
        self.assertNotIn('model-0',self.panel.notice.text().splitlines()[0])
        row['pin'].setChecked(True);self.assertIn('[sabit]',self.panel.notice.text().splitlines()[0])
        cloud=dict(id='fixture-cloud',label='UI fixture only',profile=dict(provider='chatgpt',model='fixture-cloud',base=None))
        self.panel.set_catalog([cloud]);row['provider'].setCurrentIndex(row['provider'].findData('chatgpt'))
        self.assertIn('ChatGPT OAuth / fixture-cloud',self.panel.notice.text().splitlines()[0])
        self.assertNotIn('model-3',self.panel.notice.text().splitlines()[0])
        self.assertTrue(self.panel.notice.text().endswith(self.panel.explanation()))

    def test_notice_matches_saved_document_and_locked_reopen(self):
        row=self.panel.rows['analyst'];row['mode'].setCurrentIndex(1);row['model'].setCurrentIndex(2);row['pin'].setChecked(True)
        p=self.panel.document('a'*64);other=RolePanel(self.panel.primary);self.addCleanup(other.close)
        other.set_document(p);other.set_locked(True);other.set_catalog(entries(7))
        self.assertEqual(other.document('a'*64),p)
        self.assertEqual(other.notice.text(),other.explanation())
        self.assertIn('model-2 [sabit]',other.notice.text())

    def test_notice_drops_unavailable_model_name_after_catalogue_replacement(self):
        row=self.panel.rows['planner'];row['mode'].setCurrentIndex(1);row['model'].setCurrentIndex(4);row['pin'].setChecked(True)
        self.panel.catalog={};self.panel._catalogue_result(entries(2),'Metadata fixture')
        self.assertNotIn('model-4',self.panel.notice.text())
        self.assertIn('artık kullanılabilir değil',self.panel.notice.text())
    def test_manual_pin_survives_default_rule_and_catalogue_refresh(self):
        row=self.panel.rows['analyst'];row['mode'].setCurrentIndex(1);row['model'].setCurrentIndex(3);row['pin'].setChecked(True)
        self.panel.apply_default();self.panel.set_catalog(entries(7))
        self.assertEqual(row['model'].currentText(),'model-3')
        self.assertEqual(row['mode'].currentData(),'manual')
        self.assertIn('manuel',self.panel.explanation())
    def test_manual_unpinned_is_not_changed_by_metadata_refresh(self):
        row=self.panel.rows['planner'];row['mode'].setCurrentIndex(1);row['model'].setCurrentIndex(2)
        self.panel.set_catalog(entries(6));self.assertEqual(row['model'].currentData(),entries()[2]['id'])
    def test_missing_pinned_model_is_not_silently_replaced(self):
        row=self.panel.rows['planner'];row['mode'].setCurrentIndex(1);row['model'].setCurrentIndex(3);row['pin'].setChecked(True)
        selected=row['model'].currentData();self.panel.catalog={};self.panel.set_catalog(entries(2))
        self.assertEqual(row['model'].currentData(),selected)
        with self.assertRaises(ValueError):self.panel.document('a'*64)
    def test_no_codex_or_unverified_thinking_or_authority(self):
        for role,row in self.panel.rows.items():
            self.assertEqual(row['authority'].isEnabled(),role not in ('semantic','critic-final'))
            self.assertFalse(row['authority'].isChecked())
            self.assertFalse(row['thinking'].isEnabled())
            self.assertEqual(row['provider'].count(),1);self.assertEqual(row['provider'].currentData(),'lmstudio')
    def test_policy_snapshot_and_tampered_authority_reasoning_rejected(self):
        p=self.panel.document('a'*64);snapshot=copy.deepcopy(p)
        self.panel.rows['critic']['calls'].setValue(1);self.assertEqual(p,snapshot)
        for key,value in (('full_intervention',True),('reasoning','high')):
            bad=copy.deepcopy(p);bad['roles']['critic'][key]=value
            with self.assertRaises(ValueError):validate_policy(bad)
    def test_lock_and_restore(self):
        p=self.panel.document('a'*64);self.panel.set_document(p);self.panel.set_locked(True)
        self.assertFalse(self.panel.refresh_button.isEnabled());self.assertFalse(self.panel.rows['planner']['calls'].isEnabled())
        self.assertEqual(self.panel.document('a'*64),p)
    def test_role_budget_and_unknown_provider_refused(self):
        p=self.panel.document('a'*64);p['roles']['critic']['calls']=24
        with self.assertRaises(ValueError):validate_policy(p)
        p=self.panel.document('a'*64);next(iter(p['profiles'].values()))['provider']='codex-cli'
        with self.assertRaises(ValueError):validate_policy(p)
    def test_catalogue_lists_all_loaded_instances_without_load_or_infer(self):
        from rea_model_adapter import LocalModelAdapter
        data=dict(models=[dict(key='key'+str(i),type='llm',loaded_instances=[dict(id='id'+str(i),config=dict(context_length=16384))]) for i in range(6)])
        with patch.object(LocalModelAdapter,'request',return_value=data) as request:
            values=local_catalog('http://127.0.0.1:1234')
        self.assertEqual(len(values),6);request.assert_called_once();self.assertIsNone(request.call_args.args[1])
    def test_goal_record_pins_policy_and_reopens_legacy_compatible(self):
        d=GoalDialog();self.addCleanup(d.close);d.model.setText('model-0');d.role_panel.set_catalog(entries());d.role_panel.enabled_box.setChecked(True)
        for field,name in ((d.target_edit,'known.elf'),(d.engine_edit,'engine')):
            path=self.root/name;path.write_bytes(b'fixture only');field.setText(str(path))
        d.goal_edit.setText('inspect harmless fixture')
        with patch.object(d,'_launch'):d.start()
        self.assertIsNotNone(d.job_dir,d.status_label.text());record=copy.deepcopy(d.record);path=d.job_dir/'run.json'
        self.assertEqual(json.loads((d.job_dir/'role-policy.json').read_text()),record['role_policy'])
        d.role_panel.rows['critic']['calls'].setValue(1)
        with patch.object(d.process,'start') as launch:d._launch();launch.assert_called_once()
        self.assertEqual(d.record,record);self.assertIn('--role-policy',d.process.arguments())
        other=GoalDialog();self.addCleanup(other.close);other.open_record(path)
        self.assertEqual(other.record,record,other.status_label.text());self.assertTrue(other.role_panel.locked)
        (d.job_dir/'role-policy.json').write_text('{}')
        with patch.object(d.process,'start') as launch:d._launch();launch.assert_not_called()
    def test_factory_reuses_same_local_model_across_roles_without_network(self):
        p=self.panel.document('a'*64);roles,prepare=make_roles(p,'a'*64)
        self.assertIs(roles.expected('planner'),roles.expected('critic'))
        self.assertEqual(roles.max_calls,14)
    def test_factory_preparation_refuses_changed_runtime_without_loading(self):
        p=self.panel.document('a'*64);roles,prepare=make_roles(p,'a'*64)
        with patch('rea_role_policy.local_catalog',return_value=[]),self.assertRaises(RecoveryRequired):
            prepare(roles.expected('planner'),{},lambda:None)

    def test_cli_policy_uses_existing_ledger_and_completed_resume_is_call_free(self):
        import contextlib,hashlib,io,shutil,subprocess
        from rea_llm_orchestration import main
        from rea_model_adapter import LocalModelAdapter
        from rehkc_goal_state import read_state
        from test_claim_validation import SOURCE,claim
        if not shutil.which('cc'):self.skipTest('Compiler absent')
        target=self.root/'known.elf';source=self.root/'known.c';source.write_text(SOURCE)
        subprocess.run(['cc','-O0','-no-pie','-o',str(target),str(source)],check=True,capture_output=True)
        digest=hashlib.sha256(target.read_bytes()).hexdigest();p=self.panel.document(digest)
        policy=self.root/'roles.json';policy.write_text(json.dumps(p));policy.chmod(0o600)
        model_calls=[];native=[]
        class Tools:
            ida=None;sandbox=None;native_identity={'fixture':'scripted-static-tools'}
            def __init__(a,*args,**kw):pass
            def execute(a,ctx,action):
                native.append(action);return dict(engine='ghidra',observation='SCRIPTED engine fixture only')
            def close(a):return True
        def response(adapter,messages,schema,**kw):
            body=json.loads(messages[-1]['content']);role=body['role'];model_calls.append(role)
            refs=body.get('decision_constraints',{}).get('required_evidence_refs') or [body['evidence'][-1]['id']]
            value=dict(rationale='SCRIPTED decision fixture',evidence_refs=refs,hypotheses=[],actions=[],assessment='sufficient',claims=[])
            if role in ('planner','analyst'):value['actions']=[dict(operation='ghidra_decompile',procedure='transform')]
            else:value['claims']=[claim('transform',4,19,refs)]
            return dict(value=value,model=adapter.model,transport=adapter.identity,usage={})
        args=[str(target),'--state',str(self.root/'state.sqlite'),'--engine',str(target),'--goal','Evaluate transform(4)',
              '--provider','lmstudio','--base','http://127.0.0.1:1234','--model','model-0','--durable','--timeout','30',
              '--role-policy',str(policy),'--procedure','transform','--arguments','[4]','--require-engine','ghidra']
        with patch('rea_llm_orchestration.AgentTools',Tools),patch.object(LocalModelAdapter,'complete',response),patch('rea_role_policy.local_catalog',return_value=entries()):
            out=io.StringIO()
            with contextlib.redirect_stdout(out):main(args,static_ui=True)
            first=json.loads(out.getvalue());state=read_state(self.root/'state.sqlite')
            before=(list(model_calls),list(native),state)
            out=io.StringIO()
            with contextlib.redirect_stdout(out):main([*args,'--resume',first['run_id']],static_ui=True)
            self.assertEqual(json.loads(out.getvalue())['run_id'],first['run_id'])
            self.assertEqual((model_calls,native,read_state(self.root/'state.sqlite')),before)
            self.assertEqual(state['configuration']['role_policy'],p)
            self.assertEqual(model_calls,['planner','analyst','analyst-review','critic'])
            self.assertEqual(len(native),1);self.assertFalse(first['goal_verified'])
            self.assertTrue(first['task_contract']['coverage']['satisfied'])
            self.assertEqual(state['configuration']['native_dispatch_limit'],2)

    def test_native_budget_blocks_third_real_dispatch_before_tool_and_reuses_reservation(self):
        from rea_llm_orchestration import LlmAnalysis
        from rea_durable_analysis import registry_for,local_authority
        from rea_orchestrator import EvidenceStore,Context
        from rea_run_coordinator import RunCoordinator
        from rea_model_adapter import LocalModelAdapter
        from rea_role_policy import admit_native
        class Tools:
            ida=None;sandbox=None
            def __init__(a):a.calls=[]
            def execute(a,ctx,action):a.calls.append(action);return {'engine':'ghidra','fixture':True}
        target=self.root/'target';target.write_bytes(b'owned fixture; not executable');tools=Tools()
        model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture')
        store=EvidenceStore(self.root/'cap.sqlite');reg=registry_for(tools,model)
        c=RunCoordinator(target,store,reg,local_authority(reg),configuration={'native_dispatch_limit':2})
        try:
            loop=LlmAnalysis(c.master,model,tools,'fixture only')
            parent=c.master.record('fixture','agent_decision',{})
            tasks=[loop.tool_task(dict(operation='ghidra_decompile',procedure=p),parent,i) for i,p in enumerate(('alpha','beta','gamma'))]
            with self.assertRaises(RecoveryRequired):c.master.run(tasks)
            self.assertEqual(len(tools.calls),2)
            rows=c.journal.db.execute("SELECT payload FROM durable_checkpoints WHERE run=? AND key LIKE 'native-dispatch-admission/%'",(c.run_id,)).fetchall()
            self.assertEqual(len(rows),2)
            first=json.loads(rows[0][0])['state']['result'];ctx=Context(c.master,'fixture');ctx.operation_identity=first['identity']
            self.assertEqual(admit_native(c,ctx,first['action']),first)
            self.assertEqual(len(tools.calls),2)
        finally:c.close();store.close()


class ProofTests(unittest.TestCase):
    def test_only_complete_verified_current_account_receipt_is_selectable(self):
        from test_direct_oauth import durable
        from cloud_fixtures import Store
        class ReadStore(Store):
            def __init__(self,*args):super().__init__()
            def _read(self):return {}
            def _binding(self,*args):return self.reference
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'known').write_bytes(b'known owned fixture')
            first=durable(root,metered=True)
            with patch('rea_chatgpt.ChatGPTStore',ReadStore):
                accepted=cloud_proof(root/'state.sqlite',root/'auth')
                self.assertEqual(accepted[0]['profile']['model'],'test')
                p=accepted[0]['profile'];self.assertEqual(p['proof']['run_id'],first['run_id'])
                class Other(ReadStore):
                    def _binding(self,*args):return dict(self.reference,client_id='other')
                with patch('rea_chatgpt.ChatGPTStore',Other),self.assertRaises(ValueError):cloud_proof(root/'state.sqlite',root/'auth')
            import sqlite3
            db=sqlite3.connect(root/'state.sqlite');db.execute("UPDATE evidence SET payload='{}' WHERE kind='routing_inference_receipt'");db.commit();db.close()
            with patch('rea_chatgpt.ChatGPTStore',ReadStore),self.assertRaises(ValueError):cloud_proof(root/'state.sqlite',root/'auth')

if __name__=='__main__':unittest.main()
