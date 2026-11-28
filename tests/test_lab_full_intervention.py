"""Operator-granted LAB native cap override, GUI and authority boundaries."""
import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from PyQt5.QtWidgets import QApplication

from rea_durable_analysis import local_authority,registry_for
from rea_model_adapter import LocalModelAdapter, object_schema
from rea_operations import Invocation, Operation
from rea_orchestrator import EvidenceStore
from rea_role_policy import admit_native,validate_policy
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired, BudgetExhausted
from rehkc_role_panel import RolePanel
from rehkc_goal_ui import GoalDialog
from test_role_panel import entries

class FullLabRoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.target=self.root/'notepad.exe'
        self.target.write_bytes(b'MZ'+b'LAB_PSEUDO_FIXTURE'*48)
        self.sha=hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.machine='a'*32
        self.panel=RolePanel(lambda:('lmstudio','http://127.0.0.1:1234','model-0'))
        self.addCleanup(self.panel.close)
        self.panel.set_catalog(entries(1))

    def policy(self,roles=('analyst',)):
        for role in roles:
            self.panel.rows[role]['authority'].setChecked(True)
        return self.panel.document(self.sha)

    def test_user_opt_in_policy_roundtrip_and_immutability(self):
        self.assertFalse(self.panel.document(self.sha)['authority']['full_intervention'])
        grant=self.policy(('analyst','critic'))
        self.assertTrue(grant['authority']['full_intervention'])
        self.assertTrue(grant['roles']['analyst']['full_intervention'])
        self.assertFalse(grant['roles']['planner']['full_intervention'])
        other=RolePanel(self.panel.primary)
        self.addCleanup(other.close)
        other.set_document(grant)
        other.set_locked(True)
        self.assertEqual(other.document(self.sha),grant)
        self.assertFalse(other.rows['analyst']['authority'].isEnabled())
        self.assertIn('LAB geniş',other.explanation())
        other.set_document(None)
        self.assertFalse(other.rows['analyst']['authority'].isChecked())

    def test_authority_cannot_be_forged_or_invent_a_new_mode(self):
        good=self.policy()
        for mutation in (
            lambda p:p['authority'].update(full_intervention=False),
            lambda p:p['authority'].update(mode='expanded-host'),
            lambda p:p['roles']['planner'].update(full_intervention=True) if not
                p['authority'].update(full_intervention=False) else None,
        ):
            bad=copy.deepcopy(good)
            mutation(bad)
            with self.assertRaises(ValueError):
                validate_policy(bad,self.sha)

    def test_gui_rejects_expanded_authority_without_lab_before_job_creation(self):
        dialog=GoalDialog()
        self.addCleanup(dialog.close)
        dialog.model.setText('model-0')
        dialog.role_panel.set_catalog(entries(1))
        dialog.role_panel.enabled_box.setChecked(True)
        dialog.role_panel.rows['analyst']['authority'].setChecked(True)
        dialog.target_edit.setText(str(self.target))
        dialog.engine_edit.setText(str(self.target))
        dialog.goal_edit.setText('LAB-only fixture inspection')
        dialog.start()
        self.assertIsNone(dialog.job_dir)
        self.assertIn('LAB',dialog.status_label.text())

    def test_cli_refuses_expanded_role_without_lab_before_model_or_native_io(self):
        from rea_llm_orchestration import main
        file=self.root/'role-policy.json'
        file.write_text(json.dumps(self.policy()))
        os.chmod(file,0o600)
        state=self.root/'blocked-local-state.sqlite'
        args=[str(self.target),'--state',str(state),'--engine',str(self.target),
              '--goal','Nonexecuting fixture check','--provider','lmstudio',
              '--base','http://127.0.0.1:1234','--model','model-0',
              '--durable','--role-policy',str(file)]
        with self.assertRaisesRegex(ValueError,'LAB binding'):
            main(args,static_ui=True)
        self.assertFalse(state.exists())

    def _coordinator(self,policy,*,bound=True):
        class Tools:
            ida=None
            sandbox=None
            def __init__(self):self.calls=[]
            def execute(self,ctx,action):
                self.calls.append(action)
                return {'engine':'ghidra','operation':action['operation']}
        tools=Tools()
        model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','model-0')
        reg=registry_for(tools,model)
        # Remote-only typed LAB test operation; no shell or real VM mutation.
        reg.register(Operation('analysis.lab_probe','1',
            object_schema({'procedure':{'type':'string','maxLength':256}}),
            lambda ctx,p: tools.execute(ctx,dict(operation='lab_probe',**p)),
            effect='temporary',discover=lambda master,inv:dict(
                ready=inv.machine==self.machine,lab_machine_id=self.machine),
            recover=None,verification='typed test LAB target and role evidence'))
        selection={'lab_id':'b'*32,'worker':{'machine_id':self.machine}}
        cfg={'native_dispatch_limit':2,'role_policy':policy,
             'lab_selection':selection if bound else None}
        auth=local_authority(reg,self.machine if bound else None)
        store=EvidenceStore(self.root/('state-'+('lab' if bound else 'local')+'.sqlite'))
        coord=RunCoordinator(self.target,store,reg,auth,configuration=cfg)
        self.addCleanup(store.close)
        self.addCleanup(coord.close)
        return coord,tools

    def _call(self,coord,tools,role,proc,number,*,machine=None,claim_role=None):
        action={'operation':'lab_probe','procedure':proc}
        parent=coord.master.record('analyst','agent_decision',{
            'role':claim_role or role,'decision':{'actions':[action]}})
        operation=Invocation('analysis.lab_probe',
            {'procedure':proc},machine=machine or self.machine,
            evidence_refs=(parent,))
        def handler(ctx,params):
            ctx.decision_evidence=parent
            admit_native(coord,ctx,action)
            return tools.execute(ctx,action)
        return coord.execute('analysis-tool-'+str(number),operation,handler=handler)

    def test_three_lab_native_operations_without_two_dispatch_cap(self):
        p=self.policy()
        coord,tools=self._coordinator(p)
        for num,proc in enumerate(('WinMain','CreateWindowEx','DispatchMessage')):
            self._call(coord,tools,'analyst',proc,num)
        self.assertEqual(len(tools.calls),3)
        rows=coord.journal.db.execute(
            "SELECT payload FROM durable_checkpoints WHERE run=? AND key LIKE 'lab-full-intervention-admission/%'",
            (coord.run_id,)).fetchall()
        self.assertEqual(len(rows),3)
        for data, in rows:
            row=json.loads(data)['state']['result']
            self.assertEqual(row['role'],'analyst')
            self.assertEqual(row['lab_machine_id'],self.machine)
            self.assertTrue(row['operator_authorized'])
        self.assertEqual(coord.journal.db.execute(
            "SELECT count(*) FROM durable_checkpoints WHERE run=? AND key LIKE 'native-dispatch-admission/%'",
            (coord.run_id,)).fetchone()[0],0)
        # Replaying a completed tool does not dispatch a fourth operation.
        before=len(tools.calls)
        source=coord.master.store.read(coord.run_id,coord.master.digest,'agent_decision')[-1]['id']
        inv=Invocation('analysis.lab_probe',{'procedure':'DispatchMessage'},
                       machine=self.machine,evidence_refs=(source,))
        coord.execute('analysis-tool-2',inv,
                      handler=lambda ctx,parameters: self.fail('Native tool should not redispatch'))
        self.assertEqual(len(tools.calls),before)

    def test_unselected_role_gets_no_extra_native_budget(self):
        p=self.policy(('planner',))
        coord,tools=self._coordinator(p)
        for idx in range(2):
            self._call(coord,tools,'analyst','func'+str(idx),idx)
        with self.assertRaises((RecoveryRequired,BudgetExhausted)):
            self._call(coord,tools,'analyst','func2',2)
        self.assertEqual(len(tools.calls),2)

    def test_tampered_role_action_cannot_bypass_native_cap(self):
        policy=self.policy()
        coord,tools=self._coordinator(policy)
        for idx in range(3):
            actual={'operation':'lab_probe','procedure':'actual-'+str(idx)}
            source=coord.master.record('analyst','agent_decision',{
                'role':'analyst','decision':{'actions':[{
                    'operation':'lab_probe','procedure':'other-'+str(idx)}]}})
            inv=Invocation('analysis.lab_probe',{'procedure':actual['procedure']},
                           machine=self.machine,evidence_refs=(source,))
            def handler(ctx,params,act=actual,dec=source):
                ctx.decision_evidence=dec
                admit_native(coord,ctx,act)
                return tools.execute(ctx,act)
            if idx<2:
                coord.execute('negative-'+str(idx),inv,handler=handler)
            else:
                with self.assertRaises((RecoveryRequired,BudgetExhausted)):
                    coord.execute('negative-'+str(idx),inv,handler=handler)
        self.assertEqual(len(tools.calls),2)
        count=coord.journal.db.execute(
            "SELECT count(*) FROM durable_checkpoints WHERE run=? AND key LIKE 'lab-full-intervention-admission/%'",
            (coord.run_id,)).fetchone()[0]
        self.assertEqual(count,0)

    def test_no_machine_transfer_to_kubuntu_or_different_lab(self):
        p=self.policy()
        coord,tools=self._coordinator(p)
        for machine in ('local','c'*32):
            with self.subTest(machine=machine):
                with self.assertRaises(RecoveryRequired):
                    self._call(coord,tools,'analyst','test-'+machine,5 if machine=='local' else 6,machine=machine)
        self.assertEqual(len(tools.calls),0)

if __name__=='__main__':
    unittest.main()
