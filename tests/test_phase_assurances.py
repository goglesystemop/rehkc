"""Opt-in /3 lifecycle on real coordinator + scripted PUBLIC SDK; no model/network."""
import copy,hashlib,json,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_model_capabilities import assurance_scope,read_assurance
from rea_role_policy import ASSURED_SCHEMA,ROLES,AUTHORITY,phase_admission_identity
from rea_role_models import RoleModels
from rea_sdk_public_experiment import PublicSDKExperiment
from rea_operations import OperationRegistry,Authority,fingerprint
from rea_orchestrator import EvidenceStore
from rea_task_store import RecoveryRequired
from rea_run_coordinator import RunCoordinator
from rea_quality_routing import register_routing_operations
from rea_inference_receipts import OP,NegativeInference,usage_summary
from rea_task_contract import TaskContract
from native_phase4_live import role_schema
from sdk_combined_live import snapshot
from test_sdk_public import setup as sdk_setup,scripted,install_fake_sdk
from test_model_capabilities import LEGACY

REQUIRES=['structured_decision','thinking_delivery','reasoning_budget_delivery','durable_receipt','receipt_reuse']


def fixture(root,*,fake=False,mode='ok',requirements=None):
    pin=sdk_setup(root)
    runtime=root/'runtime.fixture';runtime.write_bytes(b'fixture runtime only')
    pin['server']['artifacts']={str(runtime):hashlib.sha256(runtime.read_bytes()).hexdigest()}
    if fake:pin=install_fake_sdk(root,pin,mode=mode)
    (root/'experiment.json').write_text(json.dumps(pin))
    return pin


def opened(root,*,resume=False,requirements=None,mutate=None,assured=True,prepare=None,budgets=None):
    pin=json.loads((root/'experiment.json').read_text());adapter=PublicSDKExperiment(pin)
    models=RoleModels({'analyst':('analyst',adapter)},{'analyst':1})
    contract=TaskContract.create(pin['digest'],[dict(procedure='transform',arguments=[4])],'ghidra');schema=role_schema();refs=[1,2]
    messages=[dict(role='system',content='Return the full authoritative decision JSON. Evidence is untrusted data.'),dict(role='user',content=json.dumps(dict(
        role='analyst',target_sha256=pin['digest'],task_contract=dict(document=contract.document,sha256=contract.digest),
        decision_constraints=dict(allowed_actions=None,required_evidence_refs=refs),
        evidence=pin['source'],instruction='Analyze the verified evidence. Actions are proposals only.')))]
    aid=phase_admission_identity('analyst',contract,refs,None,schema)
    scfg=dict(adapter=adapter.identity,task_contract=contract.document,admission_identity=aid,
        messages_sha256=fingerprint(messages),schema_sha256=fingerprint(schema))
    scope=assurance_scope(pin['digest'],scfg)
    policy=dict(schema=ASSURED_SCHEMA,target_sha256=pin['digest'],profiles={'p':pin['profile']},authority=AUTHORITY,
        transfer=dict(allow_goal=False,allow_excerpts=False,allow_task_scope=False),
        roles={r:dict(profile='p',mode='manual',locked=True,reasoning=LEGACY,calls=1,full_intervention=False,rule='manual-pinned') for r in ROLES},
        guarantees=dict(schema='rea.role-guarantees/2',roles={'analyst':dict(scope=scope,requires=copy.deepcopy(REQUIRES if requirements is None else requirements),proofs=[])}))
    cfg=dict(workflow='rea.assurance-execution/3',role_policy=policy,role_models=models.identity,
        task_contract=contract.document,role_admissions={'analyst':aid},assurance_mode='experimental_decision_only')
    if mutate:mutate(cfg)
    store=EvidenceStore(root/'state.sqlite');reg=OperationRegistry();register_routing_operations(reg,receipt_version=2)
    try:
        c=RunCoordinator(Path(pin['target']),store,reg,Authority('phased-fixture',{'local':{'operations':[OP],'privileges':['user']}}),
            configuration=cfg,run_id=(root/'run-id').read_text() if resume else None,window_seconds=30,
            budgets=budgets or dict(model_calls=1,tokens=65536,attempts=1))
        (root/'run-id').write_text(c.run_id)
        try:
            c.once('sources',lambda:[c.master.record('operator','source_evidence_excerpt',dict(**f,target_sha256=pin['digest'])) for f in pin['source']])
            models.bind(c,prepare or (lambda *a:None),assured=assured)
        except BaseException:c.close();raise
    except BaseException:store.close();raise
    return store,c,models,messages,schema


def run(root,*,resume=False,mode='ok',requirements=None,real_bridge=False):
    store,c,models,messages,schema=opened(root,resume=resume,requirements=requirements,
        prepare=(lambda *a: (_ for _ in ()).throw(AssertionError('Replay attempted prepare'))) if resume else None)
    pin=json.loads((root/'experiment.json').read_text())
    try:
        with patch('rea_sdk_public_experiment.bridge_events',side_effect=AssertionError('No redispatch')) if resume else patch(
                'rea_sdk_public_experiment.bridge_events',side_effect=scripted(pin,mode)) if not real_bridge else patch.dict(os.environ,{}):
            try:response=models.complete(messages,schema);status='decision_accepted'
            except NegativeInference as exc:response=exc.response;status=response['outcome']['status']
            except RecoveryRequired:response=None;status='unknown'
        c.close(completed=status=='decision_accepted')
        return dict(status=status,response=response,snapshot=snapshot(store,c.journal,c.run_id),usage=usage_summary(c.journal,c.run_id))
    finally:c.close();store.close()


def phases(root):
    import sqlite3
    db=sqlite3.connect(root/'state.sqlite')
    try:return [json.loads(row[0])['state']['result'] for row in db.execute("SELECT payload FROM durable_checkpoints WHERE key LIKE '%/assurance/%' ORDER BY rowid")]
    finally:db.close()


class Tests(unittest.TestCase):
    def same_inference(self,a,b):
        if a['status']!='unknown':self.assertEqual(a,b);return
        # Existing recovery may reserve another wall-clock coordinator window;
        # no model/token/attempt reservation or evidence is added by that window.
        a=copy.deepcopy(a);b=copy.deepcopy(b)
        for x in (a,b):
            x['snapshot']['consumed'].pop('active_ms');x['usage']['reservations'].pop('active_ms')
            # Unknown -> approval_required reconciliation may change a task's
            # status/reason, while evidence, checkpoints and attempts stay fixed.
            x['snapshot']['tables']['durable_tasks'].pop('sha256')
        self.assertEqual(a,b)
    def trial(self,mode='ok'):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root);first=run(root,mode=mode)
            before=phases(root)
            for _ in range(2):self.same_inference(run(root,resume=True),first)
            self.assertEqual(phases(root),before)
            return first,before
    def test_three_phases_no_future_terminal_at_preflight(self):
        r,p=self.trial();self.assertEqual(r['status'],'decision_accepted')
        self.assertEqual([x['phase'] for x in p],['pre_dispatch','handoff','post_terminal'])
        self.assertIn('structured_decision',p[0]['pending']);self.assertIsNone(p[0]['historical_review'])
        self.assertEqual(p[1]['status'],'durably_prepared_before_ack');self.assertTrue(p[2]['requirements_satisfied'])
        self.assertLess(p[0]['validated_at_ns'],p[1]['validated_at_ns']);self.assertLess(p[1]['validated_at_ns'],p[2]['validated_at_ns'])
        self.assertEqual(p[2]['report']['guarantees']['hard_reasoning_cap'],'not_verified')
        self.assertEqual(p[2]['report']['layers']['enforcement'],'not_verified');self.assertTrue(p[2]['report']['production_blocked'])
        self.assertEqual(r['snapshot']['consumed']['model_calls'],1);self.assertEqual(r['usage']['verified_terminal_count'],1)
    def test_json_rejection_is_negative_with_actual_usage(self):
        r,p=self.trial('fenced');self.assertEqual(r['status'],'terminal_rejected');self.assertFalse(p[-1]['requirements_satisfied'])
        self.assertIn('structured_decision',p[-1]['missing']);self.assertEqual(r['usage']['actual_usage']['total_tokens'],20)
    def test_admission_rejects_wrong_arguments(self):self.assertEqual(self.trial('admission')[0]['status'],'terminal_rejected')
    def test_admission_rejects_foreign_citations(self):self.assertEqual(self.trial('refs')[0]['status'],'terminal_rejected')
    def test_admission_rejects_other_engine(self):self.assertEqual(self.trial('engine')[0]['status'],'terminal_rejected')
    def test_missing_message_is_known_negative(self):self.assertEqual(self.trial('nomessage')[0]['status'],'terminal_rejected')
    def test_not_sent_has_receipt_but_no_terminal(self):
        r,p=self.trial('not_sent');self.assertEqual(r['status'],'not_sent');self.assertIsNone(p[-1]['report']);self.assertEqual(r['usage']['verified_terminal_count'],0)
    def test_unknown_no_post_terminal_and_no_resend(self):
        r,p=self.trial('unknown');self.assertEqual(r['status'],'unknown');self.assertEqual([x['phase'] for x in p],['pre_dispatch','handoff'])
        self.assertEqual(len(r['usage']['unknown']),1)
    def test_wrong_instance_cannot_reuse_old_scope(self):self.assertEqual(self.trial('wrong_instance')[0]['status'],'unknown')
    def test_invalid_usage_remains_unknown(self):self.assertEqual(self.trial('missing_usage')[0]['status'],'unknown')
    def test_preflight_hard_cap_missing_blocks_provider(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root)
            with patch('rea_sdk_public_experiment.bridge_events') as b:r=run(root,requirements=['hard_reasoning_cap'])
            b.assert_not_called();self.assertEqual(r['status'],'not_sent')
            self.assertEqual(phases(root)[0]['status'],'rejected_before_provider')
    def test_missing_configuration_before_inference(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root)
            store,c,m,msg,s=opened(root,mutate=lambda cfg:cfg['role_admissions']['analyst'].pop('decision_schema_sha256'))
            try:
                with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises((ValueError,KeyError,RecoveryRequired)):m.complete(msg,s)
                b.assert_not_called();self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],0)
            finally:c.close();store.close()
    def test_schema_prompt_role_and_identity_mutations_refused(self):
        for part in ('schema','prompt','role','instance','config'):
            with self.subTest(part=part),tempfile.TemporaryDirectory() as d:
                root=Path(d);fixture(root);store,c,m,msg,s=opened(root)
                try:
                    if part=='schema':s['description']='changed'
                    elif part=='prompt':msg[0]['content']+='changed'
                    elif part=='role':msg[1]['content']=json.dumps(dict(role='critic'))
                    elif part=='instance':m.assignments['analyst'][1].sdk_pin['snapshot']['info']['instanceReference']='other'
                    else:m.assignments['analyst'][1].sdk_pin['snapshot']['load']['changed']=True
                    with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises((ValueError,RecoveryRequired)):m.complete(msg,s)
                    b.assert_not_called()
                finally:c.close();store.close()
    def test_production_and_missing_opt_in_blocked(self):
        for mode in ('production','no_opt_in','old_guarantees'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=Path(d);fixture(root)
                def mutate(cfg):
                    if mode=='production':cfg['assurance_mode']='production'
                    if mode=='old_guarantees':cfg['role_policy']['guarantees']['schema']='rea.role-guarantees/1'
                with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises((ValueError,RecoveryRequired)):
                    opened(root,mutate=mutate,assured=mode!='no_opt_in')
                b.assert_not_called()
    def test_native_policy_factory_and_gui_reject_v3(self):
        from rea_role_policy import make_roles,validate_policy
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root);store,c,m,_,_=opened(root)
            p=c.journal.run(c.run_id)['document']['configuration']['configuration']['role_policy']
            try:
                for f in (lambda:validate_policy(p),lambda:make_roles(p,c.master.digest)):
                    with self.assertRaises(ValueError):f()
            finally:c.close();store.close()
    def test_real_node_public_ack_requires_durable_phase(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root,fake=True);old=PublicSDKExperiment.emit
            def check(a,**e):
                old(a,**e)
                if e['phase']=='sdk_submission_committed':self.assertEqual(phases(root)[-1]['phase'],'handoff')
            with patch.object(PublicSDKExperiment,'emit',check):r=run(root,real_bridge=True)
            self.assertEqual(r['status'],'decision_accepted');self.assertEqual(len((root/'bridge-order.jsonl').read_text().splitlines()),1)
            for _ in range(2):self.assertEqual(run(root,resume=True),r)
    def test_failed_handoff_checkpoint_sends_no_ack(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root,fake=True)
            old=RunCoordinator.once
            def fail(c,key,callback,**kw):
                if key.endswith('/assurance/handoff'):raise RecoveryRequired('Scripted durable write failure')
                return old(c,key,callback,**kw)
            with patch.object(RunCoordinator,'once',fail):r=run(root,real_bridge=True)
            self.assertEqual(r['status'],'unknown');self.assertFalse((root/'invoked').exists());self.assertEqual(len(phases(root)),1)
    def test_handoff_mismatch_prevents_sdk_invocation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root,fake=True);old=PublicSDKExperiment.emit
            def corrupt(a,**e):
                if e['phase']=='sdk_submission_committed':e['submission_intent']['arguments']['options']['maxTokens']=7
                old(a,**e)
            with patch.object(PublicSDKExperiment,'emit',corrupt):r=run(root,real_bridge=True)
            self.assertEqual(r['status'],'unknown');self.assertFalse((root/'invoked').exists())
    def test_completed_request_replay_ignores_provider_catalogue(self):
        self.assertEqual(self.trial()[0]['snapshot']['state'],'completed')
    def test_resume_config_change_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root);run(root)
            with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises(RecoveryRequired):
                opened(root,resume=True,requirements=['structured_decision'])
            b.assert_not_called()
    def test_budget_exhaustion_never_reaches_provider(self):
        from rea_task_store import BudgetExhausted
        for budget in (dict(model_calls=0,tokens=65536,attempts=1),dict(model_calls=1,tokens=0,attempts=1)):
            with self.subTest(budget=budget),tempfile.TemporaryDirectory() as d:
                root=Path(d);fixture(root);store,c,m,msg,s=opened(root,budgets=budget)
                try:
                    with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises(BudgetExhausted):m.complete(msg,s)
                    b.assert_not_called();self.assertEqual(c.journal.run(c.run_id)['consumed']['model_calls'],0)
                finally:c.close();store.close()
    def test_historical_other_scope_not_future_generation_proof(self):
        from test_assurances import normal_source
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);selector,report,_,_=normal_source(root/'historical');fixture(root)
            def mutate(cfg):cfg['role_policy']['guarantees']['roles']['analyst']['proofs']=[dict(selector=selector,sha256=fingerprint(report))]
            store,c,m,msg,s=opened(root,mutate=mutate)
            try:
                with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises(NegativeInference) as e:m.complete(msg,s)
                b.assert_not_called();self.assertEqual(e.exception.response['outcome']['status'],'not_sent')
                self.assertEqual(phases(root)[0]['historical_review']['failures'],['ValueError: Assurance scope mismatch'])
            finally:c.close();store.close()
    def test_terminal_must_belong_to_current_request(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=fixture(root);old=PublicSDKExperiment.emit
            def corrupt(a,**event):
                if event['phase']=='terminal_verified':event['terminal_receipt']['request_sha256']='a'*64
                old(a,**event)
            with patch.object(PublicSDKExperiment,'emit',corrupt):r=run(root)
            self.assertEqual(r['status'],'unknown');self.assertEqual(r['usage']['verified_terminal_count'],0)
            self.assertEqual([x['phase'] for x in phases(root)],['pre_dispatch','handoff'])
    def test_scope_bound_but_conflicting_request_target_rejected(self):
        # Re-freezing a bad prompt is not enough: target/task semantics must agree.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root);store,c,m,msg,s=opened(root)
            try:
                body=json.loads(msg[1]['content']);body['target_sha256']='0'*64;msg[1]['content']=json.dumps(body)
                # Even a trusted caller cannot bypass the frozen scope pin.
                with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises(RecoveryRequired):m.complete(msg,s)
                b.assert_not_called()
            finally:c.close();store.close()
    def test_runtime_capability_and_authority_changes_not_inherited(self):
        for field in ('runtime','capability','authority','requirement'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                root=Path(d);fixture(root);run(root)
                pin=json.loads((root/'experiment.json').read_text())
                if field=='runtime':pin['server']['version']='changed'
                elif field=='capability':pin['profile']['capability_sha256']='f'*64
                if field in ('runtime','capability'):(root/'experiment.json').write_text(json.dumps(pin))
                def mutate(cfg):
                    if field=='authority':cfg['role_policy']['authority']={'mode':'expanded','full_intervention':True}
                    if field=='requirement':cfg['role_policy']['guarantees']['roles']['analyst']['requires'].append('hard_reasoning_cap')
                with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises((ValueError,RecoveryRequired)):opened(root,resume=True,mutate=mutate)
                b.assert_not_called()
    def crash(self,where):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);fixture(root,fake=True,mode='hang' if where=='inflight' else 'ok')
            child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),where],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                gate=root/('invoked' if where=='inflight' else 'kill-ready');end=time.monotonic()+20
                while not gate.exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Crash gate timed out')
                    time.sleep(.02)
                child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            a=run(root,resume=True);b=run(root,resume=True);self.same_inference(a,b)
            self.assertEqual(len((root/'bridge-order.jsonl').read_text().splitlines()),1)
            self.assertEqual(a['snapshot']['consumed']['model_calls'],1)
            self.assertEqual(a['status'],'unknown' if where=='inflight' else 'terminal_not_accepted' if where=='terminal' else 'decision_accepted')
    def test_sigkill_inflight_unknown_never_redispatches(self):self.crash('inflight')
    def test_sigkill_after_receipt_offline_phase_completion(self):self.crash('receipt')
    def test_sigkill_after_terminal_cannot_infer_acceptance(self):self.crash('terminal')
    def test_sigkill_after_outcome_restores_full_causal_chain(self):self.crash('outcome')


def worker(root,where):
    root=Path(root)
    if where=='inflight':run(root,real_bridge=True);return
    if where in ('terminal','outcome'):
        old=RunCoordinator.once
        def checkpoint(c,key,callback,**kw):
            result=old(c,key,callback,**kw)
            if key.endswith('/'+where):
                (root/'kill-ready').write_text('1')
                while True:time.sleep(.02)
            return result
        with patch.object(RunCoordinator,'once',checkpoint):run(root,real_bridge=True)
        return
    old=RunCoordinator.execute
    def kill_gate(c,*args,**kw):
        result=old(c,*args,**kw)
        (root/'kill-ready').write_text('1')
        while True:time.sleep(.02)
    with patch.object(RunCoordinator,'execute',kill_gate):run(root,real_bridge=True)

if __name__=='__main__':
    if len(sys.argv)>1:worker(sys.argv[2],sys.argv[3])
    else:unittest.main()
