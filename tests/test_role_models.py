"""Fixed-role adapters on existing coordinator, all model/HTTP responses scripted."""
import copy,json,tempfile,unittest,sys
from pathlib import Path
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_role_models import RoleModels
from rea_task_store import RecoveryRequired,BudgetExhausted
from rea_model_adapter import object_schema
from rea_durable_analysis import registry_for,local_authority
from rea_quality_routing import register_routing_operations
from rea_run_coordinator import RunCoordinator
from rea_orchestrator import EvidenceStore


class Fake:
    context=16384;output_tokens=1024;request_timeout=10;max_calls=14
    def __init__(self,name):self.model=name;self.calls=0;self.error=None
    @property
    def identity(self):return dict(provider='fixture',model=self.model)
    def complete(self,*args,**kwargs):
        self.calls+=1
        if self.error:raise self.error
        return dict(value={'ok':True},model=self.model,transport=self.identity,usage={})


class RoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        (self.root/'target').write_bytes(b'owned benign bytes');self.local=Fake('local');self.cloud=Fake('cloud')
        self.roles=RoleModels({'planner':('local',self.local),'critic':('local',self.local),
            'analyst':('cloud',self.cloud),'analyst-review':('cloud',self.cloud)},dict(local=12,cloud=2))
        self.store=EvidenceStore(self.root/'state.sqlite');self.addCleanup(self.store.close)
        reg=registry_for(model=self.roles);register_routing_operations(reg)
        self.c=RunCoordinator(self.root/'target',self.store,reg,local_authority(reg),configuration=dict(role_models=self.roles.identity),budgets=dict(model_calls=14,tokens=1000000),window_seconds=30)
        self.addCleanup(self.c.close);self.roles.bind(self.c,lambda *a:None)
        self.schema=object_schema({'ok':{'type':'boolean'}})
    def messages(self,role,n=0):return [dict(role='system',content='trusted'),dict(role='user',content=json.dumps(dict(role=role,n=n)))]
    def test_exact_assignment_and_shared_group_budget(self):
        for role in ('planner','critic','analyst','analyst-review'):self.roles.complete(self.messages(role),self.schema)
        self.assertEqual((self.local.calls,self.cloud.calls),(2,2))
        with self.assertRaises(BudgetExhausted):self.roles.complete(self.messages('analyst',2),self.schema)
        self.assertEqual(self.cloud.calls,2)
    def test_completed_replay_uses_receipt_without_new_reservation_or_model(self):
        for _ in range(3):self.roles.complete(self.messages('analyst'),self.schema)
        self.assertEqual(self.cloud.calls,1)
        self.assertEqual(self.c.journal.db.execute("SELECT count(*) FROM durable_checkpoints WHERE key LIKE 'role-model-admission/%'").fetchone()[0],1)
    def test_unknown_outcome_cannot_switch_or_reissue(self):
        self.cloud.error=TimeoutError('unknown dispatch outcome')
        for _ in range(2):
            with self.assertRaises(RecoveryRequired):self.roles.complete(self.messages('analyst'),self.schema)
        self.assertEqual(self.cloud.calls,1);self.assertEqual(self.local.calls,0)
    def test_unknown_role_and_changed_identity_are_rejected(self):
        with self.assertRaises(RecoveryRequired):self.roles.complete(self.messages('other'),self.schema)
        self.cloud.model='changed'
        with self.assertRaises(RecoveryRequired):self.roles.complete(self.messages('analyst'),self.schema)
    def test_group_limit_is_atomic_across_distinct_local_roles(self):
        for n in range(12):self.roles.complete(self.messages('planner' if n%2 else 'critic',n),self.schema)
        with self.assertRaises(BudgetExhausted):self.roles.complete(self.messages('critic',20),self.schema)
        self.assertEqual(self.local.calls,12)
    def test_ordered_review_requires_run_pin(self):
        from rea_llm_orchestration import LlmAnalysis
        with self.assertRaises(RecoveryRequired):LlmAnalysis(self.c.master,self.roles,None,'fixture',ordered_review=True)

    def test_ordered_loop_critic_cites_cloud_review_and_independent_verdict(self):
        import shutil,subprocess
        from rea_llm_orchestration import LlmAnalysis
        from rea_task_contract import TaskContract
        from test_claim_validation import SOURCE,claim
        if not shutil.which('cc'):self.skipTest('Compiler missing')
        (self.root/'sample.c').write_text(SOURCE);target=self.root/'sample.elf'
        subprocess.run(['cc','-O0','-no-pie','-o',str(target),str(self.root/'sample.c')],check=True,capture_output=True)
        seen=[]
        class Scripted(Fake):
            def complete(a,messages,schema,**kw):
                a.calls+=1;body=json.loads(messages[-1]['content']);role=body['role'];seen.append((role,body))
                refs=body.get('decision_constraints',{}).get('required_evidence_refs') or [body['evidence'][-1]['id']]
                value=dict(rationale='Fixture only',evidence_refs=refs,hypotheses=[],actions=[],assessment='sufficient',claims=[])
                if role in ('planner','analyst'):value['actions']=[dict(operation='ghidra_decompile',procedure='transform')]
                else:value['claims']=[claim('transform',4,19,refs)]
                return dict(value=value,model=a.model,transport=a.identity,usage={})
        class Tools:
            ida=None;sandbox=None
            def execute(a,ctx,action):return dict(engine='ghidra',observation='Scripted engine, not live Ghidra')
        import hashlib
        contract=TaskContract.create(hashlib.sha256(target.read_bytes()).hexdigest(),[dict(procedure='transform',arguments=[4])],'ghidra')
        local=Scripted('local');cloud=Scripted('cloud');roles=RoleModels(dict(planner=('local',local),analyst=('cloud',cloud),
            **{'analyst-review':('cloud',cloud),'critic':('local',local)}),dict(local=12,cloud=2))
        tools=Tools();store=EvidenceStore(self.root/'ordered.sqlite');reg=registry_for(tools,roles);register_routing_operations(reg)
        c=RunCoordinator(target,store,reg,local_authority(reg),configuration=dict(role_models=roles.identity,task_contract=contract.document,
            review_order='analysis_before_critic'),budgets=dict(model_calls=14,tokens=1048576),window_seconds=30)
        try:
            roles.bind(c,lambda *a:None)
            result=LlmAnalysis(c.master,roles,tools,'Evaluate transform(4)',rounds=1,ordered_review=True).run()
            rows=store.read(c.run_id,c.master.digest)
            review=next(e for e in rows if e['kind']=='agent_decision' and e['agent']=='analyst-review')
            critic=next(e for e in rows if e['kind']=='agent_decision' and e['agent']=='critic')
            verdict=next(e for e in rows if e['kind']=='claim_verdict' and e['payload']['source_decision']==review['id'])
            self.assertLess(review['id'],verdict['id']);self.assertLess(verdict['id'],critic['id'])
            self.assertTrue({review['id'],verdict['id']}<=set(critic['payload']['decision']['evidence_refs']))
            self.assertEqual(verdict['payload']['status'],'verified');self.assertEqual(verdict['payload']['observed_return'],19)
            self.assertEqual((cloud.calls,local.calls),(2,2));self.assertFalse(result['goal_verified'])
        finally:c.close();store.close()

if __name__=='__main__':unittest.main()
