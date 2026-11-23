"""Modelsiz scoped capability admission on real existing SQLite primitives."""
import copy,json,hashlib,sys,tempfile,unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_model_capabilities import read_assurance,assess_guarantees,validate_assurance_scope
from rea_role_policy import admit_guarantees,admit_pinned_guarantees,validate_policy,validate_assured_policy,make_roles,ASSURED_SCHEMA
from rea_operations import fingerprint,OperationRegistry,Authority,Invocation
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_quality_routing import register_routing_operations,MeteredAdapter
from rea_inference_receipts import OP
from rea_model_adapter import LocalModelAdapter
from rea_task_store import RecoveryRequired
from rea_task_contract import TaskContract
from test_model_capabilities import policy
from test_native_roles import value
from native_phase4_live import role_schema,accept


def normal_source(root,provider_flags=False):
    root.mkdir();target=root/'target';target.write_bytes(b'Owned fixture, never executed')
    digest=hashlib.sha256(target.read_bytes()).hexdigest();schema=role_schema();messages=[dict(role='system',content='fixture'),dict(role='user',content='owned evidence')]
    contract=TaskContract.create(digest,[dict(procedure='transform',arguments=[4])],'ghidra');refs=[1,2]
    aid=dict(role='analyst',task_contract_sha256=contract.digest,required_refs=refs,allowed_actions=None,decision_schema_sha256=fingerprint(schema))
    class Scripted(LocalModelAdapter):
        # Unit-test double only; this is not a production inference adapter.
        def __init__(self):super().__init__('lmstudio','http://127.0.0.1:1234','instance-a');self.callback=None
        @property
        def identity(self):return dict(super().identity,receipt_schema='rea.inference-outcome/2')
        @contextmanager
        def observing(self,callback):
            self.callback=callback
            try:yield
            finally:self.callback=None
        def _complete(self,messages,schema,**kwargs):
            self.calls+=1
            terminal=dict(schema='rea.inference-outcome/2',model=self.model,usage=dict(input_tokens=5,output_tokens=2,total_tokens=7,output_tokens_details=dict(reasoning_tokens=0)),
                provenance=dict(server_configuration=dict(status='verified' if provider_flags else 'not_verified'),budget_enforcement=dict(status='verified' if provider_flags else 'not_verified')))
            self.callback(dict(phase='terminal_verified',terminal_receipt=terminal))
            return dict(value=value(),model=self.model,transport=self.identity,usage=terminal['usage'],provenance=dict(terminal_receipt=terminal),elapsed=0)
    a=Scripted();cfg=dict(adapter=a.identity,task_contract=contract.document,admission_identity=aid,
        schema_sha256=fingerprint(schema),messages_sha256=fingerprint(messages),authoritative_schema=schema,
        assurance_environment=dict(instance='specific-fixture-generation',sdk=None,runtime=dict(version='fixture-1',artifacts={'engine':'e'*64})))
    store=EvidenceStore(root/'state.sqlite');reg=OperationRegistry();register_routing_operations(reg,receipt_version=2)
    c=RunCoordinator(target,store,reg,Authority('fixture',{'local':{'operations':[OP],'privileges':['user']}}),configuration=cfg,window_seconds=30,budgets=dict(model_calls=1,tokens=65536))
    for i in refs:c.master.record('operator','source_evidence_excerpt',dict(fixture=i))
    meter=MeteredAdapter(a,c,dict(id='analyst',provider='lmstudio',cost_per_call_micros=0),c.run_id+'/fixture',{},lambda *args:None)
    meter.complete(messages,schema,admission=lambda v:accept(v,schema,refs,contract),admission_identity=aid)
    row=next(iter(c.journal.tasks(c.run_id).values()));selector=dict(state=str((root/'state.sqlite').resolve()),run=c.run_id,receipt=row['receipt'])
    c.close(completed=True);store.close();report=read_assurance(selector)
    return selector,report,contract,target


def sdk_source(root,mode='ok'):
    from test_sdk_public import setup,scripted
    from sdk_combined_live import run_case
    root.mkdir();pin=setup(root)
    engine=root/'engine.fixture';engine.write_bytes(b'Scripted runtime, not executable')
    pin['server']['artifacts']={str(engine.resolve()):hashlib.sha256(engine.read_bytes()).hexdigest()}
    (root/'experiment.json').write_text(json.dumps(pin))
    with patch('rea_sdk_public_experiment.bridge_events',side_effect=scripted(pin,mode)):result=run_case(root)
    selector=dict(state=str((root/'state.sqlite').resolve()),run=result['run_id'],receipt=8)
    # Fixture always has the same source/provider/witness ordering.
    selector['receipt']=max(e['id'] for e in EvidenceRows(root,selector['run']) if e['kind']=='operation_receipt') if mode!='unknown' else 999
    return selector,result


def EvidenceRows(root,run):
    import sqlite3
    d=sqlite3.connect('file:'+str(root/'state.sqlite')+'?mode=ro',uri=True)
    rows=[dict(id=i,kind=k) for i,k in d.execute('SELECT id,kind FROM evidence WHERE run=?',(run,))];d.close();return rows


def contract_for(selector,report,requires=None):
    return dict(scope=copy.deepcopy(report['scope']),requires=requires or ['structured_decision','durable_receipt','receipt_reuse'],
        proofs=[dict(selector=selector,sha256=fingerprint(report))])


def assured_policy(contract):
    p=policy();p.update(schema=ASSURED_SCHEMA,target_sha256=contract['scope']['target_sha256'],guarantees=dict(schema='rea.role-guarantees/1',roles=dict(analyst=contract)))
    return p


class Tests(unittest.TestCase):
    def test_sufficient_scoped_normal_receipt_admission(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');review=admit_guarantees(contract_for(s,r))
            self.assertTrue(review['matched']);self.assertFalse(review['production_blocked'])
    def test_unrequested_stronger_guarantee_is_not_required(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');review=admit_guarantees(contract_for(s,r,['structured_decision']))
            self.assertTrue(review['matched']);self.assertEqual(review['guarantees']['hard_reasoning_cap'],'not_verified')
    def test_required_independent_cap_is_denied(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source')
            with self.assertRaises(RecoveryRequired) as e:admit_guarantees(contract_for(s,r,['structured_decision','hard_reasoning_cap']))
            self.assertEqual(e.exception.assurance['missing'],['hard_reasoning_cap'])
    def test_provider_verified_flag_is_not_independent_enforcement(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source',provider_flags=True)
            self.assertEqual(r['guarantees']['thinking_enforcement'],'not_verified');self.assertEqual(r['guarantees']['hard_reasoning_cap'],'not_verified')
    def test_sdk_json_and_handoff_match_but_existing_production_block_remains(self):
        with tempfile.TemporaryDirectory() as d:
            s,result=sdk_source(Path(d)/'sdk');r=read_assurance(s);c=contract_for(s,r,['structured_decision','thinking_delivery','reasoning_budget_delivery','durable_receipt','receipt_reuse'])
            self.assertTrue(admit_guarantees(c,production=False)['matched'])
            with self.assertRaises(RecoveryRequired) as e:admit_guarantees(c)
            self.assertTrue(e.exception.assurance['matched']);self.assertTrue(e.exception.assurance['production_blocked'])
            self.assertEqual(r['guarantees']['hard_reasoning_cap'],'not_verified');self.assertEqual(r['layers']['enforcement'],'not_verified')
    def test_metadata_is_not_wire_or_enforcement(self):
        with tempfile.TemporaryDirectory() as d:
            s,result=sdk_source(Path(d)/'sdk');r=read_assurance(s)
            self.assertEqual(r['layers']['declared']['state'],'metadata_only');self.assertTrue(r['layers']['sdk_supplied'])
            self.assertTrue(all(r['layers']['local_validation'].values()));self.assertEqual(r['layers']['terminal'],'provider_observed')
    def test_negative_terminal_does_not_grant_validated_decision(self):
        with tempfile.TemporaryDirectory() as d:
            s,result=sdk_source(Path(d)/'sdk','fenced');r=read_assurance(s)
            self.assertEqual(result['status'],'terminal_rejected');self.assertEqual(r['guarantees']['structured_decision'],'not_verified')
            with self.assertRaises(RecoveryRequired):admit_guarantees(contract_for(s,r,['structured_decision']),production=False)
    def test_unknown_missing_receipt_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');s['receipt']=999
            c=contract_for(s,r);review=assess_guarantees(c['scope'],c['requires'],c['proofs']);self.assertFalse(review['matched']);self.assertTrue(review['failures'])
    def test_scope_changes_never_inherit_old_proof(self):
        with tempfile.TemporaryDirectory() as d:
            s,result=sdk_source(Path(d)/'sdk');r=read_assurance(s)
            for dim in ('model','transport','runtime','sdk','instance','quantization','config','target','contract','role'):
                c=contract_for(s,r,['structured_decision']);scope=c['scope']
                if dim in ('model','transport'):scope['model_identity'][dim]='changed'
                elif dim=='runtime':scope['environment']['runtime']['version']='new-runtime'
                elif dim=='sdk':scope['environment']['sdk']['version']='new-sdk'
                elif dim=='instance':scope['environment']['instance']='new-generation'
                elif dim=='quantization':scope['model_identity']['sdk']['snapshot']['info']['quantization']['name']='Q8'
                elif dim=='config':scope['configuration']['messages_sha256']='0'*64
                elif dim=='target':scope['target_sha256']='0'*64
                elif dim=='contract':scope['task_contract_sha256']='0'*64
                else:scope['role']='critic'
                with self.subTest(dim=dim):self.assertFalse(assess_guarantees(scope,c['requires'],c['proofs'])['matched'])
    def test_tampered_evidence_digest_denied(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';s,r,_,_=normal_source(root);c=contract_for(s,r)
            db=sqlite3.connect(root/'state.sqlite');db.execute("UPDATE evidence SET payload='{}' WHERE kind='inference_terminal_v2'");db.commit();db.close()
            self.assertFalse(assess_guarantees(c['scope'],c['requires'],c['proofs'])['matched'])
    def test_changed_snapshot_hash_denied(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');c=contract_for(s,r);c['proofs'][0]['sha256']='0'*64
            self.assertFalse(assess_guarantees(c['scope'],c['requires'],c['proofs'])['matched'])
    def test_malformed_selected_proof_is_not_ignored_beside_valid_proof(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');c=contract_for(s,r);c['proofs'].append(dict(selector=dict(s,receipt=999),sha256='0'*64))
            self.assertFalse(assess_guarantees(c['scope'],c['requires'],c['proofs'])['matched'])
    def test_unsupported_claim_and_duplicate_requirements_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source')
            for req in (['not-a-guarantee'],['durable_receipt','durable_receipt']):
                with self.assertRaises(ValueError):assess_guarantees(r['scope'],req,[dict(selector=s,sha256=fingerprint(r))])
            with self.assertRaises(ValueError):assess_guarantees(r['scope'],['hard_reasoning_cap'],[dict(guarantee='hard_reasoning_cap',status='verified')])
    def test_missing_environment_or_version_is_not_unknown_success(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');scope=copy.deepcopy(r['scope']);scope['environment']['runtime']={}
            with self.assertRaises(ValueError):validate_assurance_scope(scope)
    def test_readonly_and_no_http(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');p=Path(s['state']);before=hashlib.sha256(p.read_bytes()).hexdigest()
            with patch.object(LocalModelAdapter,'request',side_effect=AssertionError('No inference/catalogue')):
                for _ in range(3):self.assertEqual(read_assurance(s),r)
            self.assertEqual(before,hashlib.sha256(p.read_bytes()).hexdigest())
    def test_policy_v3_is_review_only_normal_routes_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            s,r,_,_=normal_source(Path(d)/'source');p=assured_policy(contract_for(s,r));self.assertEqual(validate_assured_policy(p),p)
            with self.assertRaises(ValueError):validate_policy(p)
            with patch.object(LocalModelAdapter,'request') as network,self.assertRaises(ValueError):make_roles(p,p['target_sha256'])
            network.assert_not_called()
            old=policy();roles,_=make_roles(old,old['target_sha256']);self.assertEqual(roles.expected('analyst').identity['transport'],'/v1/chat/completions')
    def test_sdk_proof_cannot_route_as_normal_profile(self):
        with tempfile.TemporaryDirectory() as d:
            s,_=sdk_source(Path(d)/'sdk');r=read_assurance(s);p=assured_policy(contract_for(s,r,['structured_decision']))
            with self.assertRaises(RecoveryRequired):validate_assured_policy(p)
    def test_current_task_contract_mismatch_rejected_and_completed_review_replays(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);s,r,contract,target=normal_source(root/'source');p=assured_policy(contract_for(s,r));reg=OperationRegistry();register_routing_operations(reg,receipt_version=2)
            auth=Authority('fixture',{'local':{'operations':[OP,'routing.seal'],'privileges':['user']}});store=EvidenceStore(root/'review.sqlite')
            cfg=dict(role_policy=p,task_contract=contract.document)
            c=RunCoordinator(target,store,reg,auth,configuration=cfg,window_seconds=30);run=c.run_id
            first=admit_pinned_guarantees(c,'analyst',r['scope'])
            # A checkpoint alone is not a completed workflow. Use the existing
            # harmless seal operation, without changing coordinator completion.
            c.execute('review-finish',Invocation('routing.seal',{}),handler=lambda ctx,params:dict(sealed=True))
            used=c.journal.run(run)['consumed'];rows=store.read(run,c.master.digest);c.close(completed=True);store.close()
            for _ in range(2):
                store=EvidenceStore(root/'review.sqlite');c=RunCoordinator(target,store,reg,auth,run_id=run,configuration=cfg,window_seconds=30)
                with patch('rea_model_capabilities.read_assurance',side_effect=AssertionError('Cached review has no new proof I/O')):self.assertEqual(admit_pinned_guarantees(c,'analyst',r['scope']),first)
                self.assertEqual(c.journal.run(run)['consumed'],used);self.assertEqual(store.read(run,c.master.digest),rows)
                changed=copy.deepcopy(r['scope']);changed['configuration']['messages_sha256']='0'*64
                with self.assertRaises(RecoveryRequired):admit_pinned_guarantees(c,'analyst',changed)
                c.close(completed=True);store.close()
            bad=dict(cfg,task_contract=TaskContract.create(r['scope']['target_sha256'],[dict(procedure='transform',arguments=[1])],'ghidra').document)
            store=EvidenceStore(root/'wrong.sqlite');c=RunCoordinator(target,store,reg,auth,configuration=bad,window_seconds=30)
            with self.assertRaises(RecoveryRequired):admit_pinned_guarantees(c,'analyst',r['scope'])
            c.close();store.close()

if __name__=='__main__':unittest.main()
