"""Scripted Native v2 receipts; never a live model/API probe."""
import copy,json,sys,tempfile,time,subprocess,unittest,sqlite3
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_native_reasoning_experiment import NativeReasoningExperiment
from rea_inference_receipts import NegativeInference,OP
from rea_task_store import RecoveryRequired
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_operations import OperationRegistry,Authority
from rea_quality_routing import MeteredAdapter,register_routing_operations
from test_native_reasoning import result,stream,SERVER,SCHEMA,MESSAGES
from test_local_responses import Connection
from test_model_capabilities import profile


def raw(mode):
    r=result()
    if mode=='nomessage':r['output']=r['output'][:1]
    if mode=='badjson':r['output'][1]['content']='```json\n{"ok":true}\n```'
    if mode=='schema':r['output'][1]['content']='{"other":true}'
    if mode=='missing_usage':r.pop('stats')
    if mode=='bad_usage':r['stats']['reasoning_output_tokens']=99
    if mode=='instance':r['model_instance_id']='foreign'
    if mode=='no_terminal':return stream(terminal=False)
    return stream(r)


def trial(root,mode='nomessage',run=None,phase=None,admission_id='fixture-admission'):
    root=Path(root);(root/'target').write_bytes(b'owned fixture')
    s=EvidenceStore(root/'state.sqlite');reg=OperationRegistry();register_routing_operations(reg,receipt_version=2)
    a=NativeReasoningExperiment(profile(),SERVER,reasoning='on',receipt_version=2)
    c=RunCoordinator(root/'target',s,reg,Authority('fixture',{'local':{'operations':[OP],'privileges':['user']}}),run_id=run,
        configuration=dict(adapter=a.identity,mode=mode,admission=admission_id),window_seconds=30,budgets=dict(model_calls=1,tokens=65536))
    (root/'run-id').write_text(c.run_id)
    def hold():
        (root/'ready').write_text('ready')
        while True:time.sleep(.02)
    class Observed(Connection):
        def request(self,*args):
            with (root/'posts').open('a') as f:f.write('POST\n')
            return super().request(*args)
        def getresponse(self):
            if phase=='inflight':hold()
            return super().getresponse()
    connection=Observed(raw(mode),fail='response' if mode=='unknown' else 'connect' if mode=='not_sent' else None)
    once=c.once
    def wrapped_once(key,callback,**kw):
        name=key.rsplit('/',1)[-1]
        if phase=='rollback_'+name:
            def broken():callback();raise RuntimeError('Injected atomic rollback')
            return once(key,broken,**kw)
        out=once(key,callback,**kw)
        if phase==name:hold()
        return out
    c.once=wrapped_once
    finish=c.journal.finish
    def wrapped_finish(*args,**kw):
        out=finish(*args,**kw)
        if phase=='receipt':hold()
        return out
    c.journal.finish=wrapped_finish
    append=s.append
    def wrapped_append(*args,**kw):
        out=append(*args,**kw)
        if phase=='rollback_finish' and args[3]=='operation_receipt':raise RuntimeError('Injected receipt transaction rollback')
        return out
    s.append=wrapped_append
    m=MeteredAdapter(a,c,dict(id='critic',provider='lmstudio',cost_per_call_micros=0),c.run_id+'/v2',{},lambda *args:None)
    def admit(value):
        if mode=='admission':raise ValueError('scope/evidence/engine denied')
        if mode=='contract':
            from rea_task_contract import ContractViolation
            raise ContractViolation('task_contract_function_arguments_mismatch',True)
    status=None;ready_before=None
    try:
        with patch('rea_native_reasoning_experiment.http.client.HTTPConnection',return_value=connection):
            ready_before=m.has_response(MESSAGES,SCHEMA,admission_identity=dict(id=admission_id))
            response=m.complete(MESSAGES,SCHEMA,admission=admit,admission_identity=dict(id=admission_id))
        status=dict(kind='accepted',value=response['value'])
    except Exception as exc:status=dict(kind=type(exc).__name__,outcome=getattr(exc,'response',{}).get('outcome'),error=str(exc))
    finally:
        c.close(completed=True)
    journal=c.journal;rows=s.read(c.run_id,journal.run(c.run_id)['target'])
    from rea_inference_receipts import usage_summary
    out=dict(run=c.run_id,status=status,state=journal.run(c.run_id)['state'],ready_before=ready_before,consumed=journal.run(c.run_id)['consumed'],usage_summary=usage_summary(journal,c.run_id),
        tasks=journal.tasks(c.run_id),evidence=rows,posts=len(connection.posts))
    s.close();return out


class Tests(unittest.TestCase):
    def case(self,mode):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);first=trial(root,mode)
            for _ in range(2):
                again=trial(root,mode,first['run']);self.assertEqual(again['posts'],0)
                self.assertEqual(again['evidence'],first['evidence'])
                self.assertEqual(again['consumed'],first['consumed'])
                self.assertEqual(again['status'],first['status'])
            return first
    def test_no_message_terminal_usage_negative_receipt_two_replays(self):
        r=self.case('nomessage');self.assertEqual(r['state'],'failed')
        o=r['status']['outcome'];self.assertFalse(o['decision_accepted']);self.assertFalse(o['ok'])
        self.assertEqual(o['terminal']['usage']['total_tokens'],18)
        self.assertEqual(o['terminal']['usage']['output_tokens'],8)
    def test_fenced_json_negative_no_repair(self):self.assertEqual(self.case('badjson')['state'],'failed')
    def test_schema_rejection_negative_receipt(self):self.assertEqual(self.case('schema')['state'],'failed')
    def test_admission_rejection_retains_provider_usage_not_success(self):self.assertEqual(self.case('admission')['state'],'failed')
    def test_direct_contract_rejection_is_known_negative(self):self.assertEqual(self.case('contract')['state'],'failed')
    def test_has_response_finds_negative_receipt_without_treating_it_as_success(self):
        with tempfile.TemporaryDirectory() as t:
            first=trial(Path(t));self.assertFalse(first['ready_before'])
            second=trial(Path(t),run=first['run']);self.assertTrue(second['ready_before'])
            self.assertEqual(second['status']['kind'],'NegativeInference');self.assertEqual(second['posts'],0)
    def test_actual_usage_is_deduplicated_separate_from_reservation(self):
        r=self.case('nomessage');summary=r['usage_summary']
        self.assertEqual(summary['verified_terminal_count'],1)
        self.assertEqual(summary['actual_usage'],dict(input_tokens=10,output_tokens=8,total_tokens=18,reasoning_tokens=5))
        self.assertEqual(summary['reservations']['tokens'],20480)
        self.assertEqual(summary['unknown'],[])
    def test_accepted_receipt_completed_replay_unchanged(self):self.assertEqual(self.case('ok')['state'],'completed')
    def test_not_sent_separate_from_terminal_no_usage_invented(self):
        r=self.case('not_sent');self.assertEqual(r['posts'],0);self.assertEqual(r['status']['outcome']['status'],'not_sent')
        self.assertIsNone(r['status']['outcome']['terminal'])
    def test_unknown_inflight_no_resend_or_second_reservation(self):self.unknown('unknown')
    def test_missing_usage_no_verified_witness(self):self.unknown('missing_usage')
    def test_inconsistent_usage_no_verified_witness(self):self.unknown('bad_usage')
    def test_wrong_instance_is_not_a_known_negative_decision(self):self.unknown('instance')
    def test_missing_terminal_no_verified_witness(self):self.unknown('no_terminal')
    def unknown(self,mode):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);first=trial(root,mode)
            self.assertEqual(first['state'],'approval_required')
            self.assertFalse(any(e['kind']=='inference_terminal_v2' for e in first['evidence']))
            for _ in range(2):
                again=trial(root,mode,first['run']);self.assertEqual(again['posts'],0)
                self.assertEqual(again['consumed']['model_calls'],1);self.assertEqual(again['consumed']['tokens'],20480)
                self.assertFalse(any(e['kind']=='inference_outcome_v2' for e in again['evidence']))
    def test_terminal_witness_and_outcome_atomic_rollback(self):
        for name in ('terminal','outcome'):
            with tempfile.TemporaryDirectory() as t:
                first=trial(Path(t),'nomessage',phase='rollback_'+name)
                self.assertFalse(any(e['kind']=='inference_'+name+'_v2' for e in first['evidence']))
                db=sqlite3.connect(Path(t)/'state.sqlite')
                self.assertEqual(db.execute('SELECT count(*) FROM durable_checkpoints WHERE key LIKE ?',('%/'+name,)).fetchone()[0],0);db.close()
                again=trial(Path(t),'nomessage',first['run']);self.assertEqual(again['posts'],0)
                self.assertEqual(again['state'],'failed' if name=='outcome' else 'approval_required')
    def test_operation_receipt_transaction_rollback_recovers_outcome(self):
        with tempfile.TemporaryDirectory() as t:
            first=trial(Path(t),phase='rollback_finish')
            self.assertFalse(any(e['kind']=='operation_receipt' for e in first['evidence']))
            second=trial(Path(t),run=first['run']);self.assertEqual(second['posts'],0);self.assertEqual(second['state'],'failed')
            third=trial(Path(t),run=first['run']);self.assertEqual(second['evidence'],third['evidence'])
    def test_identity_version_and_legacy_registration_unchanged(self):
        a=NativeReasoningExperiment(profile(),SERVER,reasoning='on');self.assertNotIn('receipt_schema',a.identity)
        r=OperationRegistry();register_routing_operations(r);self.assertNotIn(OP,r.operations)
        self.assertEqual(a.identity['schema'],'rea.native-reasoning-experiment/1')
    def test_invalid_admission_identity_refused_before_http(self):
        # Configuration changes are rejected at coordinator acquisition, before a model call.
        with tempfile.TemporaryDirectory() as t:
            first=trial(Path(t))
            with self.assertRaises(RecoveryRequired):trial(Path(t),run=first['run'],admission_id='changed')
    def crash(self,phase,mode='nomessage'):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),phase,mode],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+15
                while not (root/'ready').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Fixture gate timeout')
                    time.sleep(.02)
                child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            run=(root/'run-id').read_text();second=trial(root,mode,run)
            self.assertEqual((root/'posts').read_text().splitlines(),['POST']);self.assertEqual(second['posts'],0)
            self.assertEqual(second['consumed']['model_calls'],1)
            if phase=='inflight':self.assertEqual(second['state'],'approval_required')
            elif phase=='terminal':self.assertEqual(second['status']['outcome']['status'],'terminal_not_accepted')
            else:self.assertEqual(second['state'],'completed' if mode=='ok' else 'failed')
            third=trial(root,mode,run);self.assertEqual(second['evidence'],third['evidence'])
            self.assertEqual((root/'posts').read_text().splitlines(),['POST'])
    def test_sigkill_inflight_is_unknown_no_retry(self):self.crash('inflight')
    def test_sigkill_terminal_saved_before_decision_never_promotes_success(self):self.crash('terminal',mode='ok')
    def test_sigkill_negative_outcome_saved_before_operation_receipt(self):self.crash('outcome')
    def test_sigkill_accepted_outcome_saved_before_operation_receipt(self):self.crash('outcome','ok')
    def test_sigkill_negative_receipt_durable(self):self.crash('receipt')
    def test_sigkill_positive_receipt_durable(self):self.crash('receipt','ok')

if __name__=='__main__':
    if len(sys.argv)>1:trial(Path(sys.argv[2]),mode=sys.argv[4],phase=sys.argv[3])
    else:unittest.main()
