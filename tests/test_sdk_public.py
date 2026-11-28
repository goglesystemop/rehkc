"""Public SDK mock, real local bridge/ACK/SIGKILL. Never contacts a model."""
import copy,json,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path[:0]=[str(Path(__file__).resolve().parents[1]/'app')]
from rea_sdk_public_experiment import PublicSDKExperiment,BOUNDARY
from rea_sdk_reasoning_experiment import artifact_hash
from rea_task_store import RecoveryRequired
from rea_inference import InferenceUnresolved
from sdk_combined_live import run_case
from test_sdk_reasoning import fixture,packets
from native_phase4_live import role_schema


def setup(root,mode='experimental_decision_only'):
    pin=fixture(root);pin.update(sdk_boundary=BOUNDARY,public_bridge_sha256=artifact_hash(Path(__file__).resolve().parents[1]/'app/rea_sdk_public_bridge.cjs'),
        public_policy=dict(schema='rea.sdk-public-policy/1',mode=mode))
    (root/'experiment.json').write_text(json.dumps(pin));return pin


def events_for(pin,payload,mode='ok'):
    old=packets(pin,'fenced' if mode=='fenced' else 'schema' if mode=='schema' else 'admission' if mode=='admission' else 'refs' if mode=='refs' else 'engine' if mode=='engine' else 'nomessage' if mode=='nomessage' else 'cutoff' if mode=='cutoff' else 'ok')
    a=PublicSDKExperiment(pin);sub=a.submission(payload)
    events=[dict(type='ready',boundary=BOUNDARY,sdk=pin['sdk_inventory']['sdk'],snapshot=pin['sdk_inventory']['snapshot']),
        dict(type='submission',boundary=BOUNDARY,submission=sub),dict(type='invocation_started',boundary=BOUNDARY,request_sha256=payload['request_sha256'])]
    events.extend(dict(type='fragment',fragment={k:e['fragment'][k] for k in ('content','tokensCount','reasoningType')}) for e in old if e['type']=='fragment')
    t=copy.deepcopy(old[-1]);t.pop('loadConfig');t.pop('predictionConfig');t.pop('dispatches');t.update(boundary=BOUNDARY,request_sha256=payload['request_sha256'],
        snapshot_after=pin['sdk_inventory']['snapshot'],server_configuration=dict(status='not_verified'),budget_enforcement=dict(status='not_verified'))
    if mode=='not_sent':return [dict(type='error',boundary=BOUNDARY,invocation_started=False,message='pre-invocation fixture failure')]
    if mode=='unknown':return events[:3]
    if mode=='missing_usage':t['stats'].pop('predictedTokensCount')
    if mode=='bad_usage':t['stats']['totalTokensCount']=1
    if mode=='wrong_instance':t['modelInfo']['instanceReference']='foreign'
    if mode=='after_config':t['snapshot_after']=copy.deepcopy(t['snapshot_after']);t['snapshot_after']['load']={'changed':True}
    if mode=='server_forgery':t['server_configuration']['status']='verified'
    if mode=='budget_forgery':t['budget_enforcement']['status']='verified'
    if mode=='transcript':t['content']='foreign'
    if mode=='submitted_options':events[1]['submission']['arguments']['options']['maxTokens']=1024
    if mode=='old_protocol':events[1]=old[1]
    if mode=='boundary':events[0]['boundary']='other'
    if mode=='duplicate':events.insert(3,copy.deepcopy(events[2]))
    events.append(t)
    if mode=='post_terminal':events.append(events[-2])
    return events


def scripted(pin,mode='ok'):
    def generate(payload,*args,**kwargs):
        assert kwargs=={'public':True}
        yield from events_for(pin,payload,mode)
    return generate


def install_fake_sdk(root,pin,mode='ok',gate=False):
    """Trusted local module fixture; private/deprecated property reads throw."""
    sdk=root/'fake-sdk';(sdk/'dist').mkdir(parents=True)
    package=sdk/'package.json';package.write_text(json.dumps(dict(version='2.0.0')))
    entry=sdk/'dist/index.cjs';pin['sdk_entry']=str(entry)
    # Generate expected public result from the same full schema fixture.
    old=packets(pin,'fenced' if mode=='fenced' else 'ok');terminal=old[-1];fragment=[e['fragment'] for e in old if e['type']=='fragment']
    config=dict(root=str(root),snapshot=pin['sdk_inventory']['snapshot'],terminal=terminal,fragments=fragment,mode=mode,gate=gate)
    code="""'use strict';const fs=require('node:fs');const path=require('node:path');const cfg=CONFIG;
const file=n=>path.join(cfg.root,n);const record=x=>fs.appendFileSync(file('bridge-order.jsonl'),JSON.stringify(x)+'\\n');
const model={modelKey:cfg.snapshot.info.modelKey,
 getModelInfo:async()=>cfg.snapshot.info,getLoadConfig:async()=>cfg.snapshot.load,getBasePredictionConfig:async()=>cfg.snapshot.prediction,
 respond(messages,opts){
  if(cfg.gate&&!fs.existsSync(file('ledger-ready')))throw Error('SDK invoked before durable ledger commit');
  const {signal,...options}=opts;record({phase:'respond',messages,options});fs.writeFileSync(file('invoked'),'1');
  if(cfg.mode==='hang') {const p=new Promise(()=>{});p[Symbol.asyncIterator]=async function*(){await new Promise(()=>{});};return p;}
  const t=cfg.terminal;const result={content:t.content,reasoningContent:t.reasoningContent,nonReasoningContent:t.nonReasoningContent,
   stats:t.stats,modelInfo:t.modelInfo,roundIndex:0};
  for(const k of ['loadConfig','predictionConfig'])Object.defineProperty(result,k,{get(){throw Error('Deprecated result access '+k)}});
  const p=Promise.resolve(result);p[Symbol.asyncIterator]=async function*(){for(const raw of cfg.fragments){
   const f={content:raw.content,tokensCount:raw.tokensCount,reasoningType:raw.reasoningType};
   Object.defineProperty(f,'isStructural',{get(){throw Error('WIP fragment access')}});yield f;}};return p;
 }};
for(const k of ['port','specifier','internalKVConfigStack'])Object.defineProperty(model,k,{get(){throw Error('Private model access '+k)}});
exports.LMStudioClient=class{constructor(){this.llm={listLoaded:async()=>[model]};}};
""".replace('CONFIG',json.dumps(config))
    entry.write_text(code);pin['sdk_inventory']['sdk'].update(entry_sha256=artifact_hash(entry),package_sha256=artifact_hash(package))
    (root/'experiment.json').write_text(json.dumps(pin));return pin


class Tests(unittest.TestCase):
    def trial(self,mode='ok'):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=setup(root)
            with patch('rea_sdk_public_experiment.bridge_events',side_effect=scripted(pin,mode)),patch('rea_sdk_reasoning_experiment.bridge_events',side_effect=AssertionError('No legacy bridge')):
                first=run_case(root)
            for _ in range(2):
                with patch('rea_sdk_public_experiment.bridge_events',side_effect=AssertionError('Offline only')):again=run_case(root,True)
                self.assertEqual(first,again)
            return first
    def test_positive_receipt_replay_and_unverified_configuration(self):
        r=self.trial();self.assertTrue(r['decision_accepted']);p=r['response']['provenance']['terminal_receipt']['provenance']
        self.assertEqual(p['requested_configuration'],p['supplied_configuration']);self.assertEqual(p['server_configuration']['status'],'not_verified')
        self.assertEqual(p['budget_enforcement']['status'],'not_verified');self.assertEqual(p['production_admission'],'blocked')
        top=r['response']['provenance']
        self.assertEqual(top['supplied_configuration'],p['supplied_configuration'])
        self.assertEqual(top['supplied_status'],'public_result_returned')
        self.assertEqual(top['server_configuration']['status'],'not_verified')
    def test_default_policy_blocks_before_invocation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);setup(root,'require_verified_server_config')
            with patch('rea_sdk_public_experiment.bridge_events') as b:r=run_case(root)
            b.assert_not_called();self.assertEqual(r['status'],'not_sent');self.assertFalse(r['decision_accepted'])
    def test_negative_json_receipt_no_retry(self):self.assertEqual(self.trial('fenced')['status'],'terminal_rejected')
    def test_negative_schema_receipt(self):self.assertEqual(self.trial('schema')['status'],'terminal_rejected')
    def test_negative_admission_receipt(self):self.assertEqual(self.trial('admission')['status'],'terminal_rejected')
    def test_negative_citation_receipt(self):self.assertEqual(self.trial('refs')['status'],'terminal_rejected')
    def test_negative_required_engine_receipt(self):self.assertEqual(self.trial('engine')['status'],'terminal_rejected')
    def test_no_final_json_known_negative(self):self.assertEqual(self.trial('nomessage')['status'],'terminal_rejected')
    def test_cut_generation_known_negative_with_usage(self):self.assertEqual(self.trial('cutoff')['status'],'terminal_rejected')
    def test_usage_estimate_not_promoted_or_double_counted(self):
        r=self.trial();u=r['usage'];self.assertEqual(u['actual_usage']['total_tokens'],20);self.assertIsNone(u['actual_usage']['reasoning_tokens'])
        self.assertEqual(u['measurements'][0]['measurement']['reasoning']['value'],4);self.assertEqual(r['snapshot']['consumed']['model_calls'],1)
    def test_missing_usage_unknown(self):self.assertEqual(self.trial('missing_usage')['status'],'unknown')
    def test_inconsistent_usage_unknown(self):self.assertEqual(self.trial('bad_usage')['status'],'unknown')
    def test_missing_terminal_unknown(self):self.assertEqual(self.trial('unknown')['status'],'unknown')
    def test_changed_instance_unknown(self):self.assertEqual(self.trial('wrong_instance')['status'],'unknown')
    def test_changed_observed_model_config_unknown(self):self.assertEqual(self.trial('after_config')['status'],'unknown')
    def test_server_attestation_cannot_be_invented(self):self.assertEqual(self.trial('server_forgery')['status'],'unknown')
    def test_budget_enforcement_cannot_be_invented(self):self.assertEqual(self.trial('budget_forgery')['status'],'unknown')
    def test_changed_submitted_options_refused(self):self.assertEqual(self.trial('submitted_options')['status'],'unknown')
    def test_old_internal_event_cannot_be_relabelled_public(self):self.assertEqual(self.trial('old_protocol')['status'],'unknown')
    def test_boundary_protocol_mismatch_unknown(self):self.assertEqual(self.trial('boundary')['status'],'unknown')
    def test_duplicate_invocation_unknown_no_resend(self):self.assertEqual(self.trial('duplicate')['status'],'unknown')
    def test_event_after_terminal_unknown(self):self.assertEqual(self.trial('post_terminal')['status'],'unknown')
    def test_transcript_mismatch_unknown(self):self.assertEqual(self.trial('transcript')['status'],'unknown')
    def test_proven_pre_invocation_not_sent(self):self.assertEqual(self.trial('not_sent')['status'],'not_sent')
    def test_immutable_policy_and_identity_separate_from_legacy(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=setup(root);a=PublicSDKExperiment(pin)
            self.assertNotEqual(a.identity['schema'],'rea.sdk-reasoning-experiment/1');self.assertEqual(a.identity['transport'],'lmstudio.sdk2.public.respond')
            with patch('rea_sdk_public_experiment.bridge_events',side_effect=scripted(pin)):run_case(root)
            pin['public_policy']['mode']='require_verified_server_config';(root/'experiment.json').write_text(json.dumps(pin))
            with self.assertRaises(RecoveryRequired):run_case(root,True)
    def test_real_bridge_fake_public_sdk_commits_ledger_before_respond(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=install_fake_sdk(root,setup(root),gate=True)
            old=PublicSDKExperiment.emit
            def observe(a,**event):
                old(a,**event)
                if event['phase']=='sdk_submission_committed':
                    import sqlite3
                    db=sqlite3.connect('file:'+str(root/'state.sqlite')+'?mode=ro',uri=True)
                    rows=db.execute("SELECT payload FROM evidence WHERE kind='model_provider_event'").fetchall()
                    document=json.loads(db.execute('SELECT document FROM durable_runs').fetchone()[0])
                    spec=json.loads(db.execute('SELECT spec FROM durable_tasks').fetchone()[0]);db.close()
                    self.assertTrue(any(json.loads(x[0]).get('phase')=='sdk_submission_committed' for x in rows))
                    self.assertEqual(document['configuration']['configuration']['adapter'],a.identity)
                    from rea_operations import fingerprint
                    self.assertEqual(spec['invocation']['parameters']['model_identity'],fingerprint(a.identity))
                    (root/'ledger-ready').write_text('1')
            with patch.object(PublicSDKExperiment,'emit',observe):r=run_case(root)
            self.assertTrue(r['decision_accepted']);self.assertEqual((root/'invoked').read_text(),'1')
            record=json.loads((root/'bridge-order.jsonl').read_text());payload=json.loads((root/'request.json').read_text())
            self.assertEqual(record['options'],payload['options']);self.assertEqual(record['messages'],payload['messages'])
            for _ in range(2):
                with patch('rea_sdk_public_experiment.bridge_events',side_effect=AssertionError('Offline replay')):self.assertEqual(run_case(root,True),r)
            self.assertEqual(len((root/'bridge-order.jsonl').read_text().splitlines()),1)
    def test_real_bridge_missing_ack_never_invokes_sdk(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=install_fake_sdk(root,setup(root));a=PublicSDKExperiment(pin)
            payload=a.serialize([dict(role='system',content='p'),dict(role='user',content='e')],role_schema())
            p=subprocess.run(['node',str(Path(__file__).resolve().parents[1]/'app/rea_sdk_public_bridge.cjs')],
                input=json.dumps(payload)+'\n',text=True,capture_output=True,timeout=10,check=True)
            events=[json.loads(l) for l in p.stdout.splitlines()];self.assertEqual(events[-1]['type'],'error');self.assertFalse(events[-1]['invocation_started'])
            self.assertFalse((root/'invoked').exists())
    def test_real_bridge_failed_ledger_observer_sends_no_ack(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=install_fake_sdk(root,setup(root))
            old=PublicSDKExperiment.emit
            def fail(a,**event):
                if event['phase']=='sdk_submission_committed':raise RecoveryRequired('Simulated ledger commit failure')
                old(a,**event)
            with patch.object(PublicSDKExperiment,'emit',fail):r=run_case(root)
            self.assertEqual(r['status'],'unknown');self.assertFalse((root/'invoked').exists())
    def test_real_bridge_wrong_sdk_version_not_sent(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=install_fake_sdk(root,setup(root));pkg=Path(pin['sdk_entry']).parent.parent/'package.json';pkg.write_text('{"version":"1.5.0"}')
            pin['sdk_inventory']['sdk']['package_sha256']=artifact_hash(pkg);(root/'experiment.json').write_text(json.dumps(pin))
            r=run_case(root);self.assertEqual(r['status'],'not_sent');self.assertFalse((root/'invoked').exists())
    def test_normal_factory_does_not_select_sdk_path(self):
        from rea_quality_routing import make_adapter
        with tempfile.TemporaryDirectory() as d:
            pin=setup(Path(d));a=make_adapter(pin['profile'],{})
            self.assertNotIsInstance(a,PublicSDKExperiment);self.assertEqual(a.identity['transport'],'/v1/chat/completions')
    def test_direct_adapter_without_durable_observer_cannot_invoke(self):
        from rea_inference import InferenceNotSent
        with tempfile.TemporaryDirectory() as d:
            a=PublicSDKExperiment(setup(Path(d)))
            with patch('rea_sdk_public_experiment.bridge_events') as b,self.assertRaises(InferenceNotSent):
                a.complete([dict(role='system',content='policy'),dict(role='user',content='evidence')],role_schema())
            b.assert_not_called();self.assertEqual(a.calls,0)
    def test_second_fresh_call_and_model_options_mutation_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=setup(root)
            with patch('rea_sdk_public_experiment.bridge_events',side_effect=scripted(pin)):run_case(root)
            with self.assertRaises(FileExistsError):run_case(root)
            pin['reasoning_budget']=128;pin['limits']['reasoningBudget']=128;(root/'experiment.json').write_text(json.dumps(pin))
            with self.assertRaises(RecoveryRequired):run_case(root,True)
    def test_public_sigkill_terminal_witness_is_not_promoted_to_success(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);setup(root)
            child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),'terminal'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                end=time.monotonic()+20
                while not (root/'ready').exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Terminal witness gate timeout')
                    time.sleep(.02)
                child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            from rea_orchestrator import EvidenceStore
            from rea_task_store import TaskStore
            from rea_inference_receipts import recover,usage_summary
            from rea_operations import Invocation
            from types import SimpleNamespace
            store=EvidenceStore(root/'state.sqlite');j=TaskStore(store);run=(root/'run-id').read_text()
            key,row=next(iter(j.tasks(run).items()));result=recover(SimpleNamespace(store=store,run_id=run),Invocation('routing.inference.v2',row['spec']['invocation']['parameters']),row)
            self.assertEqual(result['result']['status'],'terminal_not_accepted');self.assertFalse(result['result']['decision_accepted'])
            self.assertIsNone(usage_summary(j,run)['actual_usage']['reasoning_tokens']);store.close()
    def crash(self,phase):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pin=setup(root)
            if phase=='inflight':install_fake_sdk(root,pin,mode='hang')
            child=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),phase],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                gate=root/('invoked' if phase=='inflight' else 'ready');end=time.monotonic()+20
                while not gate.exists():
                    if child.poll() is not None:self.fail(child.communicate()[1].decode())
                    if time.monotonic()>end:self.fail('Public fixture gate timeout')
                    time.sleep(.02)
                child.kill();child.wait(timeout=5)
            finally:
                if child.poll() is None:child.kill();child.wait()
                child.stdout.close();child.stderr.close()
            with patch('rea_sdk_public_experiment.bridge_events',side_effect=AssertionError('No resend')):
                a=run_case(root,True);b=run_case(root,True)
            self.assertEqual(a,b);self.assertEqual(a['snapshot']['consumed']['model_calls'],1)
            if phase=='inflight':self.assertEqual(a['status'],'unknown')
            else:self.assertEqual(a['status'],'decision_accepted')
    def test_sigkill_public_mock_inflight_unknown_no_retry(self):self.crash('inflight')
    def test_sigkill_saved_public_receipt_two_offline_replays(self):self.crash('receipt')
    def test_public_sources_have_no_private_or_deprecated_access(self):
        bridge=(Path(__file__).resolve().parents[1]/'app/rea_sdk_public_bridge.cjs').read_text()
        for forbidden in ('.port','.createChannel','.specifier','.internalKVConfigStack','.predictionConfig','.loadConfig','.isStructural','.act(','.model('):
            self.assertNotIn(forbidden,bridge)


def worker(root,phase):
    root=Path(root);pin=json.loads((root/'experiment.json').read_text())
    if phase=='inflight':run_case(root);return
    from rea_run_coordinator import RunCoordinator
    old=RunCoordinator.close
    once=RunCoordinator.once
    def saved(c,key,callback,*args,**kwargs):
        result=once(c,key,callback,*args,**kwargs)
        if phase=='terminal' and key.endswith('/terminal'):
            (root/'ready').write_text('1')
            while True:time.sleep(.02)
        return result
    def close(c,*args,**kwargs):
        result=old(c,*args,**kwargs)
        if kwargs.get('completed'):
            (root/'ready').write_text('1')
            while True:time.sleep(.02)
        return result
    with patch('rea_sdk_public_experiment.bridge_events',side_effect=scripted(pin)),patch.object(RunCoordinator,'close',close),patch.object(RunCoordinator,'once',saved):run_case(root)

if __name__=='__main__':
    if len(sys.argv)>1:worker(sys.argv[2],sys.argv[3])
    else:unittest.main()
