"""Scripted OAuth SSE, real SQLite, owned quote ELF and offline replay."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_multistage import ABI, INPUTS, PROCS, Tools, contract, expected
from multistage_live import FLAGS
from test_direct_oauth import Connection
from rea_claims import adjudication_policy, call_identity
from rea_cloud_adapter import CloudConsent
from rea_cloud_reference import (CONTEXT, CONTRACT, EFFORT, GOAL, INPUT, MODEL, RESERVATION,
                                 TARGET, TOKEN_BUDGET, certificate, configure, packet)
from rea_completed_replay import read_completed
from rea_context import CAPACITY_CERTIFICATE_V2, capacity_policy, encoded_view_bytes
from rea_inference_receipts import OP, usage_summary
from rea_llm_orchestration import LlmAnalysis
from rea_multistage import CAPACITY_PROMPT_ANALYST_ARITHMETIC, PHASES, capacity_prompt_pin
from rea_narrative import attribution_pin
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired


CONSENT = CloudConsent(TARGET, True, True, True)


def case_for(root):
    target = root/'quote-sysv.elf'
    if not target.exists():
        source = root/'quote.c'
        shutil.copyfile(Path(__file__).parent/'fixtures'/'quote_benchmark.c',source)
        subprocess.run(['gcc', *FLAGS, '-o', str(target), str(source)],check=True,capture_output=True)
    task = contract(target)
    if task.digest != CONTRACT or task.document['target_sha256'] != TARGET:
        raise AssertionError('Compiler output is not the pinned quote fixture: '+task.document['target_sha256'])
    return target, dict(digest=TARGET, goal=GOAL, task_contract=task.document,
        context=CONTEXT, output=RESERVATION, context_policy=capacity_policy(),
        capacity_certificate_schema=CAPACITY_CERTIFICATE_V2, evidence_id_limit=1024,
        multistage_prompt=capacity_prompt_pin(CAPACITY_PROMPT_ANALYST_ARITHMETIC),
        numeric_attribution=attribution_pin(), numerical_adjudication=adjudication_policy(),
        claim_validator=call_identity(PROCS))


def stream(role, body, mode):
    refs = body['decision_constraints']['required_evidence_refs']
    handoff = body['phase_handoff']
    analyt = [row['evidence_ref'] for row in handoff['analytical_evidence']]
    decision = dict(rationale='Scripted finite acceptance', hypotheses=[], assessment='sufficient',
                    evidence_refs=refs, actions=[])
    if role=='planner':
        decision['actions'] = [dict(operation='ghidra_decompile', procedure=name) for name in PROCS]
    if role=='analyst':
        decision['claims'] = [dict(kind='function_return', abi=ABI, procedure='quote_total', arguments=[x],
                            expected_return=expected(x), evidence_refs=analyt) for x in INPUTS]
    if mode=='missing_handoff' and role=='analyst':
        decision['evidence_refs'] = analyt
    if mode=='unauthorized' and role=='planner':
        decision['actions'][0]['operation'] = 'radare_decompile'
    if mode=='badjson' and role=='planner':
        arguments = '{"a":1,"a":2}'
    else:
        arguments = json.dumps(decision)
    ident = 'resp_scripted_' + role
    model = 'unexpected_model' if mode=='badmodel' else MODEL
    output = dict(type='function_call', namespace='rea_tools', name='submit_decision',
                  call_id='call_scripted_'+role, status='completed', arguments=arguments)
    usage = dict(input_tokens=250, output_tokens=120, total_tokens=370,
                 output_tokens_details=dict(reasoning_tokens=50))
    if mode=='overbudget':
        usage.update(output_tokens=4097,total_tokens=4347)
    if mode=='missing_usage':
        usage.pop('total_tokens')
    events = [dict(type='response.created',response=dict(id=ident,model=model))]
    if mode!='unknown':
        events.append(dict(type='response.completed',response=dict(id=ident,model=model,status='completed',
            reasoning=dict(effort='low' if mode=='bad_effort' else EFFORT),usage=usage,output=[output])))
    return ''.join('data: '+json.dumps(event)+'\n\n' for event in events).encode()


class ScriptedConnection(Connection):
    def __init__(self, root, role, mode):
        super().__init__(fail='connect' if mode=='not_sent' else None)
        self.root, self.role, self.mode = root, role, mode

    def request(self, method, path, encoded, headers):
        assert method=='POST' and path=='/v1/responses'
        assert headers['Authorization']=='Bearer SCRIPTED_NO_AUTHORIZATION'
        payload = json.loads(encoded)
        body = json.loads(payload['input'][0]['content'])
        assert body['role']==self.role and payload['reasoning']=={'effort':'high'}
        assert [t['name'] for t in payload['tools'][0]['tools']]==['submit_decision']
        assert payload['store'] is False and 'max_output_tokens' not in payload
        assert 'oracle' not in body and 'prior_model_output' not in body
        if self.role in ('planner','analyst'):
            assert not any(card['kind']=='binary_function_observation' for card in body['evidence'])
        with (self.root/'scripted-posts.jsonl').open('a') as log:
            log.write(json.dumps(dict(role=self.role, bytes=len(encoded), sha256=hashlib.sha256(encoded).hexdigest()))+'\n')
        if self.mode == 'inflight' and self.role == 'analyst':
            wait_for_kill(self.root)
        if self.mode=='quota':
            self.status=429
            self.raw=b'{"error":{"code":"rate_limit_exceeded"}}'
        else:
            self.raw=stream(self.role,body,self.mode)


def wait_for_kill(root):
    (root/'ready-to-kill').write_text('ready')
    while True:
        time.sleep(.025)


def offline_setup(root, mode):
    target, case = case_for(root)
    tools = Tools()
    tools.root = root
    tools.native_identity = {'mode':'scripted', 'fixture':'handoff-ghidra'}
    tools.codes = json.loads((Path(__file__).parent/'fixtures'/'handoff-ghidra.json').read_text())['pseudocode']
    if mode=='analytic_overflow':
        tools.codes['quote_total'] += '🙂' * 100
    connections = {role: lambda role=role: ScriptedConnection(root, role, mode) for role in PHASES}
    return target, tools, configure(tools, case, CONSENT, connections)


def run(root, mode='ok', resume=None):
    target, tools, (models, registry, authority, cfg) = offline_setup(root, mode)
    store = EvidenceStore(root/'state.sqlite')
    c = RunCoordinator(target,store,registry,authority,run_id=resume,configuration=cfg,
        window_seconds=120, wall_seconds=7200, budgets=dict(model_calls=4,tokens=TOKEN_BUDGET,
                                                              active_ms=3600000,attempts=64))
    (root/'run-id').write_text(c.run_id)
    if mode=='saved_outcome':
        original_once = c.once
        def pause_after_outcome(key, callback, **kwargs):
            result = original_once(key,callback,**kwargs)
            if key.startswith('inference-v2/') and key.endswith('/outcome'):
                if result['binding']['profile']=='analyst':
                    wait_for_kill(root)
            return result
        c.once = pause_after_outcome
    try:
        models.bind(c,lambda *args:None)
        with patch('rea_chatgpt.http.client.HTTPSConnection',side_effect=AssertionError('Real OAuth connection')), \
             patch('rea_chatgpt.ChatGPTStore',side_effect=AssertionError('Real OAuth account')):
            result=LlmAnalysis(c.master,models,tools,GOAL).run()
        c.close(completed=bool(result.get('workflow_completed')))
        journal=c.journal; record=journal.run(c.run_id)
        frozen = {}
        for role in PHASES:
            cp = journal.load_checkpoint(c.run_id,'decision-response/decision/'+role+'/0/input')
            if cp:
                manifest=cp['result']['context_manifest']
                frozen[role]=dict(local_bytes=manifest['used_input_bytes'],wire=manifest['cloud_wire'],
                                  manifest_sha256=cp['result']['context_manifest_sha256'])
        receipts={}
        tasks=journal.tasks(c.run_id)
        for name, row in tasks.items():
            inv=row['spec']['invocation']
            if inv['operation']==OP and row['state']=='completed':
                receipts[inv['parameters']['profile']]=journal.receipt(c.run_id,name)
        counts = {op:sum(t['spec']['invocation']['operation']==op and t['attempts']>0 for t in tasks.values())
                  for op in ('analysis.ghidra_decompile','core.claim_decode','core.binary_observe',OP)}
        return dict(result=result,state=record['state'],configuration=record['document']['configuration'],
                    consumed=record['consumed'],frozen=frozen,receipts=receipts,counts=counts,
                    usage=usage_summary(journal,c.run_id))
    finally:
        c.close()
        store.close()


def posts(root):
    path=root/'scripted-posts.jsonl'
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


class CloudReferenceTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)

    def test_preflight_registry_consent_and_source_before_run(self):
        target,tools,(models,reg,authority,cfg)=offline_setup(self.root,'ok')
        self.assertEqual(set(models.assignments),set(PHASES))
        self.assertEqual(models.max_calls,4)
        self.assertEqual(cfg['capacity_case']['digest'],TARGET)
        self.assertIn(OP,reg.manifest)
        self.assertFalse((self.root/'state.sqlite').exists())
        self.assertEqual([p['upper_input_bytes'] for p in cfg['cloud_reference']['phases']],
                         [11387,14447,14401,14824])
        self.assertEqual(cfg['cloud_reference']['policy']['audit_limit'],900)
        self.assertEqual(cfg['cloud_reference']['policy']['safety_bytes'],512)
        self.assertEqual(INPUT,14848)
        self.assertEqual(set(authority.grants['local']['operations']),
                         {OP,'agent.decision','analysis.ghidra_decompile','core.claim_decode',
                          'core.binary_observe','core.claim_verify'})
        connections={role:lambda:None for role in PHASES}
        with self.assertRaises(RecoveryRequired):
            configure(tools,cfg['capacity_case'],CloudConsent(TARGET,True,False,True),connections)
        with self.assertRaises(RecoveryRequired):
            certificate(dict(cfg['capacity_case'],digest='f'*64))
        with self.assertRaises(RecoveryRequired):
            certificate(dict(cfg['capacity_case'],evidence_id_limit=999))

    def test_wire_card_cost_uses_exact_outer_escape_and_array_framing(self):
        from rea_model_adapter import object_schema
        schema=object_schema({'quoted':{'type':'string','maxLength':7}})
        card=dict(id=1024,kind='tool_result',data_excerpt={'observation':'Türkçe 🙂 "a" \\ \n'},truncated=False)
        body=dict(context_serialization='compact-json/1',evidence=[])
        empty,_=packet('fixture',body,schema)
        two,_=packet('fixture',dict(body,evidence=[card,card]),schema)
        self.assertEqual(len(two)-len(empty),2*encoded_view_bytes(card)+1)

    def test_full_workflow_and_two_separate_offline_replays(self):
        out=run(self.root)
        self.assertTrue(out['result'].get('workflow_completed'),out['result'].get('reason'))
        self.assertEqual(out['state'],'completed')
        self.assertTrue(out['result']['finite_task_contract']['satisfied'])
        self.assertFalse(out['result']['goal_verified'])
        self.assertEqual(out['result']['status'],'partial')
        self.assertEqual(out['counts'],dict(zip(('analysis.ghidra_decompile','core.claim_decode',
                                                'core.binary_observe',OP),(6,6,3,4))))
        self.assertEqual([p['role'] for p in posts(self.root)],list(PHASES))
        self.assertEqual(out['consumed']['model_calls'],4)
        self.assertEqual(out['consumed']['tokens'],TOKEN_BUDGET)
        self.assertEqual(out['usage']['actual_usage'],
                         dict(input_tokens=1000,output_tokens=480,total_tokens=1480,reasoning_tokens=200))
        self.assertEqual(out['usage']['verified_terminal_count'],4)
        for receipt in out['receipts'].values():
            self.assertTrue(receipt['ok'])
            self.assertEqual(receipt['acceptance_scope'],'caller_admission')
        for row in posts(self.root):
            wire=out['frozen'][row['role']]['wire']
            self.assertEqual((row['sha256'],row['bytes']),(wire['wire_sha256'],wire['wire_bytes']))
        before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.iterdir() if p.is_file()}
        (self.root/'replay-configuration.json').write_text(json.dumps(out['configuration']))
        args=[sys.executable,'-B',__file__,'--replay',str(self.root),before['state.sqlite']]
        replays=[]
        for _ in range(2):
            replay=json.loads(subprocess.check_output(args,timeout=30))
            self.assertEqual(replay['database_sha256'],before['state.sqlite'])
            self.assertEqual(replay['snapshot']['consumed'],out['consumed'])
            replays.append(replay)
        self.assertEqual(replays[0],replays[1])
        self.assertEqual({n:hashlib.sha256((self.root/n).read_bytes()).hexdigest() for n in before},before)
        self.assertEqual(len(posts(self.root)),4)

    def test_bad_decision_or_usage_ceiling_is_a_negative_receipt(self):
        for mode in ('badjson','unauthorized','bad_effort','overbudget','missing_handoff'):
            with self.subTest(mode=mode):
                root=self.root/mode;root.mkdir();out=run(root,mode)
                self.assertFalse(out['result'].get('workflow_completed'))
                role='analyst' if mode=='missing_handoff' else 'planner'
                receipt=out['receipts'][role]
                self.assertEqual(receipt['status'],'terminal_rejected')
                self.assertFalse(receipt['decision_accepted'])
                self.assertEqual(len(posts(root)),2 if mode=='missing_handoff' else 1)
                self.assertEqual(out['counts']['core.binary_observe'],0)
                if mode!='missing_handoff':self.assertEqual(out['counts']['analysis.ghidra_decompile'],0)
                if mode=='missing_handoff':self.assertIn('missing_required_causal_refs',receipt['error'])

    def test_exact_analytic_overflow_blocks_next_role_before_reservation(self):
        out=run(self.root,'analytic_overflow')
        self.assertFalse(out['result'].get('workflow_completed'))
        self.assertEqual([p['role'] for p in posts(self.root)],['planner'])
        self.assertEqual(out['consumed']['model_calls'],1)
        self.assertEqual(out['counts']['core.binary_observe'],0)

    def test_unsent_is_distinct_from_unknown(self):
        for mode in ('not_sent','unknown','missing_usage','badmodel','quota'):
            with self.subTest(mode=mode):
                root=self.root/mode;root.mkdir();out=run(root,mode)
                self.assertFalse(out['result'].get('workflow_completed'))
                if mode=='not_sent':
                    self.assertFalse(posts(root))
                    self.assertEqual(out['receipts']['planner']['status'],'not_sent')
                    self.assertEqual(len(out['usage']['not_sent']),1)
                elif mode=='quota':
                    self.assertEqual(len(posts(root)),1)
                    self.assertEqual(out['receipts']['planner']['status'],'provider_rejected')
                    self.assertEqual(len(out['usage']['provider_rejected']),1)
                    self.assertFalse(out['usage']['unknown'])
                else:
                    self.assertEqual(len(posts(root)),1)
                    self.assertEqual(len(out['usage']['unknown']),1)

    def test_sigkill_inflight_and_after_durable_outcome(self):
        for mode in ('inflight','saved_outcome'):
            with self.subTest(mode=mode):
                root=self.root/mode;root.mkdir()
                proc=subprocess.Popen([sys.executable,'-B',__file__,'--worker',str(root),mode],
                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                try:
                    deadline=time.monotonic()+40
                    while not (root/'ready-to-kill').is_file():
                        if proc.poll() is not None or time.monotonic()>deadline:
                            self.fail('Scripted worker did not reach checkpoint: '+str(proc.poll()))
                        time.sleep(.025)
                    proc.kill()
                finally:
                    if proc.poll() is None:proc.kill()
                    _,errors=proc.communicate(timeout=10)
                self.assertEqual(proc.returncode,-9,errors.decode())
                before=posts(root); self.assertEqual([p['role'] for p in before],['planner','analyst'])
                out=run(root,'ok',(root/'run-id').read_text())
                self.assertEqual(posts(root)[:2],before)
                self.assertEqual(len((root/'native.log').read_text().splitlines()),6)
                if mode=='inflight':
                    self.assertFalse(out['result'].get('workflow_completed'))
                    self.assertEqual(posts(root),before)
                    self.assertEqual(out['consumed']['model_calls'],2)
                    self.assertEqual(len(out['usage']['unknown']),1)
                else:
                    self.assertTrue(out['result'].get('workflow_completed'),out['result'].get('reason'))
                    self.assertEqual([p['role'] for p in posts(root)],list(PHASES))
                    self.assertEqual(out['consumed']['tokens'],TOKEN_BUDGET)


if __name__=='__main__':
    if sys.argv[1:2]==['--replay']:
        root=Path(sys.argv[2])
        def forbid_network(event,args):
            if event.startswith('socket.') or event=='subprocess.Popen':
                raise AssertionError('Replay must be offline')
        sys.addaudithook(forbid_network)
        args=dict(target_sha256=TARGET,configuration=json.loads((root/'replay-configuration.json').read_text()),
                  database_sha256=sys.argv[3])
        print(json.dumps(read_completed(root/'state.sqlite',(root/'run-id').read_text(),**args)))
    elif sys.argv[1:2]==['--worker']:
        run(Path(sys.argv[2]),sys.argv[3])
    else:
        unittest.main()
