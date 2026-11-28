"""Acceptance driver boundary tests; NO provider/native calls."""
import hashlib,json,os,sys,tempfile,unittest
from unittest.mock import patch
from pathlib import Path
sys.path[:0]=[str(Path(__file__).parent),str(Path(__file__).resolve().parents[1]/'app')]
from dynamic_context_live import guard_post,validate_flags,run

class Tests(unittest.TestCase):
    def test_both_explicit_opt_ins_required(self):
        for x in ((False,False),(False,True),(True,False)):
            with self.subTest(flags=x),self.assertRaises(ValueError):validate_flags(*x)
        validate_flags(True,True)
    def test_only_one_responses_post_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);guard_post(root,'/v1/responses')
            (root/'http-posts.jsonl').write_text(json.dumps(dict(issued=True))+'\n')
            with self.assertRaises(RuntimeError):guard_post(root,'/v1/responses')
    def test_no_other_transport_or_cloud(self):
        with tempfile.TemporaryDirectory() as d:
            for path in ('/v1/chat/completions','/api/v1/chat','https://api.openai.com/v1/responses'):
                with self.subTest(path=path),self.assertRaises(RuntimeError):guard_post(Path(d),path)
    def test_real_coordinator_meter_checkpoint_and_two_replays_with_fixtures(self):
        from test_model_capabilities import profile,catalogue
        from rea_local_responses import LocalResponsesAdapter
        from rea_agent_tools import AgentTools
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{}):
            root=Path(d);target=root/'fixture.elf';target.write_bytes(b'INERT FIXTURE; not executed')
            raw=catalogue();raw['models'][0]['key']='gemma4-12b';raw['models'][0]['loaded_instances'][0]['id']='gemma4-12b'
            p=profile(raw)
            pin=dict(target=str(target),digest=hashlib.sha256(target.read_bytes()).hexdigest(),engine=__file__,
                ghidra=d,jdk=d,profile=p,server=dict(version='fixture',artifacts={}),goal='Inspect fixture',instruction='Interpret supplied evidence',
                limits=dict(ghidra=1,local=1,cloud=0,seconds=240,output=4096,retry=0,repair=0,fallback=0))
            (root/'case.json').write_text(json.dumps(pin))
            def model(a,messages,schema,**kw):
                body=json.loads(messages[-1]['content']);a.calls+=1
                return dict(value=dict(rationale='Fixture',actions=[],claims=[],hypotheses=[],assessment='insufficient',
                    evidence_refs=body['decision_constraints']['required_evidence_refs']),model=a.model,transport=a.identity,usage={},elapsed=0)
            with patch('rea_role_policy.local_catalog',return_value=[dict(profile=p)]),patch.object(AgentTools,'execute',return_value=dict(engine='ghidra',result='SCRIPTED fixture')) as native,patch.object(LocalResponsesAdapter,'_complete',model):
                first=run(root);self.assertEqual(first['status'],'decision_accepted');self.assertEqual(native.call_count,1)
                self.assertEqual(first['usage'],{});self.assertEqual(first['provider_provenance'],{})
            for _ in range(2):
                with patch('rea_role_policy.local_catalog',side_effect=AssertionError('No catalogue')),patch.object(LocalResponsesAdapter,'_complete',side_effect=AssertionError('No model')):
                    replay=run(root,True)
                self.assertEqual(replay['snapshot'],first['snapshot']);self.assertEqual(replay['decision'],first['decision'])

if __name__=='__main__':unittest.main()
