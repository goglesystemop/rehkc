"""Modelsiz checks for the selected LAB IDA terminal and recovery boundary."""
import hashlib
from contextlib import ExitStack
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from rea_lab_ida import LabIda, OP, inspect_profile, observe_windows_session, parse_profile, probe_profile, run_static, verify_forward
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_operations import Authority, Invocation, OperationRegistry
from rea_orchestrator import EvidenceStore
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired
from rea_task_contract import ContractViolation, TaskContract


class LabIdaTests(unittest.TestCase):
    def test_profile_cannot_retarget_or_import_instance(self):
        binding=dict(lab_id='a'*32,enrollment_sha256='b'*64)
        sha='e'*64
        conf=dict(schema='rea.lab-ida-profile/1',**binding,endpoint='http://127.0.0.1:18737/mcp',
            unit='ida.service',remote_port=8737,operations=[OP],
            targets={sha:dict(database=r'C:\isolated\test.i64',input_path=r'C:\original\test.exe',isolated_copy=True)})
        self.assertEqual(parse_profile(conf,binding),conf)
        for change in (dict(lab_id='c'*32),dict(operations=['lab.file.sha256']),
                       dict(targets={sha:dict(conf['targets'][sha],instance='old')})):
            with self.subTest(change=change),self.assertRaises(ValueError):
                parse_profile(dict(conf,**change),binding)
        with self.assertRaisesRegex(RecoveryRequired,'loopback'):
            verify_forward({'transport':{'mode':'endpoint'}},'http://192.0.2.1:18737/mcp','lab.service',8737)
        with patch('rea_lab_ida.verify_forward'),patch('rea_mcp_http.StreamableMcp') as mcp:
            mcp.return_value.initialize.side_effect=OSError('MCP offline')
            lab=SimpleNamespace(transport=SimpleNamespace(registry={}))
            with self.assertRaisesRegex(OSError,'offline'):probe_profile(lab,binding,conf)
            mcp.return_value.tool.assert_not_called()

    def test_wrong_embedded_path_or_sha_has_no_pseudocode_dispatch(self):
        sha='c'*64
        pin=r'C:\original\program.exe'
        ida=Mock(targets={sha:r'C:\temporary\program.i64'},input_paths={sha:pin})
        for result in (dict(path=r'C:\other\program.exe',sha256=sha),dict(path=pin,sha256='d'*64)):
            ida._tool.return_value={'result':result}
            with self.assertRaisesRegex(RecoveryRequired,'SHA256'):
                LabIda._verify_input(ida,sha,'expected',lambda:None)
        ida.query.assert_not_called()

    def test_scripted_four_role_handoff_with_existing_sidecar(self):
        import json
        with TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root=Path(tmp); target=root/'benign'; target.write_bytes(b'benign input')
            sha=hashlib.sha256(target.read_bytes()).hexdigest()
            machine='a'*32
            provider=Mock(allow_open=False,targets={sha:r'C:\approved.i64'},instances={sha:'expected'},input_paths={})
            provider.client.endpoint='http://127.0.0.1:18737/mcp'
            provider.query.return_value=dict(engine='ida',operation='ida_pseudocode',address='0x1234',
                database={'path':r'C:\approved.i64','instance_id':'expected'},provenance={'target_sha256':sha},
                validation={'instance_pin_matches':True}, limitations=[],result={'text':'return 1;'})
            lab=SimpleNamespace(engine='test',worker_identity={'worker_id':'b'*32,'machine_id':machine},close=Mock())
            with patch('rea_lab_ida.check_binding'),patch.object(LabIda,'_forward',return_value={}):
                tool=LabIda(root/'profile',{'lab_id':'c'*32,'worker':{'os':'Windows'}},lab,provider,'fixture.service',8737)
                model=LocalModelAdapter('lmstudio','http://127.0.0.1:1234','fixture',context=16384,output_tokens=768)
                registry=registry_for(tool,model)
                goal='Inspect the function at 0x1234'
                contract=TaskContract.create(sha,required_engine='ida').document
                cfg=dict(configuration_for(tool,model,goal,task_contract=contract),review_order='analysis_before_critic')
                store=EvidenceStore(root/'flow.sqlite')
                cleanup.callback(store.close)
                c=RunCoordinator(target,store,registry,local_authority(registry,machine),configuration=cfg)
                cleanup.callback(c.close)
                seen={}
                def decision(messages,schema,**kwargs):
                    body=json.loads(messages[-1]['content'])
                    role=body['role'];seen[role]=body
                    self.assertEqual(body['lab_context']['machine_id'],machine)
                    refs=[e['id'] for e in body['evidence']]
                    action=dict(operation='ida_pseudocode',procedure='0x1234')
                    return dict(value=dict(rationale='Scoped evidence',hypotheses=[],evidence_refs=refs,
                        actions=[action] if role in ('planner','analyst') else [],assessment='sufficient'),
                        model='fixture',usage={},transport={'provider':'scripted'})
                with patch.object(tool,'bind'),patch.object(model,'complete',side_effect=decision):
                    report=LlmAnalysis(c.master,model,tool,goal,ordered_review=True,rounds=1,task_contract=contract).run()
                self.assertEqual(report['status'],'partial',report.get('reason'))
                self.assertEqual(set(seen),{'planner','analyst','analyst-review','critic'},
                    [(r['kind'],r['payload']) for r in report['evidence'] if r['kind'] in ('model_failure','decision_rejection')])
                self.assertTrue(any(e['kind']=='tool_result' for e in seen['analyst-review']['evidence']))
                self.assertTrue(seen['critic']['decision_constraints']['required_evidence_refs'])
                provider.query.assert_called_once()
                self.assertFalse(report['goal_verified'])
                self.assertTrue(report['task_contract']['coverage']['satisfied'])

    def test_terminal_commit_and_no_redispatch(self):
        with TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root = Path(tmp)
            target = root/'benign'
            target.write_bytes(b'benign fixture')
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            store = EvidenceStore(root/'fixture.sqlite')
            cleanup.callback(store.close)
            machine = 'a'*32
            route = {'forward':'enrolled test route'}
            provider = Mock()
            provider.client.endpoint = 'http://127.0.0.1:18737/mcp'
            provider.targets = {sha:r'C:\approved.i64'}
            provider.instances = {sha:'expected'}
            provider.input_paths = {}
            provider.allow_open = False
            provider.dirty.exists.return_value = False
            provider.query.return_value = {'engine':'ida', 'limitations':[], 'result':{'text':'return 1;'}}
            worker = SimpleNamespace(worker_identity={'worker_id':'b'*32,'machine_id':machine},
                                     engine='lab-fixture',close=Mock())
            with patch('rea_lab_ida.check_binding'), patch.object(LabIda,'_forward',return_value=route):
                tool = LabIda(root/'profile.json',{'lab_id':'c'*32,'worker':{'os':'Windows'}},
                              worker,provider,'fixture.service',8737)
                registry = OperationRegistry()
                tool.register_durable_operations(registry)
                cleanup.callback(tool.close)
                auth = Authority('fixture',{machine:{'operations':[OP],'privileges':['user']}})
                inv = Invocation(OP,{'procedure':'example'},machine=machine)
                c = RunCoordinator(target,store,registry,auth)
                cleanup.callback(c.close)
                with patch.object(tool,'bind'):
                    def lose(ctx, params):
                        registry.operations[OP].handler(ctx,params)
                        raise RecoveryRequired('discard outcome')
                    with self.assertRaisesRegex(RecoveryRequired,'discard outcome'):
                        c.execute('read',inv,handler=lose)
                    self.assertFalse(c.journal.tasks(c.run_id)['read']['receipt'])
                    wrong = Invocation(OP,{'procedure':'example'},machine='d'*32)
                    with self.assertRaises(RecoveryRequired):
                        tool.recover(c.master,wrong,c.journal.tasks(c.run_id)['read'])
                    provider.instances[sha] = 'changed'
                    self.assertEqual(tool.recover(c.master,inv,c.journal.tasks(c.run_id)['read'])['state'],'wait')
                    provider.instances[sha] = 'expected'
                    result = c.execute('read',inv)
                    self.assertEqual(c.execute('read',inv),result)
                    self.assertEqual(provider.query.call_count,1)
                    self.assertEqual(len(store.read(c.run_id,sha,'static_provider_observation')),1)
                c.close(completed=True)

    def test_inspect_profile_distinguishes_all_five_states(self):
        from rea_ida import IdaProvider
        binding=dict(lab_id='a'*32,enrollment_sha256='b'*64)
        sha='e'*64
        conf=dict(schema='rea.lab-ida-profile/1',**binding,endpoint='http://127.0.0.1:18737/mcp',
            unit='ida.service',remote_port=8737,operations=[OP],
            targets={sha:dict(database=r'C:\isolated\test.i64',input_path=r'C:\original\test.exe',isolated_copy=True)})
        lab=SimpleNamespace(transport=SimpleNamespace(registry={'transport':{'mode':'endpoint'}}))
        route=dict(unit='ida.service',forward='127.0.0.1:18737:127.0.0.1:8737')
        # 1. Wrong LAB / profile mismatch -> identity_mismatch
        bad_lab=inspect_profile(lab,dict(binding,lab_id='f'*32),conf)
        self.assertEqual(bad_lab['state'],'identity_mismatch')
        # 2. Tunnel unverified -> tunnel_unverified
        with patch('rea_lab_ida.verify_forward',side_effect=RecoveryRequired('tunnel bad')):
            tun=inspect_profile(lab,binding,conf)
        self.assertEqual(tun['state'],'tunnel_unverified')
        # 3. MCP unreachable + observed closed Windows session via fixed observer
        with patch('rea_lab_ida.verify_forward',return_value=route), \
             patch('rea_mcp_http.StreamableMcp') as mcp, \
             patch('rea_lab_ida.observe_windows_session',return_value=dict(state='closed',observed=True,active=False)):
            mcp.return_value.initialize.side_effect=OSError('connection refused')
            off=inspect_profile(lab,binding,conf)
        self.assertEqual(off['state'],'mcp_unreachable')
        self.assertEqual(off['session']['state'],'closed')
        self.assertFalse(off['session']['active'])
        # 4. No open IDB -> no_open_idb and IdaProvider/execute_python never invoked
        with TemporaryDirectory() as tmp:
            leases=Path(tmp)/'leases'
            with patch('rea_lab_ida.verify_forward',return_value=route), \
                 patch('rea_mcp_http.StreamableMcp') as mcp, \
                 patch('rea_lab_ida.IdaProvider',side_effect=AssertionError('must not touch IdaProvider')) as prov_cls:
                m=mcp.return_value
                m.server={'name':'ida','version':'20261028.0.3'}
                m.call.return_value={'tools':[{'name':n} for n in ('execute_python','list_databases','reference','open_database')]}
                m.tool.return_value={'instances':[]}
                empty=inspect_profile(lab,binding,conf,lease_dir=leases)
                prov_cls.assert_not_called()
            self.assertEqual(empty['state'],'no_open_idb')
            self.assertEqual(empty['open_databases'],[])
            # 5. Active endpoint quarantine blocks leased check -> identity_unverified (never guessed ready)
            probe_ida=IdaProvider(conf['endpoint'],{sha:r'C:\isolated\test.i64'},leases,allow_open=False)
            probe_ida._mark_uncertain()
            with patch('rea_lab_ida.verify_forward',return_value=route), \
                 patch('rea_mcp_http.StreamableMcp') as mcp, \
                 patch('rea_ida.StreamableMcp') as ida_mcp:
                m=mcp.return_value
                m.server={'name':'ida','version':'20261028.0.3'}
                m.call.return_value={'tools':[{'name':n} for n in ('execute_python','list_databases','reference','open_database')]}
                m.tool.return_value={'instances':[{'instance_id':'inst1','path':r'C:\isolated\test.i64','status':'current'}]}
                ida_mcp.return_value.endpoint=conf['endpoint']
                ida_mcp.return_value.host='127.0.0.1';ida_mcp.return_value.port=18737;ida_mcp.return_value.timeout=8
                blocked=inspect_profile(lab,binding,conf,lease_dir=leases)
                ida_mcp.return_value.tool.assert_not_called()
            self.assertEqual(blocked['state'],'identity_unverified')
            self.assertTrue(blocked['targets'][sha]['verification_blocked'])
            probe_ida.dirty.unlink()
            # 6. Open IDB with mismatched embedded PE via leased IdaProvider -> identity_mismatch
            with patch('rea_lab_ida.verify_forward',return_value=route), \
                 patch('rea_mcp_http.StreamableMcp') as mcp, \
                 patch('rea_ida.StreamableMcp') as ida_mcp:
                m=mcp.return_value
                m.server={'name':'ida','version':'20261028.0.3'}
                m.call.return_value={'tools':[{'name':n} for n in ('execute_python','list_databases','reference','open_database')]}
                m.tool.return_value={'instances':[{'instance_id':'inst1','path':r'C:\isolated\test.i64','status':'current'}]}
                im=ida_mcp.return_value
                im.endpoint=conf['endpoint'];im.host='127.0.0.1';im.port=18737;im.timeout=8;im.generation=1
                im.call.return_value={'tools':[
                    {'name':'open_database','inputSchema':{'properties':{'path':{},'set_current':{}}}},
                    {'name':'execute_python','inputSchema':{'properties':{'code':{},'instance_id':{},'timeout':{}}}},
                    {'name':'list_databases','inputSchema':{'properties':{}}},
                    {'name':'reference','inputSchema':{'properties':{'query':{}}}},
                ]}
                im.tool.side_effect=[
                    'IDA Domain API reference 0.6.0',
                    {'instances':[{'instance_id':'inst1','path':r'C:\isolated\test.i64','status':'current'}]},
                    {'result':{'path':r'C:\wrong\other.exe','sha256':sha}},
                ]
                mismatch=inspect_profile(lab,binding,conf,lease_dir=leases)
            self.assertEqual(mismatch['state'],'identity_mismatch')
            self.assertTrue(mismatch['targets'][sha]['identity_mismatch'])
            self.assertFalse(probe_ida.dirty.exists())
            # 7. Open IDB with matching embedded PE & SHA256 via leased IdaProvider -> ready, no open/close_database
            with patch('rea_lab_ida.verify_forward',return_value=route), \
                 patch('rea_mcp_http.StreamableMcp') as mcp, \
                 patch('rea_ida.StreamableMcp') as ida_mcp:
                m=mcp.return_value
                m.server={'name':'ida','version':'20261028.0.3'}
                m.call.return_value={'tools':[{'name':n} for n in ('execute_python','list_databases','reference','open_database')]}
                m.tool.return_value={'instances':[{'instance_id':'inst1','path':r'C:\isolated\test.i64','status':'current'}]}
                im=ida_mcp.return_value
                im.endpoint=conf['endpoint'];im.host='127.0.0.1';im.port=18737;im.timeout=8;im.generation=1
                im.call.return_value={'tools':[
                    {'name':'open_database','inputSchema':{'properties':{'path':{},'set_current':{}}}},
                    {'name':'execute_python','inputSchema':{'properties':{'code':{},'instance_id':{},'timeout':{}}}},
                    {'name':'list_databases','inputSchema':{'properties':{}}},
                    {'name':'reference','inputSchema':{'properties':{'query':{}}}},
                ]}
                im.tool.side_effect=[
                    'IDA Domain API reference 0.6.0',
                    {'instances':[{'instance_id':'inst1','path':r'C:\isolated\test.i64','status':'current'}]},
                    {'result':{'path':r'C:\original\test.exe','sha256':sha}},
                ]
                ready=inspect_profile(lab,binding,conf,lease_dir=leases)
                tool_names=[call.args[0] for call in im.tool.call_args_list]
                self.assertNotIn('open_database',tool_names)
                self.assertNotIn('close_database',tool_names)
            self.assertEqual(ready['state'],'ready')
            self.assertTrue(ready['targets'][sha]['verified'])
            self.assertEqual(ready['targets'][sha]['verified_via'],'leased_ida_provider')
            self.assertEqual(ready['targets'][sha]['instance_id'],'inst1')
            self.assertNotIn('instance_id',ready['profile']['targets'][sha])
            self.assertFalse(probe_ida.dirty.exists())

    def test_observe_windows_session_uses_fixed_observer_and_returns_unknown_on_failure(self):
        self.assertEqual(observe_windows_session({})['state'],'unknown')
        reg={'transport':{'mode':'endpoint'},'budgets':{'stdout_bytes':65536,'stderr_bytes':65536,'timeout_seconds':10}}
        with patch('rea_lab_ssh.SSHObserver') as obs_cls:
            obs_cls.return_value.observe_session.return_value=dict(
                session_state='closed',observed_utc='2026-11-22T00:00:00Z',
                data=dict(console_user=None,console_observed=True,interactive_session_ids=[],explorer_observed=True),
                source=dict(template_sha256='a'*64))
            res=observe_windows_session(reg)
        self.assertEqual(res['state'],'closed')
        self.assertFalse(res['active'])
        self.assertTrue(res['observed'])
        with patch('rea_lab_ssh.SSHObserver') as obs_cls:
            obs_cls.return_value.observe_session.side_effect=OSError('ssh failed')
            unk=observe_windows_session(reg)
        self.assertEqual(unk['state'],'unknown')
        self.assertIsNone(unk['active'])
        self.assertFalse(unk['observed'])

    def test_uncertain_without_terminal_never_auto_redispatches(self):
        with TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root=Path(tmp); target=root/'benign'; target.write_bytes(b'benign fixture')
            sha=hashlib.sha256(target.read_bytes()).hexdigest()
            store=EvidenceStore(root/'uncertain.sqlite'); cleanup.callback(store.close)
            machine='a'*32
            provider=Mock(allow_open=False,targets={sha:r'C:\approved.i64'},instances={sha:'expected'},input_paths={})
            provider.client.endpoint='http://127.0.0.1:18737/mcp'
            provider.dirty.exists.return_value=False
            provider.query.side_effect=RecoveryRequired('network dropped before terminal')
            worker=SimpleNamespace(worker_identity={'worker_id':'b'*32,'machine_id':machine},engine='lab',close=Mock())
            with patch('rea_lab_ida.check_binding'), patch.object(LabIda,'_forward',return_value={'forward':'ok'}):
                tool=LabIda(root/'p.json',{'lab_id':'c'*32,'worker':{'os':'Windows'}},worker,provider,'f.service',8737)
                registry=OperationRegistry(); tool.register_durable_operations(registry)
                auth=Authority('fixture',{machine:{'operations':[OP],'privileges':['user']}})
                inv=Invocation(OP,{'procedure':'WinMain'},machine=machine)
                c=RunCoordinator(target,store,registry,auth); cleanup.callback(c.close)
                with patch.object(tool,'bind'):
                    with self.assertRaisesRegex(RecoveryRequired,'network dropped'):
                        c.execute('read',inv)
                    self.assertEqual(provider.query.call_count,1)
                    self.assertEqual(store.read(c.run_id,sha,'lab_ida_completion'),[])
                    # Recovery without committed terminal must WAIT and never re-dispatch.
                    rec=tool.recover(c.master,inv,c.journal.tasks(c.run_id)['read'])
                    self.assertEqual(rec['state'],'wait')
                    self.assertIn('no committed terminal',rec['reason'])
                    provider.query.side_effect=AssertionError('must not redispatch')
                    with self.assertRaisesRegex(RecoveryRequired,'reconciliation'):
                        c.execute('read',inv)
                    self.assertEqual(provider.query.call_count,1)

    def test_negative_controls_contract_target_worker_and_provider_agnostic_roles(self):
        import json
        with TemporaryDirectory() as tmp, ExitStack() as cleanup:
            root=Path(tmp); target=root/'pe.exe'; target.write_bytes(b'MZ' + b'\x00'*64)
            sha=hashlib.sha256(target.read_bytes()).hexdigest()
            binding=dict(lab_id='a'*32,enrollment_sha256='b'*64,
                         worker=dict(worker_id='c'*32,machine_id='d'*32,os='Windows',architecture='AMD64',
                                     operations=['lab.file.sha256'],manifest_sha256='1'*64,operations_sha256='2'*64))
            profile=dict(schema='rea.lab-ida-profile/1',lab_id='a'*32,enrollment_sha256='b'*64,
                         endpoint='http://127.0.0.1:18737/mcp',unit='ida.service',remote_port=8737,
                         operations=[OP],targets={sha:dict(database=r'C:\iso\pe.i64',input_path=r'C:\src\pe.exe',isolated_copy=True)})
            spec=dict(profile=profile,allow_isolated_open=False)
            # TaskContract requiring ghidra must reject IDA before any prepare/dispatch.
            ghidra_contract=TaskContract.create(sha,required_engine='ghidra').document
            with patch.object(LabIda,'prepare',side_effect=AssertionError('must not prepare')) as prep:
                with self.assertRaises(ContractViolation):
                    run_static(root/'enroll.json',binding,spec,target,root/'s.sqlite','inspect','WinMain',contract=ghidra_contract)
                prep.assert_not_called()
            # Wrong target SHA256 not in profile -> rejected before MCP query.
            wrong_profile=dict(profile,targets={'f'*64:profile['targets'][sha]})
            with patch('rea_lab_ida.LabTools') as lt:
                with self.assertRaisesRegex(RecoveryRequired,'SHA256'):
                    LabIda.prepare(root/'enroll.json',binding,dict(profile=wrong_profile,allow_isolated_open=False),
                                   sha,root/'leases',lambda:None)
                lt.assert_not_called()
            # Provider-agnostic 4-role handoff works identically for both lmstudio and ollama.
            for prov in ('lmstudio','ollama'):
                machine='d'*32
                provider=Mock(allow_open=False,targets={sha:r'C:\iso\pe.i64'},instances={sha:'inst-'+prov},input_paths={sha:r'C:\src\pe.exe'})
                provider.client.endpoint='http://127.0.0.1:18737/mcp'
                provider.query.return_value=dict(engine='ida',operation='ida_pseudocode',address='0x14000ad5c',
                    database={'path':r'C:\iso\pe.i64','instance_id':'inst-'+prov,'opened_by_rea':False},
                    provenance={'source':'official Hex-Rays IDA MCP','target_sha256':sha,'server':{'name':'ida','version':'20261028.0.3'}},
                    validation={'instance_pin_matches':True,'functional_equivalence_verified':False},
                    limitations=[],result={'name':'WinMain','address':'0x14000ad5c','text':'int WinMain(){return 0;}'})
                lab=SimpleNamespace(engine='lab',worker_identity={'worker_id':'c'*32,'machine_id':machine},close=Mock())
                with patch('rea_lab_ida.check_binding'), patch.object(LabIda,'_forward',return_value={'unit':'ida.service','forward':'127.0.0.1:18737:127.0.0.1:8737'}):
                    tool=LabIda(root/'e.json',binding,lab,provider,'ida.service',8737)
                    model=LocalModelAdapter(prov,'http://127.0.0.1:1234','fixture',context=16384,output_tokens=768)
                    reg=registry_for(tool,model)
                    auth=local_authority(reg,machine)
                    # Local machine must NOT be granted analysis.ida_pseudocode (no silent Kubuntu fallback).
                    self.assertFalse(auth.permits(Invocation(OP,{'procedure':'WinMain'},machine='local'),
                                                  reg.resolve(Invocation(OP,{'procedure':'WinMain'},machine='local'))))
                    contract=TaskContract.create(sha,required_engine='ida').document
                    cfg=dict(configuration_for(tool,model,'Inspect WinMain',task_contract=contract),review_order='analysis_before_critic')
                    st=EvidenceStore(root/f'flow-{prov}.sqlite'); cleanup.callback(st.close)
                    coord=RunCoordinator(target,st,reg,auth,configuration=cfg); cleanup.callback(coord.close)
                    seen={}
                    def decide(messages,schema,**kw):
                        body=json.loads(messages[-1]['content']); role=body['role']; seen[role]=body
                        refs=[e['id'] for e in body['evidence']]
                        return dict(value=dict(rationale='Observed WinMain via LAB IDA',hypotheses=[],evidence_refs=refs,
                            actions=[dict(operation='ida_pseudocode',procedure='0x14000ad5c')] if role in ('planner','analyst') else [],
                            assessment='sufficient'),model='fixture',usage={},transport={'provider':'scripted'})
                    with patch.object(tool,'bind'), patch.object(model,'complete',side_effect=decide):
                        rep=LlmAnalysis(coord.master,model,tool,'Inspect WinMain',ordered_review=True,rounds=1,task_contract=contract).run()
                    self.assertEqual(set(seen),{'planner','analyst','analyst-review','critic'})
                    review_kinds={e['kind'] for e in seen['analyst-review']['evidence']}
                    self.assertTrue({'lab_ida_completion','static_provider_observation','tool_result'}<=review_kinds)
                    self.assertEqual(provider.query.call_count,1)
                    self.assertTrue(rep['task_contract']['coverage']['satisfied'])


if __name__ == '__main__':
    unittest.main()
