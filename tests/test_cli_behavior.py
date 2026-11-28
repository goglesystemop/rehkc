"""Models-free CLI admission, provenance, output semantics and isolation checks."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import rea_cli_behavior as cli
from rea_cli_replay import preview_card
from rea_cli_sort_oracle import compare_rows, encode, expected, parse_argv
from rea_llm_orchestration import LlmAnalysis
from rea_operations import fingerprint
from rea_task_store import RecoveryRequired


class CliBehaviorTests(unittest.TestCase):
    def terminal(self, argv=('0','8','7')):
        code, rows, stderr=expected(argv)
        return dict(status='exited', exit_code=code, signal=None, cleanup_verified=True,
                    error_class='success' if code==0 else 'invalid_arguments',
                    stdout=cli._stream(encode(rows)), stderr=cli._stream(stderr))

    def test_argument_shape_limits_and_raw_spelling(self):
        for args in ([],['0','1'],['0','1','2','3'],['1','x','5'],['0','513','0'],
                     ['0','1','4294967296'],['0','1','-1'],['0','1','２']):
            with self.subTest(args=args):
                self.assertIsNone(parse_argv(args))
        self.assertEqual(parse_argv(['0','001','7']),(0,1,7))
        self.assertNotEqual(cli.case_identity(['0','001','7']),cli.case_identity(['0','1','7']))

    def test_positive_raw_results_including_negative_control(self):
        for argv in (['0','0','0'], ['0','8','7'], ['0','2','-1']):
            result = cli._adjudicate(argv,self.terminal(argv))
            self.assertEqual(result['verdict'],'verified')
            self.assertTrue(all(result['checks'].values()))

    def test_order_duplicate_and_field_association_independent_of_hash(self):
        rows=((0,13,0),(1,13,0),(2,13,1),(3,12,0))
        self.assertTrue(all(compare_rows(encode(rows),rows).values()))
        self.assertEqual(compare_rows(encode((rows[1],rows[0],*rows[2:])),rows),
                         dict(format=True,unique=True,records=True,order=False))
        self.assertFalse(compare_rows(encode(rows+(rows[2],)),rows)['unique'])
        self.assertFalse(compare_rows(encode(((0,13,1),*rows[1:])),rows)['records'])
        self.assertFalse(compare_rows(b'00:13:0\n',rows)['format'])

    def test_refuted_exit_streams_and_lf(self):
        for changed in (dict(exit_code=3,error_class='unexpected_exit'),
                        dict(stdout=cli._stream(b'999:22:1\n')),dict(stderr=cli._stream(b'other')),
                        dict(stdout=cli._stream(b'0:12:1\r\n'))):
            with self.subTest(fields=changed):
                actual=dict(self.terminal(),**changed)
                self.assertEqual(cli._adjudicate(['0','8','7'],actual)['verdict'],'refuted')

    def test_wrong_classification_or_hash_is_rejected(self):
        actual=self.terminal()
        with self.assertRaisesRegex(RecoveryRequired,'classification'):
            cli._adjudicate(['0','8','7'],dict(actual,error_class='invalid_arguments'))
        forged=dict(actual['stdout'],sha256='0'*64)
        with self.assertRaisesRegex(RecoveryRequired,'digest'):
            cli._adjudicate(['0','8','7'],dict(actual,stdout=forged))

    def test_timeout_and_unknown_cleanup_never_pass(self):
        for failed in ('timeout','output_limit','signalled'):
            actual=dict(self.terminal(),status=failed,error_class=failed,exit_code=None,signal=9)
            self.assertNotEqual(cli._adjudicate(['0','8','7'],actual)['verdict'],'verified')
        with self.assertRaisesRegex(RecoveryRequired,'cleanup'):
            cli._adjudicate(['0','8','7'],dict(self.terminal(),cleanup_verified=False))

    def test_unenrolled_cohort_target_contract_case_and_argv_refused(self):
        with self.assertRaisesRegex(RecoveryRequired,'not enrolled'):
            cli.registry_for([])
        with self.assertRaises(RecoveryRequired):
            cli._binding('run','0'*64,{},'cli/foreign',
                         dict(argv=['1','1','1'],case_id='0'*64,contract_sha256='1'*64,input_kind='valid'))
        argv=['1','1','1']
        key=cli.case_identity(argv)
        contract=dict(target={'sha256':cli.TARGET},oracle=cli.oracle_identity(),
                      cases={key:{'input_kind':'valid','holdout':False}})
        params=dict(argv=argv,case_id=key,contract_sha256=fingerprint(contract),input_kind='valid')
        for patch_values in (dict(contract_sha256='1'*64),dict(argv=['1','1']),dict(argv=['1','1','1','2']),
                             dict(argv=['1','x','1']),dict(case_id='2'*64),dict(input_kind='negative_control')):
            with self.subTest(fields=patch_values), self.assertRaises(RecoveryRequired):
                cli._binding('run',cli.TARGET,contract,'cli/'+key,dict(params,**patch_values))

    def test_model_never_receives_private_cli_run(self):
        config={'document':{'configuration':{'configuration':{'cli_behavior':{}}}}}
        master=SimpleNamespace(coordinator=SimpleNamespace(journal=SimpleNamespace(run=lambda _:config)),run_id='x')
        with self.assertRaisesRegex(RecoveryRequired,'cannot be used as model context'):
            LlmAnalysis(master,Mock(),Mock(),'Try to obtain holdout data')

    def test_card_contains_only_bounded_provenance_and_excludes_holdout(self):
        key='2'*64
        report=dict(schema='rea.cli-oracle-replay/1',run_state='completed',run_id='1'*32,cases={key:{
            'binding':dict(case_id=key,holdout=True,run_id='1'*32,target_sha256=cli.TARGET,contract_sha256='2'*64),
            'verdict':'verified','receipt_ref':9,'receipt_sha256':'0'*64,
            'evidence':{phase:dict(ref=i,source_sha256='a'*64) for i,phase in enumerate(cli.PHASES,1)},
            'argv':['SECRET'], 'stdout':'SECRET', 'expected':'SECRET'}})
        with self.assertRaisesRegex(RecoveryRequired,'Holdout'):
            preview_card(report,key)
        report['cases'][key]['binding']['holdout']=False
        card=preview_card(report,key)
        self.assertNotIn('SECRET',str(card))
        self.assertEqual(card['mode'],'local-only')
        with self.assertRaisesRegex(RecoveryRequired,'byte budget'):
            preview_card(report,key,byte_limit=1)
        report['cases'][key]['evidence']['observation']['raw']='SECRET'
        with self.assertRaises(ValueError):
            preview_card(report,key)

    def test_foreign_or_modified_evidence_witness_refused(self):
        binding=dict(task_id='cli/test',run_id='r1',target_sha256=cli.TARGET)
        payload={'binding':binding}
        evidence={1:dict(run='r1',target=cli.TARGET,agent='cli/test',kind='cli_dispatch_intent',
                         source_sha256='abc',payload=payload,parents=[])}
        checkpoint=lambda _: {'result':dict(ref=1,source_sha256='abc',payload=payload)}
        cli._witnesses(checkpoint,evidence,binding,('dispatch_intent',))
        for mutation in (dict(target='0'*64),dict(run='r2'),dict(agent='foreign'),dict(source_sha256='def'),dict(parents=[4])):
            with self.subTest(fields=mutation), self.assertRaisesRegex(RecoveryRequired,'Invalid CLI'):
                cli._witnesses(checkpoint,{1:dict(evidence[1],**mutation)},binding,('dispatch_intent',))


if __name__=='__main__':
    unittest.main()
