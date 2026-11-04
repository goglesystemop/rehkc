"""W5-B-R portable negative controls. Windows live results are separate."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from rea_x64dbg_trace import hardware_slot,verify_watchpoint_context

BASE=0x140000000
TARGET=dict(schema='rea.windows-process/1',pid=123,boot_guid='synthetic-boot',created_filetime=100,sid='synthetic-service',session_id=0)


def evidence():
    def snap(rip,flags,rax,dr7):
        debug=dict(rip=BASE+rip,rsp=0x100000,rax=rax,eflags=flags,tid=12,dr0=BASE+0x2000,dr1=0,dr2=0,dr3=0,dr6=0,dr7=dr7)
        return dict(paused=True,debugger=debug,windows=dict(debug,schema='rea.windows-context-x64/1',pid=123,thread_created_filetime=101,target=TARGET))
    cell=dict(address=BASE+0x2000,rva=0x2000,bytes=4,value=35,raw='23000000',target=TARGET)
    return dict(kind='readwrite',address=BASE+0x2000,bytes=4,hits=1,thread_id=12,instruction_rva=0x1037,paused_rva=0x103d,instruction_bytes='8b05c30f0000',before=35,after=35,
        context_before=snap(0x1037,0x200,35,0xf0001),context_after=snap(0x103d,0x300,35,0xf0001),context_cleared=snap(0x103d,0x300,35,0xf0000),
        exception=dict(code=0x80000004,address=BASE+0x103d,first_chance=1),memory_before=cell,memory_after=deepcopy(cell))


class WatchpointProof(unittest.TestCase):
    def test_native_dr7_type_and_length_decode(self):
        for dr7,kind in ((0xd0001,'w'),(0xf0001,'r')):
            self.assertEqual(hardware_slot(dict(dr0=BASE+0x2000,dr1=0,dr2=0,dr3=0,dr7=dr7),BASE+0x2000,4,kind),0)

    def test_command_ack_without_enabled_or_correct_slot_refused(self):
        for dr0,dr7 in ((BASE+0x2004,0xf0001),(BASE+0x2000,0xf0000),(BASE+0x2000,0xd0001),(BASE+0x2000,0xb0001),(BASE+0x2000,0xf0005)):
            with self.subTest(dr7=dr7),self.assertRaises(ValueError):
                hardware_slot(dict(dr0=dr0,dr1=0,dr2=0,dr3=0,dr7=dr7),BASE+0x2000,4,'r')

    def test_pure_read_after_settled_step_and_real_exception(self):
        verify_watchpoint_context(evidence(),BASE,TARGET)
        # DR6 can be cleared by the engine before its callback. It is recorded,
        # never fabricated as a pre-callback CPU debug status register value.
        self.assertEqual(evidence()['context_after']['windows']['dr6'],0)

    def test_separate_fixture_load_uses_decoded_rip_relative_address(self):
        row=evidence();row['instruction_rva']=0x100c;row['paused_rva']=0x1012;row['instruction_bytes']='8b05ee0f0000'
        for name,rva in (('context_before',0x100c),('context_after',0x1012),('context_cleared',0x1012)):
            for section in ('debugger','windows'):row[name][section]['rip']=BASE+rva
        row['exception']['address']=BASE+0x1012
        verify_watchpoint_context(row,BASE,TARGET)
        row['instruction_bytes']='8b05ef0f0000'
        with self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)

    def test_pending_trap_flag_is_not_ready_for_first_access(self):
        row=evidence()
        for section in ('debugger','windows'):row['context_before'][section]['eflags']|=0x100
        with self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)

    def test_wrong_rva_register_value_or_instruction_cannot_prove_read(self):
        for key,value in (('paused_rva',0x103e),('instruction_rva',0x1038),('instruction_bytes','8905c90f0000'),('after',24)):
            row=evidence();row[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)
        row=evidence()
        for section in ('debugger','windows'):row['context_after'][section]['rax']=24
        with self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)

    def test_wrong_debug_event_or_no_first_chance_refused(self):
        for key,value in (('code',0x80000003),('address',BASE+0x1037),('first_chance',0)):
            row=evidence();row['exception'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)

    def test_wrong_thread_process_birth_or_independent_context_refused(self):
        for key,value in (('pid',124),('tid',13),('thread_created_filetime',0),('target',dict(TARGET,boot_guid='different'))):
            row=evidence();row['context_after']['windows'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)
        row=evidence()
        for phase in ('context_after',):row[phase]['windows']['thread_created_filetime']=102
        with self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)

    def test_independent_memory_or_debugger_disagreement_refused(self):
        for key,value in (('value',24),('raw','18000000'),('address',BASE+0x2004),('bytes',8)):
            row=evidence();row['memory_after'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)
        row=evidence();row['context_before']['debugger']['dr7']=0xd0001
        with self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)

    def test_cleanup_needs_same_process_and_disabled_slots(self):
        row=evidence()
        for section in ('windows','debugger'):row['context_cleared'][section]['dr7']=0xf0001
        with self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)
        row=evidence();row['context_cleared']['windows']['target']=dict(TARGET,pid=124)
        with self.assertRaises(ValueError):verify_watchpoint_context(row,BASE,TARGET)

    def test_windows_context_not_imported_on_posix(self):
        import rea_x64dbg_trace
        self.assertNotIn('rea_lab_windows_debug_registers',sys.modules)


if __name__=='__main__':unittest.main()
