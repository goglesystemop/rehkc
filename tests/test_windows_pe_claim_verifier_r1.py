"""Offline tests for Windows PE32+ Win64 claim verification, LabIda provenance/budget,
AF_UNIX TMPDIR/PosixChannel boundaries, and read-only SQLite export harness.

Zero live inference, zero VM/IDA network calls, zero mutation of historical archives.
All expected numerical results come from independent test-owned Python signed-int32 oracles.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'app'), str(ROOT / 'tests')]

from rea_claim_machine import (
    IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_MEM_EXECUTE,
    MAX_STEPS,
    PE_METHOD,
    SYSV_ABI,
    UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER,
    UNW_FLAG_UHANDLER,
    WIN64_ABI,
    Unsupported,
    decode,
    elf_function,
    evaluate,
    is_supported_pe32plus_amd64,
    pe_function,
    signed,
)
from rea_claims import ABI, CLAIM, METHOD, collect, identity, pe_identity, verify
from rea_decision_repair import DecisionRejected, validate_decision
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_ida import LabIda, OP as IDA_OP
from rea_lab_platform_posix import MAX_UNIX_SOCKET_PATH_BYTES, PosixChannel, PosixStorage
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter, validate
from rea_narrative import audit as audit_narrative, build as build_narrative, facts_from
from rea_operations import Invocation, fingerprint
from rea_orchestrator import AnalysisStopped, Context, EvidenceStore, MasterOrchestrator
from rea_run_coordinator import RunCoordinator
from rea_task_contract import MULTI_SCHEMA as CONTRACT_V2_SCHEMA, TaskContract
from rea_task_store import RecoveryRequired, TaskStore
from winlab_pe_acceptance_export import SqliteExportError, export_run_sqlite, main as export_main


ARCHIVE_ROOT = Path(
    '/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/'
    'ankare-windows-lab-pe-acceptance-20261126'
)
ARCHIVE_PE = ARCHIVE_ROOT / 'fixture' / 'ankare_winlab_fixture.exe'
ARCHIVE_PE_SHA = 'b2e98cdcfd6ae508ff27551669745dac3c6dfff1fdd4a5a7349fc23265ab552b'
ARCHIVE_SQLITE = ARCHIVE_ROOT / 'live_run' / 'state' / 'state.sqlite'
ARCHIVE_SQLITE_SHA = 'b3b6b410d079c631545e97ae18a87843a6357d9675c2cdf0399a476530aa6947'


def _align(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def build_synthetic_pe32plus(
    functions: list[tuple[str, bytes]],
    *,
    image_base: int = 0x140000000,
    machine: int = 0x8664,
    opt_magic: int = 0x020B,
    text_chars: int = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | 0x40000000,
    forwarders: dict[str, bytes] | None = None,
    pdata_entries: list[tuple[int, int, int]] | None = None,
    unwind_flags: int = 0,
    include_exports: bool = True,
    duplicate_export_names: bool = False,
) -> tuple[bytes, dict[str, int]]:
    """Build a deterministic benign minimal PE32+ AMD64 image in memory (no compiler needed)."""
    forwarders = forwarders or {}
    file_align = 0x200
    sec_align = 0x1000
    headers_size = 0x400

    # Assemble .text with 16-byte alignment between functions (int3 padding).
    text_buf = bytearray()
    func_rvas: dict[str, int] = {}
    func_ranges: dict[str, tuple[int, int]] = {}
    text_va = 0x1000
    for name, code in functions:
        while len(text_buf) % 16 != 0:
            text_buf.append(0xCC)
        rva = text_va + len(text_buf)
        func_rvas[name] = rva
        text_buf.extend(code)
        func_ranges[name] = (rva, text_va + len(text_buf))
    if not text_buf:
        text_buf.extend(b'\xc3')
    text_vsz = len(text_buf)
    text_raw = bytes(text_buf).ljust(_align(len(text_buf), file_align), b'\x00')

    # Build .rdata containing Export Directory + optional UNWIND_INFO.
    rdata_va = 0x2000
    rdata_buf = bytearray()
    exp_rva = 0
    exp_size = 0
    if include_exports:
        export_items: list[tuple[str, int | bytes]] = []
        for name, _ in functions:
            export_items.append((name, func_rvas[name]))
            if duplicate_export_names:
                # Point duplicate name to a different RVA (+1) to trigger ambiguity check.
                export_items.append((name, func_rvas[name] + 1))
        for fname, ftarget in forwarders.items():
            export_items.append((fname, ftarget))
        export_items.sort(key=lambda pair: pair[0].encode('ascii'))
        n_entries = len(export_items)
        exp_rva = rdata_va
        aof_off = 40
        aon_off = aof_off + n_entries * 4
        aono_off = aon_off + n_entries * 4
        strings_off = aono_off + n_entries * 2
        strings_buf = bytearray()
        dll_name_off = strings_off + len(strings_buf)
        strings_buf.extend(b'synthetic.exe\x00')
        name_rvas = []
        func_table_vals = []
        for ename, target in export_items:
            name_rvas.append(rdata_va + strings_off + len(strings_buf))
            strings_buf.extend(ename.encode('utf-8') + b'\x00')
            if isinstance(target, bytes):
                fwd_rva = rdata_va + strings_off + len(strings_buf)
                strings_buf.extend(target + b'\x00')
                func_table_vals.append(fwd_rva)
            else:
                func_table_vals.append(target)
        exp_dir = struct.pack(
            '<IIHHIIIIIII',
            0, 0, 0, 0,
            rdata_va + dll_name_off,
            1,
            n_entries,
            n_entries,
            rdata_va + aof_off,
            rdata_va + aon_off,
            rdata_va + aono_off,
        )
        rdata_buf.extend(exp_dir)
        for v in func_table_vals:
            rdata_buf.extend(struct.pack('<I', v))
        for nr in name_rvas:
            rdata_buf.extend(struct.pack('<I', nr))
        for idx in range(n_entries):
            rdata_buf.extend(struct.pack('<H', idx))
        rdata_buf.extend(strings_buf)
        exp_size = len(rdata_buf)

    # Optional UNWIND_INFO placed in .rdata after export directory.
    while len(rdata_buf) % 4 != 0:
        rdata_buf.append(0)
    unwind_rva = rdata_va + len(rdata_buf)
    ver_flags = 1 | ((unwind_flags & 0x1F) << 3)
    rdata_buf.extend(struct.pack('<BBBB', ver_flags, 0, 0, 0))
    rdata_vsz = len(rdata_buf)
    rdata_raw = bytes(rdata_buf).ljust(_align(len(rdata_buf), file_align), b'\x00')

    # Optional .pdata section
    sections = [
        (b'.text\x00\x00\x00', text_vsz, text_va, len(text_raw), headers_size, text_chars),
        (b'.rdata\x00\x00', rdata_vsz, rdata_va, len(rdata_raw), headers_size + len(text_raw), 0x40000040),
    ]
    pdata_rva = 0
    pdata_size = 0
    pdata_raw = b''
    if pdata_entries is not None:
        pdata_va = 0x3000
        pdata_buf = bytearray()
        for b, e, u in pdata_entries:
            pdata_buf.extend(struct.pack('<III', b, e, unwind_rva if u == 0 else u))
        pdata_rva = pdata_va
        pdata_size = len(pdata_buf)
        pdata_raw = bytes(pdata_buf).ljust(_align(len(pdata_buf), file_align), b'\x00')
        sections.append((
            b'.pdata\x00\x00',
            pdata_size,
            pdata_va,
            len(pdata_raw),
            headers_size + len(text_raw) + len(rdata_raw),
            0x40000040,
        ))

    size_of_image = _align(sections[-1][2] + max(sections[-1][1], sections[-1][3]), sec_align)

    # DOS header (64 bytes, e_lfanew = 0x80)
    dos = bytearray(0x80)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3C, 0x80)

    # COFF + Optional header (PE32+: 112 + 16*8 = 240 bytes)
    opt_size = 240
    coff = b'PE\x00\x00' + struct.pack('<HHIIIHH', machine, len(sections), 0, 0, 0, opt_size, 0x0022)
    opt = bytearray(opt_size)
    struct.pack_into('<H', opt, 0, opt_magic)
    struct.pack_into('<I', opt, 16, 0)  # AddressOfEntryPoint
    struct.pack_into('<Q', opt, 24, image_base)
    struct.pack_into('<II', opt, 32, sec_align, file_align)
    struct.pack_into('<II', opt, 56, size_of_image, headers_size)
    struct.pack_into('<I', opt, 108, 16)
    struct.pack_into('<II', opt, 112 + 0 * 8, exp_rva, exp_size)
    struct.pack_into('<II', opt, 112 + 3 * 8, pdata_rva, pdata_size)

    sec_table = bytearray()
    for name, vsz, va, rsz, rptr, chars in sections:
        sec_table.extend(struct.pack('<8sIIIIIIHHI', name, vsz, va, rsz, rptr, 0, 0, 0, 0, chars))

    header_block = bytes(dos) + coff + bytes(opt) + bytes(sec_table)
    assert len(header_block) <= headers_size
    image = header_block.ljust(headers_size, b'\x00') + text_raw + rdata_raw + pdata_raw
    return image, {k: image_base + v for k, v in func_rvas.items()}


def _win64_claim(procedure='calc_win_token', argument=6, expected=47, refs=(1,), abi=WIN64_ABI):
    return dict(
        kind='function_return',
        abi=abi,
        procedure=procedure,
        arguments=[argument],
        expected_return=expected,
        evidence_refs=list(refs),
    )


def _seed_claim(master, claim_doc, role='critic'):
    ref = master.record('fixture', 'header_observation', {'fixture': True})
    c = copy.deepcopy(claim_doc)
    c['evidence_refs'] = [ref]
    src = master.record(
        role,
        'agent_decision',
        {
            'decision': dict(
                rationale='PE verifier fixture',
                hypotheses=[],
                actions=[],
                assessment='sufficient',
                evidence_refs=[ref],
                claims=[c],
            )
        },
    )
    return dict(source_decision=src, index=0, claim=c)


class WinPeVerifierTests(unittest.TestCase):
    """WIN-PE-VERIFIER-01: PE32+ AMD64 Win64 bounded verifier positive & negative tests."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which('objdump'):
            raise unittest.SkipTest('objdump absent')

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix='pe-ver-', dir='/tmp' if Path('/tmp').is_dir() else None)
        os.chmod(self._td.name, 0o700)
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)

    def _run_verify(self, pe_bytes: bytes, claim_doc: dict, *, expected_identity=None):
        target = self.root / f'target-{hashlib.sha256(pe_bytes).hexdigest()[:8]}.exe'
        target.write_bytes(pe_bytes)
        store = EvidenceStore(self.root / f'state-{os.urandom(4).hex()}.sqlite')
        self.addCleanup(store.close)
        master = MasterOrchestrator(target, store, timeout=30)
        ctx = Context(master, 'independent-validator')
        params = _seed_claim(master, claim_doc)
        return verify(ctx, params, expected_identity=expected_identity), master, ctx

    def test_01_calc_win_token_synthetic_pe32plus_matches_independent_oracle(self):
        # Exact Win64 machine code: imul eax, ecx, 7; add eax, 19; xor eax, 0x12; ret
        code = bytes.fromhex('6bc107 83c013 83f012 c3')
        pe_bytes, vas = build_synthetic_pe32plus([('calc_win_token', code)])
        oracle = lambda x: signed(signed(signed(x * 7) + 19) ^ 0x12)
        for x in (-(2**31), -100, -3, -1, 0, 1, 6, 10, 100, 2**31 - 1):
            expected = oracle(x)
            with self.subTest(x=x, expected=expected):
                verdict, _, _ = self._run_verify(pe_bytes, _win64_claim('calc_win_token', x, expected))
                self.assertEqual(verdict['status'], 'verified')
                self.assertEqual(verdict['observed_return'], expected)
                self.assertEqual(verdict['method'], PE_METHOD)
                self.assertEqual(verdict['function']['entry_address'], hex(vas['calc_win_token']))
                self.assertEqual(verdict['decoder'], pe_identity())
                self.assertTrue(verdict['trace_sha256'])
        # Also test lookup by exact virtual address hex string
        va_hex = hex(vas['calc_win_token'])
        verdict, _, _ = self._run_verify(pe_bytes, _win64_claim(va_hex, 6, oracle(6)))
        self.assertEqual(verdict['status'], 'verified')
        self.assertEqual(verdict['observed_return'], 47)

    def test_02_controlled_win64_branch_homespace_callee_saved_and_shifts(self):
        # 1) Branch: cmp ecx, 5; jl +5 (mov eax, -1; ret); lea eax, [rcx+9]; ret
        #    83 f9 05 (3) | 7c 04 (2) -> +4 skips 8d 41 09 c3 (4) | b8 ff ff ff ff c3
        branch_code = bytes.fromhex('83f905 7c04 8d4109 c3 b8ffffffff c3')
        # 2) Win64 home space + frame + callee-saved rbx:
        #    89 4c 24 08       mov DWORD PTR [rsp+0x8], ecx
        #    55                push rbp
        #    48 89 e5          mov rbp, rsp
        #    53                push rbx
        #    48 83 ec 10       sub rsp, 0x10
        #    8b 5d 10          mov ebx, DWORD PTR [rbp+0x10]
        #    6b db 03          imul ebx, ebx, 3
        #    83 c3 07          add ebx, 7
        #    89 5d f4          mov DWORD PTR [rbp-0xc], ebx
        #    8b 45 f4          mov eax, DWORD PTR [rbp-0xc]
        #    48 83 c4 10       add rsp, 0x10
        #    5b                pop rbx
        #    c9                leave
        #    c3                ret
        frame_code = bytes.fromhex(
            '894c2408 55 4889e5 53 4883ec10 8b5d10 6bdb03 83c307 895df4 8b45f4 4883c410 5b c9 c3'
        )
        # 3) Shifts + neg + not:
        #    89 c8             mov eax, ecx
        #    c1 e0 02          shl eax, 2
        #    f7 d8             neg eax
        #    c1 f8 01          sar eax, 1
        #    f7 d0             not eax
        #    c3                ret
        shift_code = bytes.fromhex('89c8 c1e002 f7d8 c1f801 f7d0 c3')

        pe_bytes, _ = build_synthetic_pe32plus([
            ('classify_win', branch_code),
            ('frame_win', frame_code),
            ('shift_win', shift_code),
        ])
        oracles = {
            'classify_win': lambda x: -1 if x < 5 else signed(x + 9),
            'frame_win': lambda x: signed(signed(x * 3) + 7),
            'shift_win': lambda x: signed(~(signed(-signed(x << 2)) >> 1)),
        }
        for name, fn in oracles.items():
            for x in (-10, -1, 0, 4, 5, 12):
                exp = fn(x)
                with self.subTest(func=name, x=x):
                    v, _, _ = self._run_verify(pe_bytes, _win64_claim(name, x, exp))
                    self.assertEqual(v['status'], 'verified', v)
                    self.assertEqual(v['observed_return'], exp)

    def test_03_archived_winlab_fixture_7_of_7_vectors_and_negative_controls(self):
        if not ARCHIVE_PE.is_file():
            self.skipTest('Archived Windows LAB PE fixture absent on this machine')
        raw = ARCHIVE_PE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), ARCHIVE_PE_SHA)

        oracle = lambda x: signed(signed(signed(x * 7) + 19) ^ 0x12)
        store = EvidenceStore(self.root / 'archive-fixture.sqlite')
        self.addCleanup(store.close)
        master = MasterOrchestrator(ARCHIVE_PE, store, timeout=30)
        ctx = Context(master, 'independent-validator')
        for x, expected in ((6, 47), (0, 1), (10, 75), (-3, -20), (1, 8), (-1, 30), (100, 733)):
            self.assertEqual(expected, oracle(x))
            v = verify(ctx, _seed_claim(master, _win64_claim('calc_win_token', x, expected)))
            self.assertEqual(v['status'], 'verified')
            self.assertEqual(v['observed_return'], expected)
            self.assertEqual(v['method'], PE_METHOD)
            self.assertEqual(v['function']['entry_address'], '0x140001010')

        # Wrong expected_return -> refuted with exact observed_return
        for x, wrong, truth in ((6, 48, 47), (-3, 20, -20)):
            v_ref = verify(ctx, _seed_claim(master, _win64_claim('calc_win_token', x, wrong)))
            self.assertEqual(v_ref['status'], 'refuted')
            self.assertEqual(v_ref['observed_return'], truth)

        # Wrong ABI (SysV on PE) -> fail-closed unsupported, NO fallback
        v_abi = verify(ctx, _seed_claim(master, _win64_claim('calc_win_token', 6, 47, abi=SYSV_ABI)))
        self.assertEqual(v_abi['status'], 'unsupported')
        self.assertIsNone(v_abi['observed_return'])
        self.assertEqual(v_abi['method'], METHOD)

        # main at 0x140001020 contains IAT indirect call -> fail-closed unsupported
        v_main = verify(ctx, _seed_claim(master, _win64_claim('0x140001020', 6, 0)))
        self.assertEqual(v_main['status'], 'unsupported')
        self.assertIsNone(v_main['observed_return'])

        # Ensure archive PE hash is completely untouched
        self.assertEqual(hashlib.sha256(ARCHIVE_PE.read_bytes()).hexdigest(), ARCHIVE_PE_SHA)

    def test_04_wrong_abi_cross_format_never_auto_falls_back(self):
        # PE32+ with sysv ABI -> unsupported
        pe_bytes, _ = build_synthetic_pe32plus([('calc_win_token', bytes.fromhex('6bc107 83c013 83f012 c3'))])
        v_pe_sysv, _, _ = self._run_verify(pe_bytes, _win64_claim('calc_win_token', 6, 47, abi=SYSV_ABI))
        self.assertEqual(v_pe_sysv['status'], 'unsupported')
        self.assertIsNone(v_pe_sysv['observed_return'])

        # Configured PE verifier profile explicitly rejects sysv ABI
        v_pe_prof, _, _ = self._run_verify(
            pe_bytes, _win64_claim('calc_win_token', 6, 47, abi=SYSV_ABI), expected_identity=pe_identity()
        )
        self.assertEqual(v_pe_prof['status'], 'unsupported')

        # ELF64 bytes with win64 ABI -> unsupported (fail-closed, never falls back to ELF)
        fake_elf = b'\x7fELF\x02\x01\x01' + b'\x00' * 120
        v_elf_win, _, _ = self._run_verify(fake_elf, _win64_claim('calc_win_token', 6, 47, abi=WIN64_ABI))
        self.assertEqual(v_elf_win['status'], 'unsupported')
        self.assertIsNone(v_elf_win['observed_return'])
        with self.assertRaises(Unsupported):
            pe_function(fake_elf, 'calc_win_token')
        with self.assertRaises(Unsupported):
            elf_function(pe_bytes, 'calc_win_token')

    def test_05_malformed_truncated_wrong_arch_pe32_forwarder_and_seh_fail_closed(self):
        good_code = bytes.fromhex('6bc107 83c013 83f012 c3')
        good_pe, _ = build_synthetic_pe32plus([('calc_win_token', good_code)])

        # Truncated & corrupt headers
        for bad_raw in (b'', b'MZ' + b'\x00' * 40, b'MZ' + b'\x00' * 100, good_pe[:0x100], good_pe[:0x405]):
            with self.subTest(case=f'trunc-{len(bad_raw)}'), self.assertRaises(Unsupported):
                pe_function(bad_raw, 'calc_win_token')

        # 32-bit PE32 (0x010b) & non-AMD64 machine (x86 0x014c, ARM64 0xaa64)
        pe32, _ = build_synthetic_pe32plus([('calc_win_token', good_code)], opt_magic=0x010B)
        pe_x86, _ = build_synthetic_pe32plus([('calc_win_token', good_code)], machine=0x014C)
        pe_arm64, _ = build_synthetic_pe32plus([('calc_win_token', good_code)], machine=0xAA64)
        for label, blob in (('pe32', pe32), ('x86', pe_x86), ('arm64', pe_arm64)):
            with self.subTest(label=label):
                self.assertFalse(is_supported_pe32plus_amd64(blob))
                with self.assertRaises(Unsupported):
                    pe_function(blob, 'calc_win_token')

        # Non-executable section rejected
        pe_nx, _ = build_synthetic_pe32plus([('calc_win_token', good_code)], text_chars=0x40000040)
        with self.assertRaises(Unsupported):
            pe_function(pe_nx, 'calc_win_token')

        # Export forwarder rejected
        pe_fwd, _ = build_synthetic_pe32plus(
            [('calc_win_token', good_code)],
            forwarders={'fwd_sym': b'KERNEL32.GetTickCount'},
        )
        with self.assertRaisesRegex(Unsupported, 'forwarder'):
            pe_function(pe_fwd, 'fwd_sym')

        # Duplicate conflicting export names rejected
        pe_dup, _ = build_synthetic_pe32plus([('calc_win_token', good_code)], duplicate_export_names=True)
        with self.assertRaises(Unsupported):
            pe_function(pe_dup, 'calc_win_token')

        # Missing export symbol rejected
        with self.assertRaises(Unsupported):
            pe_function(good_pe, 'nonexistent_export')

        # SEH / unwind handler / chained unwind rejected
        for flag_name, flag in (
            ('ehandler', UNW_FLAG_EHANDLER),
            ('uhandler', UNW_FLAG_UHANDLER),
            ('chaininfo', UNW_FLAG_CHAININFO),
        ):
            pe_seh, _ = build_synthetic_pe32plus(
                [('calc_win_token', good_code)],
                pdata_entries=[(0x1000, 0x100A, 0)],
                unwind_flags=flag,
            )
            with self.subTest(seh=flag_name), self.assertRaisesRegex(Unsupported, 'SEH|unwind'):
                pe_function(pe_seh, 'calc_win_token')

        # Pure pdata with flags=0 IS supported
        pe_pdata_ok, _ = build_synthetic_pe32plus(
            [('calc_win_token', good_code)],
            pdata_entries=[(0x1000, 0x100A, 0)],
            unwind_flags=0,
        )
        fn = pe_function(pe_pdata_ok, 'calc_win_token')
        self.assertEqual((fn['symbol'], fn['size']), ('calc_win_token', 10))

        # Conflicting / out-of-file section raw size rejected
        corrupt = bytearray(good_pe)
        sec_off = 0x80 + 24 + 240
        struct.pack_into('<I', corrupt, sec_off + 16, 0xFFFFFF)  # SizeOfRawData overflow
        with self.assertRaises(Unsupported):
            pe_function(bytes(corrupt), 'calc_win_token')

    def test_06_win64_evaluator_fail_closed_negative_instructions_and_bounds(self):
        # Reads edi (SysV register!) instead of ecx -> MUST fail closed
        sysv_body = bytes.fromhex('89f8 c3')  # mov eax, edi; ret
        pe_sysv_body, _ = build_synthetic_pe32plus([('wrong_reg', sysv_body)])
        v, _, _ = self._run_verify(pe_sysv_body, _win64_claim('wrong_reg', 6, 6))
        self.assertEqual(v['status'], 'unsupported')
        self.assertIn('edi', v['reason'])

        # Direct unit checks on Win64 evaluator boundaries
        bad_programs = {
            'iat_call': {0x1000: (0x1006, 'call', 'QWORD PTR [rip+0x100]')},
            'direct_call': {0x1000: (0x1005, 'call', '1010')},
            'syscall': {0x1000: (0x1002, 'syscall', '')},
            'rip_global_read': {0x1000: (0x1006, 'mov', 'eax,DWORD PTR [rip+0x20]')},
            'arbitrary_ptr': {0x1000: (0x1002, 'mov', 'eax,DWORD PTR [rcx]')},
            'simd_xmm': {0x1000: (0x1004, 'addps', 'xmm0,xmm1')},
            'uninit_stack_home': {0x1000: (0x1004, 'mov', 'eax,DWORD PTR [rsp+0x8]')},
            'return_slot_write': {0x1000: (0x1003, 'mov', 'DWORD PTR [rsp],ecx')},
            'unbalanced_stack_ret': {
                0x1000: (0x1004, 'sub', 'rsp,0x20'),
                0x1004: (0x1006, 'mov', 'eax,ecx'),
                0x1006: (0x1007, 'ret', ''),
            },
            'clobbered_callee_saved_rbx': {
                0x1000: (0x1002, 'mov', 'ebx,ecx'),
                0x1002: (0x1004, 'mov', 'eax,ebx'),
                0x1004: (0x1005, 'ret', ''),
            },
            'infinite_loop_step_budget': {
                0x1000: (0x1002, 'jmp', '1000'),
            },
        }
        for label, prog in bad_programs.items():
            with self.subTest(case=label), self.assertRaises(Unsupported):
                evaluate(prog, 0x1000, 6, abi=WIN64_ABI)

        # Target digest tampering fails closed (stat change -> AnalysisStopped; same-stat byte swap -> RecoveryRequired)
        code = bytes.fromhex('6bc107 83c013 83f012 c3')
        pe_bytes, _ = build_synthetic_pe32plus([('calc_win_token', code)])
        target = self.root / 'tamper.exe'
        target.write_bytes(pe_bytes)
        store = EvidenceStore(self.root / 'tamper.sqlite')
        self.addCleanup(store.close)
        master = MasterOrchestrator(target, store, timeout=30)
        ctx = Context(master, 'independent-validator')
        params = _seed_claim(master, _win64_claim('calc_win_token', 6, 47))
        target.write_bytes(pe_bytes[:-1] + b'\xff')
        with self.assertRaises((AnalysisStopped, RecoveryRequired)):
            verify(ctx, params)
        # Even if master.check() passes (e.g. stat signature bypassed), verify() still checks SHA-256 -> RecoveryRequired
        with patch.object(master, 'check', return_value=None), self.assertRaises(RecoveryRequired):
            verify(ctx, params)


class LabIdaClaimsProvenanceTests(unittest.TestCase):
    """LabIda claim budget, provenance, TaskContract separation & narrative regression tests."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which('objdump'):
            raise unittest.SkipTest('objdump absent')

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix='labida-cl-', dir='/tmp' if Path('/tmp').is_dir() else None)
        os.chmod(self._td.name, 0o700)
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        pe_bytes, vas = build_synthetic_pe32plus([
            ('calc_win_token', bytes.fromhex('6bc107 83c013 83f012 c3')),
        ])
        self.pe_path = self.root / 'calc_win_token.exe'
        self.pe_path.write_bytes(pe_bytes)
        self.pe_sha = hashlib.sha256(pe_bytes).hexdigest()
        self.pe_va = hex(vas['calc_win_token'])
        self.machine = 'a' * 32
        self.db_path = r'C:\isolated\calc_win_token.exe.i64'
        self.input_path = r'C:\input\calc_win_token.exe'
        self.instance_id = 'inst-win64-01'

    def _make_lab_ida_env(
        self,
        *,
        functions,
        obs_procedures=('calc_win_token',),
        validation_override=None,
        provenance_target_sha=None,
        obs_instance_id=None,
        target_path=None,
    ):
        target = target_path or self.pe_path
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        val = {
            'database_input_hash_matches': True,
            'database_path_matches': True,
            'instance_pin_matches': True,
            'untrusted_tool_output': True,
            'functional_equivalence_verified': False,
        }
        if validation_override:
            val.update(validation_override)
        provider = Mock(
            allow_open=False,
            targets={sha: self.db_path},
            instances={sha: self.instance_id},
            input_paths={sha: self.input_path},
        )
        provider.client.endpoint = 'http://127.0.0.1:18737/mcp'
        provider.dirty.exists.return_value = False
        provider.query.return_value = {
            'engine': 'ida',
            'operation': 'ida_pseudocode',
            'address': self.pe_va,
            'database': {
                'path': self.db_path,
                'instance_id': obs_instance_id or self.instance_id,
                'opened_by_rea': True,
            },
            'provenance': {
                'source': 'official Hex-Rays IDA MCP',
                'target_sha256': provenance_target_sha or sha,
            },
            'validation': val,
            'limitations': ['Static IDA pseudocode only'],
            'result': {
                'name': 'calc_win_token',
                'address': self.pe_va,
                'text': '__int64 __fastcall calc_win_token(int a1) { return (7 * a1 + 19) ^ 0x12u; }',
                'truncated': False,
            },
        }
        lab = SimpleNamespace(
            engine='lab-win',
            worker_identity={'worker_id': 'b' * 32, 'machine_id': self.machine},
            close=Mock(),
        )
        binding = {'lab_id': 'c' * 32, 'worker': {'os': 'Windows', 'architecture': 'AMD64'}}
        with patch('rea_lab_ida.check_binding'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}):
            tool = LabIda(self.root / 'profile.json', binding, lab, provider, 'ida.service', 8737)
        model = LocalModelAdapter('lmstudio', 'http://127.0.0.1:1234', 'scripted', context=32768, output_tokens=768)
        contract = TaskContract.parse(
            {
                'schema': CONTRACT_V2_SCHEMA,
                'target_sha256': sha,
                'functions': list(functions),
                'observation_procedures': list(obs_procedures),
                'required_engine': 'ida',
                'alternative_engines': [],
            },
            target=sha,
        ).document
        registry = registry_for(tool, model)
        cfg = dict(
            configuration_for(tool, model, 'Analyze calc_win_token', rounds=1, task_contract=contract),
            review_order='analysis_before_critic',
        )
        store = EvidenceStore(self.root / f'labida-{os.urandom(4).hex()}.sqlite')
        self.addCleanup(store.close)
        coord = RunCoordinator(
            target, store, registry, local_authority(registry, self.machine),
            configuration=cfg, budgets={'tokens': 1048576, 'model_calls': 16},
        )
        self.addCleanup(coord.close)
        return tool, model, contract, coord, store, provider

    def test_01_lab_ida_scoped_win64_claims_end_to_end_verified(self):
        funcs = [
            {'procedure': 'calc_win_token', 'arguments': [6]},
            {'procedure': 'calc_win_token', 'arguments': [-3]},
        ]
        tool, model, contract, coord, store, provider = self._make_lab_ida_env(functions=funcs)
        schemas_seen = {}

        def scripted(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            schemas_seen[role] = copy.deepcopy(schema)
            refs = [e['id'] for e in body['evidence']]
            ida_refs = [
                e['id'] for e in body['evidence']
                if e['kind'] in ('static_provider_observation', 'tool_result')
            ]
            claims = []
            if role in ('analyst-review', 'critic'):
                claims = [
                    _win64_claim('calc_win_token', 6, 47, refs=ida_refs),
                    _win64_claim('calc_win_token', -3, -20, refs=ida_refs),
                ]
            return {
                'value': {
                    'rationale': 'calc_win_token(6) returns 47 and calc_win_token(-3) returns -20.',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if role in ('planner', 'analyst') else [],
                    'claims': claims,
                    'assessment': 'sufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model, 'complete', side_effect=scripted):
            report = LlmAnalysis(
                coord.master, model, tool, 'Analyze calc_win_token',
                rounds=1, task_contract=contract, ordered_review=True,
            ).run()

        self.assertEqual(schemas_seen['planner']['properties']['claims']['maxItems'], 0)
        self.assertEqual(schemas_seen['analyst']['properties']['claims']['maxItems'], 0)
        self.assertEqual(schemas_seen['analyst-review']['properties']['claims']['maxItems'], 2)
        self.assertEqual(schemas_seen['critic']['properties']['claims']['maxItems'], 2)
        self.assertEqual(report['status'], 'partial')
        self.assertFalse(report['goal_verified'])
        self.assertTrue(report['task_contract']['coverage']['satisfied'])
        self.assertEqual(report['effective_critic_assessment'], 'scoped_claims_verified')
        self.assertEqual(report['claim_validation']['verified'], 4)
        self.assertEqual(report['claim_validation']['refuted'], 0)
        self.assertEqual(report['claim_validation']['method'], PE_METHOD)
        self.assertTrue(report['narrative']['facts'])
        self.assertFalse(report['narrative']['escalation']['needed'])

        outcomes = store.read(coord.run_id, coord.master.digest, 'model_outcome')
        critic_out = [o['payload'] for o in outcomes if o['payload']['role'] == 'critic'][-1]
        self.assertEqual(critic_out['status'], 'scoped_claims_verified')
        self.assertTrue(critic_out['independent_success'])
        self.assertFalse(critic_out['goal_verified'])

    def test_02_observation_only_functions_empty_never_elevates_to_verified(self):
        tool, model, contract, coord, store, _ = self._make_lab_ida_env(functions=[])
        schemas_seen = {}

        def scripted(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            schemas_seen[role] = copy.deepcopy(schema)
            refs = [e['id'] for e in body['evidence']]
            return {
                'value': {
                    'rationale': 'Observed calc_win_token pseudocode only.',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if role in ('planner', 'analyst') else [],
                    'claims': [],
                    'assessment': 'sufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model, 'complete', side_effect=scripted):
            report = LlmAnalysis(
                coord.master, model, tool, 'Observe calc_win_token only',
                rounds=1, task_contract=contract, ordered_review=True,
            ).run()

        for role in ('planner', 'analyst', 'analyst-review', 'critic'):
            self.assertEqual(schemas_seen[role]['properties']['claims']['maxItems'], 0)
        self.assertTrue(report['task_contract']['coverage']['satisfied'])
        self.assertEqual(report['claim_validation']['verified'], 0)
        self.assertEqual(report['effective_critic_assessment'], 'unverified')
        self.assertFalse(report['goal_verified'])
        outcomes = store.read(coord.run_id, coord.master.digest, 'model_outcome')
        self.assertTrue(outcomes)
        self.assertTrue(all(o['payload']['status'] == 'accepted_unverified' for o in outcomes))
        self.assertTrue(all(o['payload']['independent_success'] is False for o in outcomes))
        self.assertTrue(all(o['payload']['goal_verified'] is False for o in outcomes))

    def test_03_missing_required_claim_prevents_full_acceptance(self):
        funcs = [
            {'procedure': 'calc_win_token', 'arguments': [6]},
            {'procedure': 'calc_win_token', 'arguments': [-3]},
        ]
        tool, model, contract, coord, store, _ = self._make_lab_ida_env(functions=funcs)

        def scripted(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            refs = [e['id'] for e in body['evidence']]
            ida_refs = [e['id'] for e in body['evidence'] if e['kind'] in ('static_provider_observation', 'tool_result')]
            # Only verify x=6, omit x=-3!
            claims = [_win64_claim('calc_win_token', 6, 47, refs=ida_refs)] if role in ('analyst-review', 'critic') else []
            return {
                'value': {
                    'rationale': 'calc_win_token(6) returns 47.',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if role in ('planner', 'analyst') else [],
                    'claims': claims,
                    'assessment': 'sufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model, 'complete', side_effect=scripted):
            report = LlmAnalysis(
                coord.master, model, tool, 'Analyze calc_win_token',
                rounds=1, task_contract=contract, ordered_review=True,
            ).run()

        self.assertFalse(report['task_contract']['coverage']['satisfied'])
        self.assertEqual(report['effective_critic_assessment'], 'insufficient')
        self.assertFalse(report['goal_verified'])
        outcomes = store.read(coord.run_id, coord.master.digest, 'model_outcome')
        critic_out = [o['payload'] for o in outcomes if o['payload']['role'] == 'critic'][-1]
        self.assertFalse(critic_out['independent_success'])
        self.assertNotEqual(critic_out['status'], 'scoped_claims_verified')

    def test_04_wrong_claim_refuted_and_prose_numeric_conflict_caught(self):
        # Case A: Wrong expected_return (48 instead of 47) -> refuted
        funcs = [{'procedure': 'calc_win_token', 'arguments': [6]}]
        tool, model, contract, coord, store, _ = self._make_lab_ida_env(functions=funcs)

        def scripted_wrong(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            refs = [e['id'] for e in body['evidence']]
            ida_refs = [e['id'] for e in body['evidence'] if e['kind'] in ('static_provider_observation', 'tool_result')]
            claims = [_win64_claim('calc_win_token', 6, 48, refs=ida_refs)] if role in ('analyst-review', 'critic') else []
            return {
                'value': {
                    'rationale': 'calc_win_token(6) returns 48.',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if role in ('planner', 'analyst') else [],
                    'claims': claims,
                    'assessment': 'sufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model, 'complete', side_effect=scripted_wrong):
            report = LlmAnalysis(
                coord.master, model, tool, 'Analyze calc_win_token',
                rounds=1, task_contract=contract, ordered_review=True,
            ).run()

        self.assertGreaterEqual(report['claim_validation']['refuted'], 1)
        self.assertEqual(report['claim_validation']['verified'], 0)
        self.assertEqual(report['effective_critic_assessment'], 'insufficient')
        outcomes = store.read(coord.run_id, coord.master.digest, 'model_outcome')
        critic_out = [o['payload'] for o in outcomes if o['payload']['role'] == 'critic'][0]
        self.assertEqual(critic_out['status'], 'refuted')
        self.assertFalse(critic_out['independent_success'])

        # Case B: Verified claim (47) but contradictory prose ("calc_win_token(6) returns 48") -> narrative_withheld
        tool2, model2, contract2, coord2, store2, _ = self._make_lab_ida_env(functions=funcs)

        def scripted_prose_conflict(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            refs = [e['id'] for e in body['evidence']]
            ida_refs = [e['id'] for e in body['evidence'] if e['kind'] in ('static_provider_observation', 'tool_result')]
            claims = [_win64_claim('calc_win_token', 6, 47, refs=ida_refs)] if role in ('analyst-review', 'critic') else []
            return {
                'value': {
                    'rationale': 'calc_win_token(6) returns 48.' if role == 'critic' else 'calc_win_token(6) returns 47.',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if role in ('planner', 'analyst') else [],
                    'claims': claims,
                    'assessment': 'sufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool2, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model2, 'complete', side_effect=scripted_prose_conflict):
            report2 = LlmAnalysis(
                coord2.master, model2, tool2, 'Analyze calc_win_token',
                rounds=1, task_contract=contract2, ordered_review=True,
            ).run()

        self.assertTrue(report2['narrative']['escalation']['needed'])
        self.assertEqual(report2['effective_critic_assessment'], 'narrative_withheld')
        audits = store2.read(coord2.run_id, coord2.master.digest, 'narrative_audit')
        self.assertTrue(any(f['kind'] == 'numeric_conflict' for a in audits for f in a['payload']['findings']))

    def test_05_mismatched_digest_instance_stale_and_budget_limits_fail_closed(self):
        funcs = [{'procedure': 'calc_win_token', 'arguments': [6]}]
        # 1) database_input_hash_matches = False -> claims stay closed (maxItems=0)
        tool, model, contract, coord, store, _ = self._make_lab_ida_env(
            functions=funcs,
            validation_override={'database_input_hash_matches': False},
        )
        seen_max = {}

        def scripted_no_claims(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            role = body['role']
            seen_max[role] = schema['properties']['claims']['maxItems']
            refs = [e['id'] for e in body['evidence']]
            return {
                'value': {
                    'rationale': 'Observed',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if role in ('planner', 'analyst') else [],
                    'claims': [],
                    'assessment': 'insufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model, 'complete', side_effect=scripted_no_claims):
            LlmAnalysis(coord.master, model, tool, 'Check mismatch', rounds=1, task_contract=contract, ordered_review=True).run()
        self.assertEqual(seen_max['analyst-review'], 0)
        self.assertEqual(seen_max['critic'], 0)

        # 2) Wrong instance_id in observation -> claims stay closed (maxItems=0) AND direct verify refused
        tool2, model2, contract2, coord2, store2, _ = self._make_lab_ida_env(
            functions=funcs,
            obs_instance_id='wrong-instance-99',
        )
        seen_max2 = {}

        def scripted_no_claims2(messages, schema, **kw):
            body = json.loads(messages[-1]['content'])
            seen_max2[body['role']] = schema['properties']['claims']['maxItems']
            refs = [e['id'] for e in body['evidence']]
            return {
                'value': {
                    'rationale': 'Observed',
                    'hypotheses': [],
                    'evidence_refs': refs,
                    'actions': [{'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'}]
                    if body['role'] in ('planner', 'analyst') else [],
                    'claims': [],
                    'assessment': 'insufficient',
                },
                'model': 'scripted',
                'usage': {},
                'transport': {'provider': 'scripted'},
            }

        with patch.object(tool2, 'bind'), patch.object(LabIda, '_forward', return_value={'unit': 'ida.service'}), \
                patch.object(model2, 'complete', side_effect=scripted_no_claims2):
            LlmAnalysis(coord2.master, model2, tool2, 'Check wrong instance', rounds=1, task_contract=contract2, ordered_review=True).run()
        self.assertEqual(seen_max2['critic'], 0)

        # Direct rea_claims.verify() bypass with wrong instance observation MUST raise RecoveryRequired
        obs_row = store2.read(coord2.run_id, coord2.master.digest, 'static_provider_observation')[0]
        c_bypass = _win64_claim('calc_win_token', 6, 47, refs=[obs_row['id']])
        src_bypass = coord2.master.record(
            'critic',
            'agent_decision',
            {
                'role': 'critic',
                'lab_context': tool2.static_context,
                'decision': dict(
                    rationale='Bypass attempt',
                    hypotheses=[],
                    actions=[],
                    assessment='sufficient',
                    evidence_refs=[obs_row['id']],
                    claims=[c_bypass],
                ),
            },
            [obs_row['id']],
        )
        with self.assertRaises(RecoveryRequired):
            verify(Context(coord2.master, 'independent-validator'), dict(source_decision=src_bypass, index=0, claim=c_bypass))

        # 3) Per-decision maxItems<=3 cap even when TaskContract has 4 functions
        four_funcs = [{'procedure': 'calc_win_token', 'arguments': [x]} for x in (6, 0, 10, -3)]
        tool3, model3, contract3, coord3, _, _ = self._make_lab_ida_env(functions=four_funcs)
        loop3 = LlmAnalysis(coord3.master, model3, tool3, 'Budget cap', rounds=1, task_contract=contract3, ordered_review=True)
        self.assertEqual(loop3.schema['properties']['claims']['maxItems'], 3)

        # 4) Conflicting / stale observations for same procedure -> claims stay closed & direct verify refused
        tool_stale, model_stale, contract_stale, coord_stale, store_stale, _ = self._make_lab_ida_env(functions=funcs)
        comp_id1 = {
            'run_id': coord_stale.run_id, 'task_id': 't1', 'target_sha256': self.pe_sha,
            'operation': IDA_OP, 'procedure': 'calc_win_token', 'lab': tool_stale.static_context,
            'database': {'path': self.db_path, 'instance': self.instance_id, 'input_path': self.input_path},
            'route': tool_stale.route,
        }
        obs1 = {
            'engine': 'ida', 'operation': 'ida_pseudocode', 'address': self.pe_va,
            'database': {'path': self.db_path, 'instance_id': self.instance_id},
            'provenance': {'target_sha256': self.pe_sha},
            'validation': {'database_input_hash_matches': True, 'database_path_matches': True, 'instance_pin_matches': True},
            'result': {'name': 'calc_win_token', 'address': self.pe_va, 'text': 'return (7*x+19)^0x12;'},
        }
        c1 = coord_stale.master.record('lab', 'lab_ida_completion', {'identity': comp_id1, 'operation_id': fingerprint(comp_id1), 'result_sha256': fingerprint(obs1)})
        o1 = coord_stale.master.record('lab', 'static_provider_observation', obs1, [c1])
        t1 = coord_stale.master.record('lab', 'tool_result', {
            'action': {'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'},
            'status': 'observed',
            'limitations': [],
            'result': dict(obs1, evidence_ref=o1, lab_operation={'identity': comp_id1, 'operation_id': fingerprint(comp_id1), 'result_sha256': fingerprint(obs1)}),
            'task_binding': {'contract_sha256': TaskContract.parse(contract_stale).digest, 'target_sha256': self.pe_sha},
        }, [c1, o1])
        # Second conflicting observation for the same procedure with different text
        comp_id2 = dict(comp_id1, task_id='t2')
        obs2 = copy.deepcopy(obs1)
        obs2['result']['text'] = 'return (7*x+99)^0x12;'
        c2 = coord_stale.master.record('lab', 'lab_ida_completion', {'identity': comp_id2, 'operation_id': fingerprint(comp_id2), 'result_sha256': fingerprint(obs2)})
        o2 = coord_stale.master.record('lab', 'static_provider_observation', obs2, [c2])
        coord_stale.master.record('lab', 'tool_result', {
            'action': {'operation': 'ida_pseudocode', 'procedure': 'calc_win_token'},
            'status': 'observed',
            'limitations': [],
            'result': dict(obs2, evidence_ref=o2, lab_operation={'identity': comp_id2, 'operation_id': fingerprint(comp_id2), 'result_sha256': fingerprint(obs2)}),
            'task_binding': {'contract_sha256': TaskContract.parse(contract_stale).digest, 'target_sha256': self.pe_sha},
        }, [c2, o2])
        loop_stale = LlmAnalysis(coord_stale.master, model_stale, tool_stale, 'Stale check', rounds=1, task_contract=contract_stale, ordered_review=True)
        stale_max = []

        def capture_stale(messages, schema, **kw):
            stale_max.append(schema['properties']['claims']['maxItems'])
            refs = [e['id'] for e in json.loads(messages[-1]['content'])['evidence']]
            return {
                'value': dict(rationale='Stale check', hypotheses=[], evidence_refs=refs, actions=[], claims=[], assessment='insufficient'),
                'model': 'scripted', 'usage': {}, 'transport': {'provider': 'scripted'},
            }

        with patch.object(model_stale, 'complete', side_effect=capture_stale):
            loop_stale.decide('critic', 'Check stale conflict')
        self.assertEqual(stale_max, [0])

        # Direct verify citing conflicting observation fails closed with RecoveryRequired
        c_stale = _win64_claim('calc_win_token', 6, 47, refs=[t1])
        src_stale = coord_stale.master.record('critic', 'agent_decision', {
            'role': 'critic', 'lab_context': tool_stale.static_context,
            'decision': dict(rationale='Stale bypass', hypotheses=[], actions=[], assessment='sufficient', evidence_refs=[t1], claims=[c_stale]),
        }, [t1])
        with self.assertRaises(RecoveryRequired):
            verify(Context(coord_stale.master, 'independent-validator'), dict(source_decision=src_stale, index=0, claim=c_stale))

        # 5) Per-run 16-verdict budget closes schema claims (maxItems=0)
        for i in range(16):
            coord3.master.record('fixture', 'claim_verdict', {
                'target_sha256': self.pe_sha,
                'claim': _win64_claim('calc_win_token', 6, 47, refs=[1]),
                'status': 'unsupported', 'observed_return': None, 'reason': 'budget fixture',
                'method': PE_METHOD, 'scope': 'fixture', 'source_decision': 1, 'fixture': i,
            })
        seen_budget = []

        def capture_budget(messages, schema, **kw):
            seen_budget.append(schema['properties']['claims']['maxItems'])
            refs = [e['id'] for e in json.loads(messages[-1]['content'])['evidence']]
            return {
                'value': dict(rationale='Budget check', hypotheses=[], evidence_refs=refs, actions=[], claims=[], assessment='insufficient'),
                'model': 'scripted', 'usage': {}, 'transport': {'provider': 'scripted'},
            }

        with patch.object(model3, 'complete', side_effect=capture_budget):
            loop3.decide('critic', 'Check budget')
        self.assertEqual(seen_budget, [0])


class AfUnixAndPosixChannelBoundaryTests(unittest.TestCase):
    """TEST-AFUNIX-TMPDIR-01 & AUDIT-FINDING-01: PosixChannel.listen bounds, unicode, no leak, long TMPDIR."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix='afunix-', dir='/tmp' if Path('/tmp').is_dir() else None)
        os.chmod(self._td.name, 0o700)
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.storage = PosixStorage()
        self.channel = PosixChannel(self.storage)

    def test_01_listen_enforces_exact_107_byte_utf8_boundary_without_leaks(self):
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(self.rfile.readline(64))

        class Mixin:
            pass

        # Exact 107-byte raw path (Linux sockaddr_un.sun_path usable max) -> succeeds, 0o600 socket, roundtrips cleanly
        base_str = str(self.root) + '/'
        pad_len = MAX_UNIX_SOCKET_PATH_BYTES - len(base_str.encode('utf-8')) - len('/s')
        self.assertGreater(pad_len, 1)
        exact_dir = self.root / ('a' * pad_len)
        exact_sock = exact_dir / 's'
        self.assertEqual(len(str(exact_sock).encode('utf-8')), MAX_UNIX_SOCKET_PATH_BYTES)
        endpoint = 'unix:' + str(exact_sock)
        server, cleanup = self.channel.listen(endpoint, Handler, Mixin)
        th = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
        th.start()
        try:
            self.assertEqual(stat.S_IMODE(exact_sock.lstat().st_mode), 0o600)
            self.assertEqual(self.channel.request(endpoint, b'ping', 2, 64), b'ping\n')
        finally:
            server.shutdown()
            server.server_close()
            th.join(timeout=2)
            cleanup()
        self.assertFalse(exact_sock.exists())

        # 108-byte ASCII path -> raises ValueError BEFORE creating parent directory (no orphan!)
        over_dir = self.root / ('b' * (pad_len + 1))
        over_sock = over_dir / 's'
        self.assertEqual(len(str(over_sock).encode('utf-8')), MAX_UNIX_SOCKET_PATH_BYTES + 1)
        with self.assertRaisesRegex(ValueError, f'{MAX_UNIX_SOCKET_PATH_BYTES}-byte limit'):
            self.channel.listen('unix:' + str(over_sock), Handler, Mixin)
        self.assertFalse(over_dir.exists())
        self.assertFalse(over_sock.exists())

        # Multi-byte Unicode path (<107 chars, >107 UTF-8 bytes) -> raises ValueError with ZERO dir leak
        uni_segment = 'ğüşıöç' * 12  # 72 chars, 144 UTF-8 bytes
        uni_dir = self.root / uni_segment
        uni_sock = uni_dir / 's'
        self.assertLess(len(str(uni_sock)), MAX_UNIX_SOCKET_PATH_BYTES)
        self.assertGreater(len(str(uni_sock).encode('utf-8')), MAX_UNIX_SOCKET_PATH_BYTES)
        with self.assertRaisesRegex(ValueError, 'UTF-8 bytes'):
            self.channel.listen('unix:' + str(uni_sock), Handler, Mixin)
        self.assertFalse(uni_dir.exists())

        # Invalid endpoints (empty, NUL, non-unix) -> fail closed
        for bad in ('tcp:127.0.0.1:1', 'unix:', 'unix:/tmp/bad\x00sock'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.channel.listen(bad, Handler, Mixin)
            with self.subTest(req_bad=bad), self.assertRaises(ValueError):
                self.channel.request(bad, b'x', 1, 16)

        # control_endpoint falls back safely on long roots and keeps short roots
        short_ep = self.channel.control_endpoint(self.root, 'a' * 32)
        self.assertTrue(short_ep.startswith('unix:' + str(self.root)))
        self.assertLessEqual(len(short_ep.encode('utf-8')), 100)
        long_ep = self.channel.control_endpoint(self.root / ('z' * 85), 'b' * 32)
        self.assertEqual(long_ep, 'unix:/tmp/rea-lab-' + ('b' * 32) + '/worker.sock')
        self.assertLessEqual(len(long_ep[5:].encode('utf-8')), MAX_UNIX_SOCKET_PATH_BYTES)

    def test_02_long_tmpdir_regression_for_gui_launch_and_stage6e_r2_fixtures(self):
        long_tmp = self.root / ('long-harness-tmpdir-' + 't' * 70)
        long_tmp.mkdir(mode=0o700)
        self.assertGreater(len(str(long_tmp)), 85)
        env = dict(
            os.environ,
            TMPDIR=str(long_tmp),
            PYTHONPATH=str(ROOT / 'app'),
            QT_QPA_PLATFORM='offscreen',
        )
        for test_name in (
            'tests.test_antigravity_account_selection.AntigravityGuiLoginLaunchTests.test_18_aud04_x11_socket_dir_validation_and_wrapper_terminal_flags',
            'tests.test_stage6e_r2_disposable_lab_full_guest.Stage6ER2DisposableLabFullGuestTests.test_01_disposable_lab_full_guest_linux_end_to_end_without_verifier_ceremony',
        ):
            with self.subTest(test_name=test_name):
                proc = subprocess.run(
                    [sys.executable, '-m', 'unittest', test_name],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")


class SqliteExportHarnessTests(unittest.TestCase):
    """AUDIT-FINDING-02: Read-only schema-accurate SQLite export harness positive & negative tests."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix='sqlexp-', dir='/tmp' if Path('/tmp').is_dir() else None)
        os.chmod(self._td.name, 0o700)
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)

    def _create_valid_db(self) -> tuple[Path, str, str]:
        db_path = self.root / f'state-{os.urandom(4).hex()}.sqlite'
        target = self.root / 'sample.bin'
        if not target.exists():
            target.write_bytes(b'benign-export-fixture')
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        store = EvidenceStore(db_path)
        coord = None
        try:
            reg = registry_for()
            cfg = {'workflow': 'rea.goal-static/1', 'goal': 'Export harness verification'}
            coord = RunCoordinator(target, store, reg, local_authority(reg), configuration=cfg, window_seconds=30)
            run_id = coord.run_id
            ev1 = coord.master.record('operator', 'task_contract', {'ok': True})
            coord.journal.event(run_id, 'task-1', 'lab_ida_mcp_call', {'phase': 'completed', 'ref': ev1})
            coord.close(completed=True)
        finally:
            if coord is not None:
                coord.close()
            store.close()
        return db_path, run_id, sha

    def test_01_fresh_sqlite_read_only_export_and_cli_exit_zero(self):
        db_path, run_id, sha = self._create_valid_db()
        before = hashlib.sha256(db_path.read_bytes()).hexdigest()
        out_dir = self.root / 'exported'
        rc = export_main([
            '--state-db', str(db_path),
            '--out-dir', str(out_dir),
            '--expected-run-id', run_id,
            '--expected-target-sha256', sha,
        ])
        self.assertEqual(rc, 0)
        self.assertEqual(hashlib.sha256(db_path.read_bytes()).hexdigest(), before)
        summary = json.loads((out_dir / 'summary.json').read_text(encoding='utf-8'))
        ev_chain = json.loads((out_dir / 'sqlite-evidence-chain.json').read_text(encoding='utf-8'))
        events = json.loads((out_dir / 'sqlite-durable-events.json').read_text(encoding='utf-8'))
        self.assertEqual(summary['sqlite_integrity'], 'ok')
        self.assertEqual(summary['state_sqlite_sha256'], before)
        self.assertEqual(summary['table_counts']['evidence'], 1)
        self.assertGreaterEqual(summary['table_counts']['durable_events'], 2)
        self.assertIn('timestamp_ns', ev_chain[0])
        self.assertTrue(any(e['event'] == 'lab_ida_mcp_call' for e in events))
        self.assertIn('utc', events[-1])

    def test_02_archived_sqlite_read_only_export_preserves_hash(self):
        if not ARCHIVE_SQLITE.is_file():
            self.skipTest('Archived Windows LAB state.sqlite absent on this machine')
        before = hashlib.sha256(ARCHIVE_SQLITE.read_bytes()).hexdigest()
        self.assertEqual(before, ARCHIVE_SQLITE_SHA)
        out_dir = self.root / 'archive-export'
        result = export_run_sqlite(
            ARCHIVE_SQLITE,
            out_dir,
            expected_run_id='fd26081cd4234cc0a850fe256714c922',
            expected_target_sha256=ARCHIVE_PE_SHA,
        )
        self.assertEqual(hashlib.sha256(ARCHIVE_SQLITE.read_bytes()).hexdigest(), ARCHIVE_SQLITE_SHA)
        counts = result['summary']['table_counts']
        self.assertEqual(counts['durable_runs'], 1)
        self.assertEqual(counts['durable_tasks'], 11)
        self.assertEqual(counts['evidence'], 66)
        self.assertEqual(counts['durable_events'], 74)
        self.assertEqual(result['summary']['sqlite_integrity'], 'ok')

    def test_03_failed_export_integrity_schema_digest_and_write_errors_fail_closed(self):
        # 1) Corrupt SQLite file -> fails closed
        bad_db = self.root / 'corrupt.sqlite'
        bad_db.write_bytes(b'not a valid sqlite database' * 10)
        with self.assertRaises(SqliteExportError):
            export_run_sqlite(bad_db)
        self.assertNotEqual(export_main(['--state-db', str(bad_db)]), 0)

        # 2) Missing required tables/columns -> fails closed
        partial_db = self.root / 'partial.sqlite'
        conn = sqlite3.connect(partial_db)
        conn.execute('CREATE TABLE evidence (id INTEGER PRIMARY KEY, created TEXT)')
        conn.commit()
        conn.close()
        with self.assertRaises(SqliteExportError):
            export_run_sqlite(partial_db)

        # 3) Tampered evidence payload digest -> fails closed
        db_path, run_id, sha = self._create_valid_db()
        conn = sqlite3.connect(db_path)
        conn.execute("UPDATE evidence SET payload = '{\"tampered\":true}' WHERE id = 1")
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(SqliteExportError, 'integrity mismatch'):
            export_run_sqlite(db_path)

        # 4) Mismatched expected_run_id / expected_target_sha256 -> fails closed
        db_ok, run_ok, sha_ok = self._create_valid_db()
        with self.assertRaises(SqliteExportError):
            export_run_sqlite(db_ok, expected_run_id='00' * 16)
        with self.assertRaises(SqliteExportError):
            export_run_sqlite(db_ok, expected_target_sha256='0' * 64)

        # 5) Output path is a regular file (cannot mkdir/write) -> fails closed, non-zero exit
        blocker = self.root / 'file-not-dir'
        blocker.write_text('block', encoding='utf-8')
        with self.assertRaises(SqliteExportError):
            export_run_sqlite(db_ok, out_dir=blocker)
        self.assertNotEqual(export_main(['--state-db', str(db_ok), '--out-dir', str(blocker)]), 0)


if __name__ == '__main__':
    unittest.main()
