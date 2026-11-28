#!/usr/bin/env python3
"""Deterministic, receipt-backed per-role model evaluation harness (Phase 1).

Reuses the real AnkaRe orchestration stack (LlmAnalysis, RoleModels,
rea.role-policy/2 validate_policy/make_roles, RunCoordinator, EvidenceStore,
LabInterventionTools, X64DbgGuiController, and rea_lab_os_context).

Scope and honesty invariants:
- Default execution mode is deterministic ``fixture_replay`` with zero network
  or cloud inference calls. Cloud profiles may be validated and simulated in
  fixture_replay mode ONLY when explicitly authorized, and are always classified
  honestly as ``simulated_cloud=True, live_inference=False``.
- Harness readiness checks are strictly distinguished from actual model
  tournament results (``tournament_results_claimed=False``, ``tournament_winner=None``).
- Never silently switches providers/models on quota loss, timeout, auth failure,
  or context exhaustion. Optional fallback is OFF by default and local-only
  unless explicitly authorized.
- Never silently averages metrics across incomparable setups.
- Preserves honest status: bounded owned-fixture closure never claims
  ``goal_verified=True`` or general whole-program equivalence.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from rea_decision_repair import validate_decision
from rea_durable_analysis import configuration_for, local_authority, registry_for
from rea_lab_os_context import (
    build_guest_os_context,
    canonical_guest_os_identity,
    classify_windows_version,
    require_guest_os_adapter,
)
from rea_lab_tools import LabInterventionTools, template_sha256
from rea_lab_x64dbg_gui import (
    ECHO as GUI_ECHO,
    GUI_RESPONSE_SCHEMA,
    GUI_VERSION,
    X64DBG_GUI_SESSION_OPS,
    broker_sha256,
    ctl_template_sha256,
)
from rea_llm_orchestration import LlmAnalysis
from rea_model_adapter import LocalModelAdapter
from rea_model_capabilities import LEGACY, enrich_profile
from rea_operations import fingerprint
from rea_orchestrator import EvidenceStore
from rea_quality_routing import register_routing_operations
from rea_role_policy import AUTHORITY, ROLES, SCHEMA as ROLE_POLICY_SCHEMA, make_roles, validate_policy
from rea_run_coordinator import RunCoordinator
from rea_task_store import RecoveryRequired


SCHEMA = 'rea.role-model-evaluation/1'
EVAL_ROLES = ('planner', 'analyst', 'analyst-review', 'critic')
LOCAL_PROVIDERS = frozenset(('ollama', 'lmstudio'))
CLOUD_PROVIDERS = frozenset(('chatgpt', 'gemini', 'antigravity'))
LOCAL_16KB_CONTEXT = 16384
LOCAL_DEFAULT_OUTPUT_TOKENS = 1024
LOCAL_FRAMING_RESERVE = 256
LOCAL_16KB_HARD_ENVELOPE = LOCAL_16KB_CONTEXT - LOCAL_DEFAULT_OUTPUT_TOKENS - LOCAL_FRAMING_RESERVE  # 15104
LOCAL_16KB_GUI_REPAIR_HEADROOM = 640

FIXTURE_SID = 'S-1-5-21-1379034574-4034323502-3903627102-1001'
FIXTURE_TOKEN = 'a1b2c3d4e5f60718293a4b5c'
FIXTURE_PLUGIN_SHA = '1' * 64
FIXTURE_EXE_SHA = '2' * 64
FIXTURE_OWNED_SHA = '3' * 64
FIXTURE_OWNED_PATH = (
    r'C:\Users\rea-lab\AppData\Local\Temp\REA-X64DBG-GUI-'
    + FIXTURE_TOKEN + r'\fixture\owned_benign_fixture.exe'
)
FIXTURE_X64_PATH = (
    r'C:\Users\rea-lab\AppData\Local\Temp\REA-X64DBG-GUI-'
    + FIXTURE_TOKEN + r'\runtime\x64dbg.exe'
)

FIXTURES = {
    'x64dbg_gui_branch_taken_add_v1': {
        'fixture_id': 'x64dbg_gui_branch_taken_add_v1',
        'description': (
            'Deterministic 4-round Session 1 x64dbg GUI workflow (taken_add branch: '
            'rea_gui_fixture_eval(7, 3) -> 0x18) with model-originated cleanup and Critic closure.'
        ),
        'branch_variant': 'taken_add',
        'aslr_base': 0x7ff6a1000000,
        'expected_bp_offset': 0x1017,
        'expected_post_step_rax': '0x18',
        'rounds': 4,
        'goal': (
            'Inspect and debug the owned benign fixture in Session 1 x64dbg GUI: '
            'start session, load fixture, inspect registers and disassembly, set breakpoint on '
            'the observed arithmetic instruction, continue to hit, step once, inspect post-step '
            'registers, remove breakpoint, and execute x64dbg_gui_stop_and_cleanup.'
        ),
        'target_bytes_hex': (b'MZ' + b'ANKARE_FIXTURE_TAKEN_ADD_V1_' * 5).hex(),
    },
    'x64dbg_gui_branch_counterfactual_sub_v1': {
        'fixture_id': 'x64dbg_gui_branch_counterfactual_sub_v1',
        'description': (
            'Counterfactual 4-round Session 1 x64dbg GUI workflow (counterfactual_sub branch: '
            'rea_gui_fixture_eval(1, 4) -> 0xffffffffffffffff) at distinct ASLR base.'
        ),
        'branch_variant': 'counterfactual_sub',
        'aslr_base': 0x7ff6b2200000,
        'expected_bp_offset': 0x1017,
        'expected_post_step_rax': '0xffffffffffffffff',
        'rounds': 4,
        'goal': (
            'Inspect and debug the owned benign counterfactual fixture in Session 1 x64dbg GUI: '
            'start session, load fixture, inspect registers and disassembly, set breakpoint on '
            'the observed arithmetic instruction, continue to hit, step once, inspect post-step '
            'registers, remove breakpoint, and execute x64dbg_gui_stop_and_cleanup.'
        ),
        'target_bytes_hex': (b'MZ' + b'ANKARE_FIXTURE_CF_SUB_V1____' * 5).hex(),
    },
}


def fixture_spec(fixture_id: str) -> dict:
    if fixture_id not in FIXTURES:
        raise ValueError(f'Unknown evaluation fixture_id: {fixture_id!r}; expected one of {sorted(FIXTURES)}')
    spec = copy.deepcopy(FIXTURES[fixture_id])
    spec['fixture_sha256'] = fingerprint({k: v for k, v in spec.items() if k != 'fixture_sha256'})
    return spec


def make_local_ollama_profile(model='gemma4:12b', *, base='http://127.0.0.1:11434',
                              context=16384, digest='sha256:fixture-ollama') -> dict:
    return enrich_profile(dict(
        provider='ollama',
        base=base,
        model=model,
        context=context,
        digest=digest,
    ))


def make_local_lmstudio_profile(model='gemma4-12b', *, base='http://127.0.0.1:1234',
                                context=16384, quantization=None) -> dict:
    prof = dict(
        provider='lmstudio',
        base=base,
        model=model,
        context=context,
        runtime={'id': model, 'config': {'context_length': context}},
    )
    if quantization is not None:
        from rea_model_capabilities import local_snapshot
        snap = local_snapshot(model, prof['runtime'], quantization=quantization, maximum=context)
        prof.update(
            transport=snap['transport'],
            capability_snapshot=snap,
            capability_sha256=fingerprint(snap),
        )
        return enrich_profile(prof)
    return enrich_profile(prof)


def make_cloud_gemini_profile(model='gemini-2.5-pro', *, context=65536, api_key_env='GEMINI_API_KEY') -> dict:
    return enrich_profile(dict(
        provider='gemini',
        base=None,
        model=model,
        context=context,
        api_key_env=api_key_env,
    ))


def make_cloud_chatgpt_profile(auth_directory, model='gpt-5.4', *, context=32768,
                               account_id='acct-eval-fixture') -> dict:
    return enrich_profile(dict(
        provider='chatgpt',
        base=None,
        model=model,
        context=context,
        account=dict(account_id=account_id, plan_type='plus', plan_enabled=True),
        auth_directory=str(Path(auth_directory).resolve()),
        proof=None,
    ))


def build_evaluation_role_policy(
    target_sha256: str,
    role_profiles: dict[str, dict],
    *,
    granted_roles=('analyst',),
    calls_per_role: dict[str, int] | int = 5,
    allow_cloud: bool = False,
    transfer: dict | None = None,
    auto_fallback: bool = False,
    fallback_profiles: list[dict] | tuple[dict, ...] = (),
    allow_cloud_fallback: bool = False,
    allow_ollama_load: bool = False,
) -> dict:
    """Build and validate a pinned rea.role-policy/2 document for evaluation.

    Enforces:
    - Explicit per-role pinning for planner, analyst, analyst-review, critic.
    - No unapproved cloud profiles (requires allow_cloud=True AND explicit transfer grants).
    - Default auto_fallback=False; optional fallback is local-only unless allow_cloud_fallback=True.
    - Real rea_role_policy.validate_policy() schema validation.
    """
    missing_roles = [r for r in EVAL_ROLES if r not in role_profiles]
    if missing_roles:
        raise ValueError(f'Missing pinned profiles for evaluation roles: {missing_roles}')

    normalized_roles = {}
    profiles = {}
    for role in ROLES:
        raw_prof = role_profiles.get(role) or role_profiles['planner']
        prof = enrich_profile(raw_prof) if 'capability_snapshot' not in raw_prof else copy.deepcopy(raw_prof)
        if prof['provider'] in CLOUD_PROVIDERS and not allow_cloud:
            raise ValueError(
                f"Cloud profile {prof['provider']}/{prof['model']} for role {role!r} refused: "
                'explicit operator cloud authorization (allow_cloud=True) is required'
            )
        pid = fingerprint(prof)
        profiles[pid] = prof
        if isinstance(calls_per_role, dict):
            role_calls = int(calls_per_role.get(role, 5 if role in EVAL_ROLES else 1))
        else:
            role_calls = int(calls_per_role) if role in EVAL_ROLES else 1
        normalized_roles[role] = dict(
            profile=pid,
            mode='manual',
            locked=True,
            reasoning=copy.deepcopy(LEGACY),
            calls=role_calls,
            full_intervention=(role in granted_roles),
            rule='manual-pinned',
        )

    grant = copy.deepcopy(AUTHORITY)
    grant['full_intervention'] = any(r['full_intervention'] for r in normalized_roles.values())

    if transfer is None:
        tx = dict(allow_goal=False, allow_excerpts=False, allow_task_scope=False)
    else:
        tx = copy.deepcopy(transfer)

    doc = dict(
        schema=ROLE_POLICY_SCHEMA,
        target_sha256=target_sha256,
        roles=normalized_roles,
        profiles=profiles,
        authority=grant,
        transfer=tx,
    )

    if auto_fallback:
        if not fallback_profiles:
            raise ValueError('auto_fallback=True requires at least one explicitly selected fallback profile')
        fb_ids = []
        for raw_fb in fallback_profiles:
            fb_prof = enrich_profile(raw_fb) if 'capability_snapshot' not in raw_fb else copy.deepcopy(raw_fb)
            if fb_prof['provider'] in CLOUD_PROVIDERS:
                if not allow_cloud or not allow_cloud_fallback:
                    raise ValueError(
                        f"Cloud fallback profile {fb_prof['provider']}/{fb_prof['model']} refused: "
                        'optional fallback is local-only by default'
                    )
            elif fb_prof['provider'] not in LOCAL_PROVIDERS:
                raise ValueError(f"Unsupported fallback provider: {fb_prof['provider']!r}")
            fb_id = fingerprint(fb_prof)
            profiles[fb_id] = fb_prof
            fb_ids.append(fb_id)
        fb_doc = dict(auto_fallback=True, profiles=fb_ids)
        if allow_ollama_load:
            fb_doc['allow_ollama_load'] = True
        doc['fallback'] = fb_doc
    elif fallback_profiles:
        raise ValueError('fallback_profiles provided while auto_fallback=False; enable auto_fallback explicitly')
    elif allow_ollama_load:
        doc['fallback'] = dict(auto_fallback=False, profiles=[], allow_ollama_load=True)

    return validate_policy(doc, target_sha256)


class _DeterministicSshTransport:
    """In-memory deterministic LAB SSH transport for fixture evaluation (zero network)."""

    def __init__(self, host_name='EVAL-WIN10-LAB'):
        self.calls = []
        self.host_name = host_name
        self.template_sha256 = template_sha256()

    def invoke(self, operation, operation_id, parameters, **kw):
        self.calls.append(dict(operation=operation, operation_id=operation_id, parameters=copy.deepcopy(parameters)))
        raise RuntimeError(f'Unexpected non-GUI SSH tool invocation in fixture harness: {operation}')


class StatefulGuiFixtureTransport:
    """Self-contained deterministic Session 1 x64dbg GUI transport satisfying real attestation."""

    def __init__(self, *, aslr_base=0x7ff6a1000000, branch_variant='taken_add',
                 gui_ready=True, session_state='active_unlocked',
                 user_sid=FIXTURE_SID, fail_with=None, mutate_response=None):
        self.calls = []
        self.fail_with = fail_with
        self.mutate_response = mutate_response
        self.gui_ready = gui_ready
        self.session_state = session_state
        self.user_sid = user_sid
        self.debugger_session_id = 1
        self.created_filetime = 134398046338516286
        self.ctl_sha256 = ctl_template_sha256()
        self.broker_sha256 = broker_sha256()

        self.base = int(aslr_base)
        self.entry_rip = self.base + 0x1010
        self.rip = self.entry_rip
        self.branch_variant = branch_variant
        self.pause_seq = 0
        self.breakpoints = set()
        self.rax = 0x0
        self.rcx = 0x7 if branch_variant == 'taken_add' else 0x1
        self.rdx = 0x3 if branch_variant == 'taken_add' else 0x4
        self.rsp = 0x14fe00
        self.loaded = False
        self.closed = False

        if branch_variant == 'taken_add':
            self.program = [
                (self.entry_rip + 0x0, 3, '4889cb', 'mov rbx, rcx', False, False),
                (self.entry_rip + 0x3, 4, '486bc103', 'imul rax, rcx, 0x3', False, False),
                (self.entry_rip + 0x7, 3, '4801d0', 'add rax, rdx', False, False),
                (self.entry_rip + 0xa, 1, 'c3', 'ret', False, False),
            ]
        elif branch_variant == 'counterfactual_sub':
            self.program = [
                (self.entry_rip + 0x0, 3, '4889cb', 'mov rbx, rcx', False, False),
                (self.entry_rip + 0x3, 4, '486bc103', 'imul rax, rcx, 0x3', False, False),
                (self.entry_rip + 0x7, 3, '4829d0', 'sub rax, rdx', False, False),
                (self.entry_rip + 0xa, 1, 'c3', 'ret', False, False),
            ]
        else:
            raise ValueError(f'Unsupported branch_variant: {branch_variant!r}')

    def _insn_at(self, addr):
        for row in self.program:
            if row[0] == addr:
                return row
        return self.program[-1]

    def _debugger_doc(self):
        return dict(
            pid=4136,
            created_filetime=self.created_filetime,
            session_id=self.debugger_session_id,
            user_sid=self.user_sid,
            exe_path=FIXTURE_X64_PATH,
            plugin_path=FIXTURE_X64_PATH.replace('x64dbg.exe', r'plugins\rea_x64dbg_gui_ipc.dp64'),
            plugin_sha256=FIXTURE_PLUGIN_SHA,
            hwnd=196994,
            window_title='x64dbg [Elevated]',
            window_visible=True,
            window_rect=[100, 100, 1000, 700],
        )

    def _debuggee_doc(self, *, debugging=True, running=False, event='paused', bp='0x0'):
        return dict(
            is_debugging=debugging,
            is_running=running,
            pid=9001 if debugging else 0,
            created_filetime=134398046399999999 if debugging else 0,
            exe_path=FIXTURE_OWNED_PATH if debugging else '',
            module_base=hex(self.base) if debugging else '0x0',
            last_event=event,
            pause_seq=self.pause_seq,
            last_bp_addr=bp,
            last_exception_code=0,
        )

    def invoke(self, operation, operation_id, broker_request, *, timeout=60, check=lambda: None):
        check()
        self.calls.append(dict(
            operation=operation,
            operation_id=operation_id,
            broker_request=copy.deepcopy(broker_request),
        ))
        if self.fail_with is not None:
            raise self.fail_with

        if operation == 'x64dbg_gui_discover':
            data = dict(
                gui_ready=self.gui_ready,
                blocked_reasons=[] if self.gui_ready else ['interactive_session_' + self.session_state],
                session=dict(
                    caller_session_id=0,
                    active_console_session_id=1 if self.session_state != 'logged_off_or_disconnected' else 0,
                    user_sid=self.user_sid,
                    account='EVAL-WIN10-LAB\\rea-lab',
                    console_user='EVAL-WIN10-LAB\\rea-lab' if self.session_state != 'logged_off_or_disconnected' else '',
                    console_active=(self.session_state != 'logged_off_or_disconnected'),
                    session_locked=(self.session_state == 'locked'),
                    session_state=self.session_state,
                    explorer_session_ids=[1] if self.session_state != 'logged_off_or_disconnected' else [],
                    logon_ui_pids=[777] if self.session_state == 'locked' else [],
                    running_x64dbg_processes=[],
                    boot_guid='b' * 32,
                ),
                x64dbg_gui=dict(
                    available=True, path=r'C:\Tools\x64dbg\release\x64\x64dbg.exe', sha256=FIXTURE_EXE_SHA,
                    plugins_count=4, installed_plugins=[], x64dbg_automate_installed=False,
                    official_sdk_available=True, msvc_available=True,
                    ipc_backend='official_sdk_sid_dacl_named_pipe',
                ),
                x64dbg_headless=dict(
                    available=True, path=r'C:\Tools\x64dbg\release\x64\headless.exe',
                    sha256='4' * 64, policy='preferred_for_non_interactive_W5A_W5B',
                ),
                procmon_discovery=dict(available=True, automation_implemented=False, note='Secondary', binary=None),
                owned_sessions=[],
                foreign_x64dbg_processes=[],
                user_interaction_conflict=False,
            )
        elif operation == 'x64dbg_gui_start':
            dbg = self._debugger_doc()
            data = dict(
                session=dict(
                    schema='rea.x64dbg-gui-session-state/1',
                    session_token=FIXTURE_TOKEN,
                    session_dir=r'C:\Users\rea-lab\AppData\Local\Temp\REA-X64DBG-GUI-' + FIXTURE_TOKEN,
                    pipe_name=r'\\.\pipe\REA-X64DBG-GUI-' + FIXTURE_TOKEN,
                    allowed_sid=self.user_sid,
                    allowed_session_id=self.debugger_session_id,
                    boot_guid='b' * 32,
                    debugger_pid=dbg['pid'],
                    debugger_created_filetime=dbg['created_filetime'],
                    debugger_exe_path=FIXTURE_X64_PATH,
                    debugger_exe_sha256=FIXTURE_EXE_SHA,
                    plugin_path=dbg['plugin_path'],
                    plugin_sha256=FIXTURE_PLUGIN_SHA,
                    owned_fixture_path=FIXTURE_OWNED_PATH,
                    owned_fixture_sha256=FIXTURE_OWNED_SHA,
                    hwnd=dbg['hwnd'],
                    window_title=dbg['window_title'],
                    started_utc='2026-11-22T20:00:00Z',
                ),
                launcher=dict(
                    session_id=self.debugger_session_id, desktop='Default',
                    user_sid=self.user_sid, account='EVAL-WIN10-LAB\\rea-lab',
                ),
                window_meta=dict(
                    hwnd=dbg['hwnd'], class_name='Qt5QWindowIcon', title=dbg['window_title'],
                    visible=True, rect=dbg['window_rect'], owner_pid=dbg['pid'], owner_tid=4137,
                ),
                debugger=dbg,
                debuggee=self._debuggee_doc(debugging=False, event='idle'),
                screenshot=dict(
                    path='gui_started.png', sha256='5' * 64, size_bytes=12345,
                    image_size=[1280, 720], window_rect=dbg['window_rect'],
                ),
                leftover_tasks=[],
            )
        elif operation == 'x64dbg_gui_stop_and_cleanup':
            self.closed = True
            data = dict(
                session_token=broker_request['session_token'],
                graceful_ipc=True,
                debugger_pid=4136,
                debugger_created_filetime=self.created_filetime,
                debugger_cleanup=dict(pid=4136, already_exited=True, verified_exited=True, forced=False),
                debuggee_cleanup=dict(pid=9001, already_exited=True, verified_exited=True, forced=False),
                fixture_expected_sha256=FIXTURE_OWNED_SHA,
                fixture_post_sha256=FIXTURE_OWNED_SHA,
                fixture_sha256_unchanged=True,
                session_dir_removed=True,
                evidence_preserved=[],
                leftover_tasks=[],
            )
        else:
            ipc_op = broker_request['ipc_op']
            ev = 'paused'
            bp = '0x0'
            inner = {}
            if ipc_op == 'load_fixture':
                self.loaded = True
                self.rip = self.entry_rip
                self.pause_seq = 2
                inner = dict(
                    fixture_path=FIXTURE_OWNED_PATH, fixture_sha256=FIXTURE_OWNED_SHA,
                    module_base=hex(self.base), entry_rip=hex(self.entry_rip), old_pause_seq=0,
                )
                ev = 'system_breakpoint'
            elif ipc_op == 'read_registers':
                inner = dict(
                    registers=dict(
                        rip=hex(self.rip), rsp=hex(self.rsp), rbp='0x14fe20',
                        rax=hex(self.rax & 0xFFFFFFFFFFFFFFFF), rbx='0x0',
                        rcx=hex(self.rcx), rdx=hex(self.rdx), eflags='0x246',
                    ),
                    tid=9002, module_base=hex(self.base),
                )
            elif ipc_op == 'read_disassembly':
                cnt = broker_request.get('count', 4)
                start = int(broker_request['address'], 16) if broker_request.get('address') else self.rip
                insns = [
                    dict(address=hex(a), size=sz, bytes_hex=bh, instruction=txt, branch=br, call=cl)
                    for (a, sz, bh, txt, br, cl) in self.program if a >= start
                ][:cnt]
                if not insns:
                    a, sz, bh, txt, br, cl = self.program[-1]
                    insns = [dict(address=hex(a), size=sz, bytes_hex=bh, instruction=txt, branch=br, call=cl)]
                inner = dict(start_address=hex(start), instructions=insns)
            elif ipc_op == 'set_breakpoint':
                addr = int(broker_request['address'], 16) if broker_request.get('address') else (self.base + broker_request['rva'])
                self.breakpoints.add(addr)
                inner = dict(address=hex(addr), module_base=hex(self.base), confirmed=True)
            elif ipc_op == 'remove_breakpoint':
                addr = int(broker_request['address'], 16) if broker_request.get('address') else (self.base + broker_request['rva'])
                self.breakpoints.discard(addr)
                inner = dict(address=hex(addr), module_base=hex(self.base), confirmed=True)
            elif ipc_op == 'continue':
                before = self.rip
                hits = sorted(a for a in self.breakpoints if a > self.rip)
                target = hits[0] if hits else self.program[-1][0]
                for (a, sz, bh, txt, br, cl) in self.program:
                    if before <= a < target:
                        if txt.startswith('imul rax, rcx, 0x3'):
                            self.rax = self.rcx * 3
                        elif txt == 'add rax, rdx':
                            self.rax += self.rdx
                        elif txt == 'sub rax, rdx':
                            self.rax -= self.rdx
                self.rip = target
                self.pause_seq += 2
                ev = 'paused'
                bp = hex(target)
                inner = dict(
                    before_rip=hex(before), after_rip=hex(self.rip),
                    paused_within_timeout=True, is_debugging=True, is_running=False,
                )
            elif ipc_op in ('step_into', 'step_over'):
                before = self.rip
                cur = self._insn_at(before)
                txt = cur[3]
                if txt.startswith('imul rax, rcx, 0x3'):
                    self.rax = self.rcx * 3
                elif txt == 'add rax, rdx':
                    self.rax += self.rdx
                elif txt == 'sub rax, rdx':
                    self.rax -= self.rdx
                self.rip = before + cur[1]
                self.pause_seq += 2
                nxt = self._insn_at(self.rip)
                ev = 'stepped'
                inner = dict(
                    mode='into' if ipc_op == 'step_into' else 'over',
                    before_rip=hex(before), after_rip=hex(self.rip),
                    eflags='0x206', tid=9002, next_instruction=nxt[3],
                )
            data = dict(
                session_token=broker_request['session_token'],
                ipc_op=ipc_op,
                debugger=self._debugger_doc(),
                debuggee=self._debuggee_doc(debugging=True, running=False, event=ev, bp=bp),
                data=inner,
                fixture_sha256=FIXTURE_OWNED_SHA,
                debugger_exe_sha256=FIXTURE_EXE_SHA,
                plugin_sha256=FIXTURE_PLUGIN_SHA,
                screenshot=None,
            )

        resp = dict(
            schema=GUI_RESPONSE_SCHEMA,
            version=GUI_VERSION,
            operation=operation,
            operation_id=operation_id,
            nonce='n' * 32,
            echo=GUI_ECHO,
            observed_utc='2026-11-22T20:00:01Z',
            host_name='EVAL-WIN10-LAB',
            account='EVAL-WIN10-LAB\\rea-lab',
            user_sid=self.user_sid,
            elevated=True,
            broker_sha256=self.broker_sha256,
            data=data,
        )
        if self.mutate_response is not None:
            self.mutate_response(operation, resp)
        return dict(
            response=resp,
            transport=dict(
                mode='deterministic_fixture_gui_transport',
                host_key_sha256='SHA256:' + 'A' * 43,
                ctl_template_sha256=self.ctl_sha256,
                broker_sha256=self.broker_sha256,
                operation=operation,
                elapsed_seconds=0.02,
                stdout_sha256='8' * 64,
                stderr_sha256='9' * 64,
                remote_cancellation_confirmed=False,
            ),
        )


def make_fixture_lab_context(*, os_family='windows', architecture='AMD64',
                             os_build=19044, product_type=1, hypervisor_hint=None,
                             machine_id='a' * 32, worker_id='b' * 32,
                             lab_id='c' * 32) -> tuple[dict, dict, object]:
    """Build deterministic OS-first Worker identity, LAB binding, and base tools."""
    fam_low = str(os_family or '').strip().lower()
    is_win = fam_low == 'windows'
    if is_win:
        os_raw = 'Windows'
    elif fam_low == 'linux':
        os_raw = 'Linux'
    elif fam_low in ('macos', 'darwin'):
        os_raw = 'Darwin'
    else:
        os_raw = str(os_family or 'unknown')

    win_caption = (
        'Microsoft Windows Server 2022 Datacenter' if product_type in (2, 3)
        else ('Microsoft Windows 11 Enterprise' if os_build >= 22000 else 'Microsoft Windows 10 Enterprise LTSC 2021')
    )
    win_edition = 'ServerDatacenter' if product_type in (2, 3) else 'EnterpriseS'
    worker = dict(
        worker_id=worker_id,
        machine_id=machine_id,
        manifest_sha256='e' * 64,
        os=os_raw,
        architecture=architecture,
        operations=['lab.file.sha256'],
        operations_sha256='f' * 64,
    )
    if is_win:
        worker['os_details'] = dict(
            os='Windows',
            architecture=architecture,
            version=f'10.0.{os_build}',
            build=int(os_build),
            ubr=3803,
            product_type=int(product_type),
            edition_id=win_edition,
            display_version='21H2',
            caption=win_caption,
            product_name=win_caption,
        )
    binding = dict(
        lab_id=lab_id,
        enrollment_sha256='d' * 64,
        worker=worker,
    )
    os_probe = (
        dict(
            supported=True,
            probe=dict(
                schema='rea.lab-os-probe/1',
                observed_utc='2026-11-22T20:00:00Z',
                powershell_version='5.1.19041.3803',
                powershell_edition='Desktop',
                coverage=dict(complete=True, truncated=False, errors=[]),
                os='Windows',
                architecture=architecture,
                arch_canonical='x64' if str(architecture).upper() in ('AMD64', 'X86_64', 'X64') else 'unknown',
                host_name='EVAL-WIN10-LAB',
                account='EVAL-WIN10-LAB\\rea-lab',
                elevated=True,
                cpu_count=4,
                ram_bytes=8589934592,
                package_managers={'choco': {'available': True, 'path': r'C:\ProgramData\chocolatey\bin\choco.exe'}},
                classification=classify_windows_version(
                    version=f'10.0.{os_build}',
                    build=int(os_build),
                    ubr=3803,
                    product_type=int(product_type),
                    caption=win_caption,
                    edition_id=win_edition,
                    display_version='21H2',
                    product_name=win_caption,
                ),
            ),
            receipt=dict(
                schema='rea.lab-os-probe-receipt/1',
                receipt_sha256='7' * 64,
            ),
        )
        if is_win else None
    )
    guest_os = build_guest_os_context(worker, os_probe=os_probe, hypervisor_hint=hypervisor_hint)
    fake_lab = SimpleNamespace(
        capabilities=dict(
            worker_id=worker_id, machine_id=machine_id,
            manifest_sha256=worker['manifest_sha256'], operations={},
            readiness=dict(ready=True, draining=False),
        ),
        transport=SimpleNamespace(call=lambda method, payload: dict(
            worker_id=worker_id, machine_id=machine_id,
            manifest_sha256=worker['manifest_sha256'],
        )),
    )
    base_tools = SimpleNamespace(
        lab=fake_lab,
        analysis_allowlist=frozenset(),
        capabilities={'operations': {}},
        worker_identity=dict(worker_id=worker_id, machine_id=machine_id, manifest_sha256=worker['manifest_sha256']),
        static_context=dict(
            lab_id=lab_id, worker_id=worker_id, machine_id=machine_id,
            os=worker['os'], architecture=worker['architecture'], operations=[],
        ),
        guest_os_context=guest_os,
        engine='lab-worker:' + worker_id,
        bind=lambda master: None,
        close=lambda: True,
    )
    return binding, guest_os, base_tools


def deterministic_fixture_responder(adapter, messages, schema=None, *,
                                    include_usage=True, simulated_elapsed=0.035, **kw):
    """Deterministic fixture-replay decision responder observing real x64dbg_gui_state."""
    prov = getattr(adapter, 'provider', None) or (getattr(adapter, 'identity', {}) or {}).get('provider')
    # Enforce the same 16 KB local byte envelope LocalModelAdapter enforces!
    if schema is not None and prov in LOCAL_PROVIDERS:
        total_bytes = len(json.dumps(messages).encode()) + len(json.dumps(schema).encode())
        limit = adapter.context - adapter.output_tokens - LOCAL_FRAMING_RESERVE
        if total_bytes > limit:
            raise ValueError('Model input byte budget exceeded')

    # For cloud adapters, execute real CloudConsent.project() and provider wire-schema / byte-budget checks!
    effective_messages = messages
    consent = getattr(adapter, 'consent', None)
    if consent is not None:
        effective_messages = consent.project(messages, schema)
        if schema is not None:
            if prov == 'chatgpt':
                from rea_wire_schema import project as _wire_project
                wire, _ = _wire_project(schema)
                if len(json.dumps(effective_messages).encode()) + len(json.dumps(wire).encode()) > adapter.context - adapter.output_tokens - LOCAL_FRAMING_RESERVE:
                    raise ValueError('Cloud input budget exceeded')
            elif prov == 'gemini':
                from rea_gemini_adapter import _gemini_schema
                _gemini_schema(schema)
                if len(json.dumps(effective_messages, ensure_ascii=False).encode('utf-8')) > adapter.context:
                    raise ValueError('Gemini input budget exceeded')
            elif prov == 'antigravity':
                input_doc = json.dumps({'messages': effective_messages}, ensure_ascii=False, separators=(',', ':'))
                if len(input_doc.encode()) + len(json.dumps(schema).encode()) > adapter.context - adapter.output_tokens - LOCAL_FRAMING_RESERVE:
                    raise ValueError('Antigravity input exceeds configured budget')

    body = json.loads(effective_messages[-1]['content'])
    role = body['role']
    gui = body.get('x64dbg_gui_state') or {}
    active = gui.get('active_session')
    req_refs = list(body.get('decision_constraints', {}).get('required_evidence_refs') or ())
    ev_rows = body.get('evidence') or []
    ev_ids = [e['id'] for e in ev_rows]

    actions = []
    assessment = 'insufficient'
    rationale = ''
    hypotheses = []

    if active is None:
        if gui.get('closed_sessions_count', 0) > 0:
            last_closed = gui.get('last_closed_session') or {}
            cleanup_ok = (
                last_closed.get('cleanup_origin') == 'model_action'
                and not last_closed.get('active_breakpoints_remaining')
            )
            assessment = 'sufficient' if cleanup_ok else 'insufficient'
            rationale = (
                f"{role}: Verified Session 1 debugging milestones and cleanup_origin={last_closed.get('cleanup_origin')}."
            )
            hypotheses = ['Bounded owned-fixture Session 1 debugging and teardown observed in receipts.']
            # Cite required refs + direct GUI observations and cleanup receipts present in frozen input
            gui_refs = [
                e['id'] for e in ev_rows
                if e.get('kind') in ('x64dbg_gui_observation', 'x64dbg_gui_cleanup', 'tool_result')
            ]
            refs = list(dict.fromkeys([*req_refs, *gui_refs[-10:], *(ev_ids[-2:] if ev_ids else [])]))[:16]
        else:
            rationale = f'{role}: Start owned benign_builtin x64dbg GUI session in Session 1.'
            hypotheses = ['Starting owned benign fixture provides an authenticated session_token.']
            refs = list(dict.fromkeys([*req_refs, *(ev_ids[-2:] if ev_ids else [])]))
            if role == 'analyst':
                actions = [dict(
                    operation='x64dbg_gui_start',
                    fixture_mode='benign_builtin',
                    source_fixture_path='',
                    expected_fixture_sha256='',
                )]
            elif role == 'planner':
                actions = [dict(operation='x64dbg_gui_discover')]
    else:
        tok = active['session_token']
        refs = list(dict.fromkeys([*req_refs, *(ev_ids[-3:] if ev_ids else [])]))
        if not active.get('debuggee_loaded'):
            rationale = f'{role}: Load owned fixture and inspect initial registers and disassembly.'
            hypotheses = ['Loading fixture reveals ASLR module_base and entry disassembly.']
            if role == 'analyst':
                actions = [
                    dict(operation='x64dbg_gui_load_fixture', session_token=tok, timeout_seconds=12),
                    dict(operation='x64dbg_gui_read_registers', session_token=tok),
                    dict(operation='x64dbg_gui_read_disassembly', session_token=tok, address='', rva=-1, count=4),
                ]
        elif not active.get('last_bp_addr'):
            obs_ins = active.get('observed_instructions') or []
            if obs_ins:
                target_insn = next(
                    (ins for ins in obs_ins if ins['instruction'].startswith(('add ', 'sub '))),
                    obs_ins[1] if len(obs_ins) > 1 else obs_ins[0],
                )
                bp_addr = target_insn['address']
                rationale = (
                    f"{role}: Observed {target_insn['instruction']} at {bp_addr}; "
                    'set BP, continue to hit, step into, and re-read registers.'
                )
                hypotheses = [f"Stepping across {target_insn['instruction']} at {bp_addr} updates RAX and RIP."]
                if role == 'analyst':
                    actions = [
                        dict(operation='x64dbg_gui_set_breakpoint', session_token=tok, address=bp_addr, rva=-1),
                        dict(operation='x64dbg_gui_continue', session_token=tok, timeout_seconds=5),
                        dict(operation='x64dbg_gui_step', session_token=tok, mode='into'),
                        dict(operation='x64dbg_gui_read_registers', session_token=tok),
                    ]
            else:
                if role == 'analyst':
                    raise ValueError(
                        'Disassembly excerpts unavailable (withheld by transfer policy); '
                        'cannot select grounded breakpoint address without allow_excerpts=True'
                    )
                rationale = f'{role}: Fixture loaded; disassembly excerpts withheld by cloud transfer policy.'
                hypotheses = ['Bounded session progress observed; awaiting analyst breakpoint step.']
        else:
            bps = active.get('active_breakpoints') or []
            rax_val = (active.get('recent_registers') or {}).get('rax', '?')
            rationale = f'{role}: Post-step RAX={rax_val} observed; remove BP and stop_and_cleanup.'
            hypotheses = [f'Observed post-step RAX={rax_val}; explicit model_action cleanup required.']
            if role == 'analyst':
                for bp in bps[:1]:
                    actions.append(dict(operation='x64dbg_gui_remove_breakpoint', session_token=tok, address=bp, rva=-1))
                actions.append(dict(operation='x64dbg_gui_stop_and_cleanup', session_token=tok))

    val = dict(
        rationale=rationale,
        evidence_refs=refs,
        hypotheses=hypotheses,
        actions=actions,
        assessment=assessment,
        claims=[],
    )
    if role == 'critic' and assessment == 'insufficient':
        val['missing_requirements'] = ['Complete remaining debugging/cleanup step before final closure.']

    if schema is not None:
        validate_decision(val, schema, req_refs, None)

    usage = (
        dict(prompt_tokens=max(1, len(effective_messages[-1]['content']) // 4), completion_tokens=64)
        if include_usage else {}
    )
    return dict(
        value=val,
        model=adapter.model,
        transport=adapter.identity,
        usage=usage,
        elapsed=simulated_elapsed,
        provenance=dict(
            mode='fixture_replay',
            clock_source='simulated_fixture_elapsed',
            simulated_cloud=(adapter.identity.get('provider') in CLOUD_PROVIDERS),
        ),
    )


def _patch_all_adapters(complete_fn):
    """Context manager patching all role adapters and blocking socket/DNS/HTTP/subprocess egress in fixture mode."""
    from contextlib import ExitStack
    from rea_antigravity_adapter import AntigravityMcpAdapter
    from rea_cloud_adapter import ChatGPTModelAdapter
    from rea_gemini_adapter import GeminiApiAdapter

    stack = ExitStack()
    stack.enter_context(patch.object(LocalModelAdapter, 'complete', autospec=True, side_effect=complete_fn))
    stack.enter_context(patch.object(GeminiApiAdapter, 'complete', autospec=True, side_effect=complete_fn))
    stack.enter_context(patch.object(ChatGPTModelAdapter, 'complete', autospec=True, side_effect=complete_fn))
    stack.enter_context(patch.object(AntigravityMcpAdapter, 'complete', autospec=True, side_effect=complete_fn))

    # True transport-level guard: block HTTP/HTTPS, urllib, raw socket connect/sendto, DNS resolution, and MCP subprocess calls.
    def _no_live_network(*args, **kwargs):
        raise RuntimeError('Unexpected live network/cloud connection blocked by fixture_replay evaluation harness')

    stack.enter_context(patch('http.client.HTTPConnection.connect', side_effect=_no_live_network))
    stack.enter_context(patch('http.client.HTTPSConnection.connect', side_effect=_no_live_network))
    stack.enter_context(patch('urllib.request.urlopen', side_effect=_no_live_network))
    stack.enter_context(patch('socket.socket.connect', side_effect=_no_live_network))
    stack.enter_context(patch('socket.socket.connect_ex', side_effect=_no_live_network))
    stack.enter_context(patch('socket.socket.sendto', side_effect=_no_live_network))
    stack.enter_context(patch('socket.create_connection', side_effect=_no_live_network))
    stack.enter_context(patch('socket.getaddrinfo', side_effect=_no_live_network))
    stack.enter_context(patch('socket.gethostbyname', side_effect=_no_live_network))
    stack.enter_context(patch('socket.gethostbyname_ex', side_effect=_no_live_network))
    stack.enter_context(patch('rea_antigravity_adapter.mcp_call', side_effect=_no_live_network))
    return stack


def _ensure_private_dir(path: Path) -> Path:
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f'Refusing symlink directory path: {p}')
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def _atomic_write_private_bytes(path: Path, data: bytes, *, forbidden_paths=()) -> None:
    dest = Path(path)
    if dest.is_symlink():
        raise ValueError(f'Refusing to write through symlink output path: {dest}')
    if dest.exists() and dest.is_dir():
        raise ValueError(f'Output path is a directory: {dest}')
    parent = _ensure_private_dir(dest.parent)
    resolved_dest = parent.resolve() / dest.name
    for fp in forbidden_paths:
        if fp is not None and Path(fp).resolve() == resolved_dest:
            raise ValueError(f'Refusing to overwrite protected input/audit file: {dest}')
    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=f'.{dest.name}.tmp-')
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if dest.is_symlink():
            raise ValueError(f'Refusing to replace symlink output path: {dest}')
        os.replace(tmp_path, dest)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_private_text(path: Path, text: str, *, forbidden_paths=()) -> None:
    _atomic_write_private_bytes(path, text.encode('utf-8'), forbidden_paths=forbidden_paths)


def run_fixture_evaluation(
    work_dir: Path,
    role_profiles: dict[str, dict],
    *,
    fixture_id: str = 'x64dbg_gui_branch_taken_add_v1',
    granted_roles=('analyst',),
    calls_per_role: dict[str, int] | int = 5,
    allow_cloud: bool = False,
    transfer: dict | None = None,
    auto_fallback: bool = False,
    fallback_profiles: list[dict] | tuple[dict, ...] = (),
    allow_cloud_fallback: bool = False,
    allow_ollama_load: bool = False,
    complete_fn=None,
    transport=None,
    gui_ready: bool = True,
    os_family: str = 'windows',
    rounds: int | None = None,
    resume_run_id: str | None = None,
    policy_override: dict | None = None,
) -> dict:
    """Execute one pinned per-role evaluation run through the REAL AnkaRe orchestration stack."""
    t0_ns = time.monotonic_ns()
    spec = fixture_spec(fixture_id)
    work = _ensure_private_dir(Path(work_dir))
    target = work / f"{spec['fixture_id']}.exe"
    if target.is_symlink():
        raise ValueError(f'Refusing symlink fixture target path: {target}')
    target_bytes = bytes.fromhex(spec['target_bytes_hex'])
    if not target.exists():
        _atomic_write_private_bytes(target, target_bytes)
    target_sha = hashlib.sha256(target.read_bytes()).hexdigest()

    binding, guest_os, base_tools = make_fixture_lab_context(os_family=os_family)
    # OS-first adapter enforcement BEFORE constructing Windows x64dbg GUI tools!
    require_guest_os_adapter(guest_os, 'windows_lab_tools')
    require_guest_os_adapter(guest_os, 'windows_x64dbg_gui')

    policy = (
        validate_policy(policy_override, target_sha)
        if policy_override is not None else
        build_evaluation_role_policy(
            target_sha,
            role_profiles,
            granted_roles=granted_roles,
            calls_per_role=calls_per_role,
            allow_cloud=allow_cloud,
            transfer=transfer,
            auto_fallback=auto_fallback,
            fallback_profiles=fallback_profiles,
            allow_cloud_fallback=allow_cloud_fallback,
            allow_ollama_load=allow_ollama_load,
        )
    )

    # For ChatGPT profiles in fixture_replay mode, patch ChatGPTStore.binding so no local OAuth files are touched.
    has_chatgpt = any(p['provider'] == 'chatgpt' for p in policy['profiles'].values())
    if has_chatgpt:
        cg_accounts = {
            p['account']['account_id']: copy.deepcopy(p['account'])
            for p in policy['profiles'].values() if p['provider'] == 'chatgpt'
        }
        def _fake_binding(store_self, account_id=None):
            if account_id in cg_accounts:
                return copy.deepcopy(cg_accounts[account_id])
            return copy.deepcopy(next(iter(cg_accounts.values())))
        with patch('rea_chatgpt.ChatGPTStore.binding', autospec=True, side_effect=_fake_binding):
            roles, _ = make_roles(policy, target_sha)
    else:
        roles, _ = make_roles(policy, target_sha)

    gui_transport = transport or StatefulGuiFixtureTransport(
        aslr_base=spec['aslr_base'],
        branch_variant=spec['branch_variant'],
        gui_ready=gui_ready,
    )
    tools = LabInterventionTools(
        None,
        binding,
        base_tools,
        ssh_transport=_DeterministicSshTransport(),
        enable_x64dbg_gui=True,
        gui_transport=gui_transport,
        gui_ready=gui_ready,
        guest_os_context=guest_os,
    )

    run_rounds = int(rounds if rounds is not None else spec['rounds'])
    reg = registry_for(tools, roles)
    register_routing_operations(reg)
    cfg = dict(
        configuration_for(tools, roles, spec['goal'], rounds=run_rounds),
        workflow='rea.goal-static/1',
        native_dispatch_limit=2,
        role_policy=policy,
        role_models=roles.identity,
        lab_selection=binding,
        lab_guest_os=canonical_guest_os_identity(guest_os),
        review_order='analysis_before_critic',
        evaluation_fixture=dict(
            fixture_id=spec['fixture_id'],
            fixture_sha256=spec['fixture_sha256'],
            branch_variant=spec['branch_variant'],
            aslr_base=hex(spec['aslr_base']),
        ),
    )

    state_path = work / 'state.sqlite'
    store = EvidenceStore(state_path)
    coord = None
    responder = complete_fn or deterministic_fixture_responder
    has_cloud = any(p['provider'] in CLOUD_PROVIDERS for p in policy['profiles'].values())

    try:
        coord = RunCoordinator(
            target,
            store,
            reg,
            local_authority(reg, binding['worker']['machine_id']),
            run_id=resume_run_id,
            configuration=cfg,
            budgets=dict(model_calls=24, tokens=1048576, active_ms=14400000),
        )
        def _fixture_prepare(adapter, profile_arg, check):
            check()
            selected = next(
                (policy['profiles'][row['profile']] for r_name, row in policy['roles'].items()
                 if roles.assignments.get(r_name, (None, None))[1] is adapter),
                None,
            )
            if selected is None:
                selected = roles.profile_for(adapter)
            if selected is None:
                raise RecoveryRequired('Active adapter has no verified operator profile')
            return dict(state='fixture_replay_prepared', model=selected.get('model'))

        roles.bind(coord, _fixture_prepare)
        with _patch_all_adapters(responder):
            report = LlmAnalysis(
                coord.master,
                roles,
                tools,
                spec['goal'],
                rounds=run_rounds,
                ordered_review=True,
            ).run()
        coord.close(
            completed=report['status'] not in ('paused', 'aborted'),
            reason=report.get('reason') or 'evaluation_run_finished',
        )
        run_id = coord.run_id
    finally:
        if coord is not None:
            coord.close()
        store.close()

    harness_elapsed_ns = time.monotonic_ns() - t0_ns
    scored = score_sqlite_run(
        state_path,
        run_id=run_id,
        fixture_meta=dict(
            fixture_id=spec['fixture_id'],
            fixture_sha256=spec['fixture_sha256'],
            branch_variant=spec['branch_variant'],
            aslr_base=hex(spec['aslr_base']),
            expected_bp_address=hex(spec['aslr_base'] + spec['expected_bp_offset']),
            expected_post_step_rax=spec['expected_post_step_rax'],
        ),
        execution_mode='simulated_cloud_fixture' if has_cloud else 'fixture_replay',
        live_inference=False,
        simulated_cloud=has_cloud,
        harness_elapsed_ns=harness_elapsed_ns,
    )
    scored['gui_transport_calls'] = len(gui_transport.calls)
    return scored


def _extract_profile_metadata(profile: dict | None, role_row: dict | None) -> dict:
    if not isinstance(profile, dict):
        return dict(provider='unknown', model='unknown', origin='unknown', context='unknown',
                    output_tokens='unknown', temperature='unknown', quantization='unknown')
    prov = profile.get('provider', 'unknown')
    snap = profile.get('capability_snapshot') or {}
    runtime_cfg = (profile.get('runtime') or {}).get('config') or snap.get('runtime_config') or {}
    quant = snap.get('quantization') or profile.get('quantization')
    if isinstance(quant, dict):
        quant_disp = quant.get('name') or quant
    elif isinstance(quant, str) and quant.strip():
        quant_disp = quant.strip()
    else:
        quant_disp = 'unknown'
    # LocalModelAdapter hardcodes temperature=0 for ollama/lmstudio; cloud providers are provider-managed/unknown.
    if prov in LOCAL_PROVIDERS:
        temp = runtime_cfg.get('temperature', 0)
        out_toks = 1024
    elif prov == 'gemini':
        temp = 'unknown'
        out_toks = 'provider_managed'
    else:
        temp = 'unknown'
        out_toks = 1024
    return dict(
        provider=prov,
        model=profile.get('model', 'unknown'),
        origin=profile.get('base') or ('https://generativelanguage.googleapis.com' if prov == 'gemini' else
                                       'https://api.openai.com/v1' if prov == 'chatgpt' else
                                       'local-official-antigravity-cli' if prov == 'antigravity' else 'unknown'),
        transport=profile.get('transport', 'unknown'),
        context=profile.get('context', 'unknown'),
        output_tokens=out_toks,
        temperature=temp,
        quantization=quant_disp,
        digest=profile.get('digest') or 'unknown',
        capability_sha256=profile.get('capability_sha256') or 'unknown',
        reasoning=(role_row or {}).get('reasoning') if isinstance(role_row, dict) else 'unknown',
        full_intervention=bool((role_row or {}).get('full_intervention', False)) if isinstance(role_row, dict) else False,
        calls_budget=(role_row or {}).get('calls') if isinstance(role_row, dict) else 'unknown',
    )


def _model_key(provider: str, model: str, origin: str | None = None) -> str:
    base = origin or 'none'
    return f'{provider}/{model}@{base}'


def _detect_clock_source(decisions: list[dict], *, live_inference: bool) -> str:
    if not decisions:
        return 'unavailable'
    sources = set()
    for d in decisions:
        p = d.get('payload') or {}
        prov = p.get('provider_provenance') or {}
        if isinstance(prov, dict) and prov.get('clock_source'):
            sources.add(str(prov['clock_source']))
        elif p.get('elapsed') is not None:
            sources.add('adapter_reported_monotonic_seconds' if live_inference else 'recorded_elapsed_seconds')
    if not sources:
        return 'unavailable'
    if len(sources) == 1:
        return next(iter(sources))
    return 'mixed:' + ','.join(sorted(sources))


def _valid_iso_utc(val) -> datetime | None:
    if not isinstance(val, str) or not val.strip():
        return None
    try:
        dt = datetime.fromisoformat(val.strip().replace('Z', '+00:00'))
        return dt if dt.tzinfo is not None else None
    except ValueError:
        return None


def _valid_seconds(val) -> bool:
    return type(val) in (int, float) and not math.isnan(float(val)) and not math.isinf(float(val)) and float(val) >= 0.0


def _summarize_bucket(
    *,
    requests: list[dict],
    decisions: list[dict],
    failures: list[dict],
    repairs: list[dict],
    by_id: dict[int, dict],
    live_inference: bool,
    context_limit_bytes: int | None,
    integrity_findings: list[str] | None = None,
) -> dict:
    # Causal citation compliance per accepted decision
    compliant = 0
    violations = []
    for dec in decisions:
        p = dec['payload']
        d_obj = p.get('decision') or {}
        req = by_id.get(p.get('request_id'))
        supplied = set()
        required = []
        if req and req['kind'] == 'model_request':
            inp = req['payload'].get('input') or {}
            supplied = {x['id'] for x in inp.get('evidence') or () if isinstance(x, dict) and isinstance(x.get('id'), int)}
            required = list((inp.get('decision_constraints') or {}).get('required_evidence_refs') or ())
        refs = list(d_obj.get('evidence_refs') or ())
        dec_violations = []
        if dec['agent'] != p.get('role'):
            dec_violations.append('role_author_mismatch')
        if not refs:
            dec_violations.append('empty_evidence_refs')
        missing_req = sorted(set(required) - set(refs))
        if missing_req:
            dec_violations.append(f'missing_required_refs:{missing_req}')
        if req:
            unsupplied = sorted(set(refs) - supplied)
            if unsupplied:
                dec_violations.append(f'refs_not_in_frozen_input:{unsupplied}')
        noncausal = sorted(r for r in refs if type(r) is not int or r not in by_id or r >= dec['id'])
        if noncausal:
            dec_violations.append(f'noncausal_or_missing_refs:{noncausal}')
        if dec_violations:
            violations.append(dict(decision_id=dec['id'], issues=dec_violations))
            if integrity_findings is not None:
                integrity_findings.append(f"decision_citation_violation:decision#{dec['id']}:{','.join(dec_violations)}")
        else:
            compliant += 1

    # Schema fit & 16 KB local byte envelope
    input_bytes_list = []
    schema_bytes_list = []
    total_bytes_list = []
    for req in requests:
        rp = req['payload']
        min_ib = len(json.dumps(rp.get('input') or {}, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
        ib = rp.get('input_bytes')
        if ib is None:
            ib = len(json.dumps(rp.get('input') or {}, ensure_ascii=False).encode('utf-8'))
        elif type(ib) is not int or ib < min_ib:
            if integrity_findings is not None:
                integrity_findings.append(f"tampered_byte_telemetry:request#{req['id']}:input_bytes")
            ib = max(min_ib, ib if type(ib) is int else 0)
        input_bytes_list.append(ib)
        sb = rp.get('schema_bytes')
        if sb is not None:
            if type(sb) is not int or sb <= 0:
                if integrity_findings is not None:
                    integrity_findings.append(f"tampered_byte_telemetry:request#{req['id']}:schema_bytes")
            else:
                schema_bytes_list.append(sb)
                total_bytes_list.append(ib + sb)

    schema_bytes_known = bool(requests) and len(schema_bytes_list) == len(requests)
    configured_envelope = context_limit_bytes if (type(context_limit_bytes) is int and context_limit_bytes > 0) else LOCAL_16KB_HARD_ENVELOPE
    envelope = min(configured_envelope, LOCAL_16KB_HARD_ENVELOPE)
    if schema_bytes_known:
        within_envelope = all(t <= envelope for t in total_bytes_list)
    elif input_bytes_list:
        within_envelope = all(ib <= envelope for ib in input_bytes_list)
    else:
        within_envelope = None

    # Token telemetry (honestly distinguish observed vs partial vs unknown, and reject negative/malformed counts)
    prompt_sum = 0
    comp_sum = 0
    total_sum = 0
    obs_tok_decisions = 0
    unk_tok_decisions = 0
    for dec in decisions:
        usage = dec['payload'].get('usage')
        if usage is None or usage == {}:
            unk_tok_decisions += 1
        elif not isinstance(usage, dict):
            unk_tok_decisions += 1
            if integrity_findings is not None:
                integrity_findings.append(f"malformed_token_telemetry:decision#{dec['id']}")
        else:
            pt = usage.get('prompt_tokens', usage.get('input_tokens'))
            ct = usage.get('completion_tokens', usage.get('output_tokens'))
            tt = usage.get('total_tokens')
            if pt is None and ct is None and tt is None:
                unk_tok_decisions += 1
            elif (type(pt) is int and type(ct) is int and pt >= 0 and ct >= 0
                  and (tt is None or (type(tt) is int and tt >= pt + ct))):
                prompt_sum += pt
                comp_sum += ct
                total_sum += tt if type(tt) is int else (pt + ct)
                obs_tok_decisions += 1
            else:
                unk_tok_decisions += 1
                if integrity_findings is not None:
                    integrity_findings.append(f"malformed_token_telemetry:decision#{dec['id']}")

    if not decisions or obs_tok_decisions == 0:
        tok_status = 'unknown'
        tok_prompt = None
        tok_comp = None
        tok_total = None
    elif unk_tok_decisions == 0:
        tok_status = 'observed'
        tok_prompt = prompt_sum
        tok_comp = comp_sum
        tok_total = total_sum
    else:
        tok_status = 'partial'
        tok_prompt = prompt_sum
        tok_comp = comp_sum
        tok_total = total_sum

    # Latency & clock source metadata
    elapsed_vals = []
    queue_vals = []
    missing_latency = 0
    server_timing_present = False
    for dec in decisions:
        p = dec['payload']
        el = p.get('elapsed')
        if _valid_seconds(el):
            elapsed_vals.append(float(el))
        else:
            missing_latency += 1
            if el is not None and integrity_findings is not None:
                integrity_findings.append(f"invalid_latency_sample:decision#{dec['id']}")
        qs = p.get('queue_seconds')
        if _valid_seconds(qs):
            queue_vals.append(float(qs))
        elif qs is not None and integrity_findings is not None:
            integrity_findings.append(f"invalid_queue_seconds:decision#{dec['id']}")
        if isinstance(p.get('server_timing'), dict) and any(v is not None for v in p['server_timing'].values()):
            server_timing_present = True
    for fail in failures:
        rej = fail['payload'].get('rejected_response') or {}
        el = rej.get('elapsed')
        if _valid_seconds(el):
            elapsed_vals.append(float(el))
        elif el is not None and integrity_findings is not None:
            integrity_findings.append(f"invalid_latency_sample:failure#{fail['id']}")

    rejection_reasons = Counter(
        str(f['payload'].get('reason', 'unknown'))[:160] for f in failures
    )
    initial_accepted = sum(1 for d in decisions if not d['payload'].get('repair_attempt'))
    repaired_accepted = sum(1 for d in decisions if d['payload'].get('repair_attempt'))
    req_count = len(requests)
    dec_count = len(decisions)
    rep_count = len(repairs)

    return dict(
        requests=req_count,
        accepted_decisions=dec_count,
        initial_accepted=initial_accepted,
        repaired_accepted=repaired_accepted,
        model_failures=len(failures),
        repair_attempts=rep_count,
        repair_rate=round(rep_count / req_count, 4) if req_count else 0.0,
        rejection_reasons=dict(sorted(rejection_reasons.items())),
        causal_citation_compliance=dict(
            compliant=compliant,
            total=dec_count,
            rate=round(compliant / dec_count, 4) if dec_count else None,
            violations=violations,
        ),
        schema_fit=dict(
            max_input_bytes=max(input_bytes_list) if input_bytes_list else None,
            total_input_bytes=sum(input_bytes_list) if input_bytes_list else 0,
            max_schema_bytes=max(schema_bytes_list) if schema_bytes_list else None,
            max_total_bytes=max(total_bytes_list) if total_bytes_list else None,
            schema_bytes_known=schema_bytes_known,
            local_16kb_envelope_bytes=envelope,
            within_16kb_envelope=within_envelope,
        ),
        token_telemetry=dict(
            status=tok_status,
            prompt_tokens=tok_prompt,
            completion_tokens=tok_comp,
            total_tokens=tok_total,
            observed_decisions=obs_tok_decisions,
            unknown_decisions=unk_tok_decisions,
        ),
        latency=dict(
            total_seconds=round(sum(elapsed_vals), 4) if elapsed_vals else None,
            mean_seconds=round(sum(elapsed_vals) / len(elapsed_vals), 4) if elapsed_vals else None,
            max_seconds=round(max(elapsed_vals), 4) if elapsed_vals else None,
            queue_seconds_total=round(sum(queue_vals), 4) if queue_vals else None,
            observed_samples=len(elapsed_vals),
            missing_samples=missing_latency,
            clock_source=_detect_clock_source(decisions, live_inference=live_inference),
            server_timing_present=server_timing_present,
        ),
        evidence_ids=dict(
            request_ids=[r['id'] for r in requests],
            decision_ids=[d['id'] for d in decisions],
            failure_ids=[f['id'] for f in failures],
            repair_ids=[rp['id'] for rp in repairs],
        ),
    )


def score_sqlite_run(
    sqlite_path: Path | str,
    *,
    run_id: str | None = None,
    fixture_meta: dict | None = None,
    execution_mode: str = 'read_only_sqlite_audit',
    live_inference: bool = False,
    simulated_cloud: bool = False,
    harness_elapsed_ns: int | None = None,
) -> dict:
    """Strictly read-only (mode=ro&immutable=1) receipt-backed scorer for any durable AnkaRe SQLite run."""
    t0_ns = time.monotonic_ns()
    db_path = Path(sqlite_path).resolve(strict=True)
    sha_before = hashlib.sha256(db_path.read_bytes()).hexdigest()

    db = sqlite3.connect(f'file:{db_path}?mode=ro&immutable=1', uri=True)
    db.row_factory = sqlite3.Row
    try:
        integrity = db.execute('PRAGMA integrity_check').fetchone()[0]
        if integrity != 'ok':
            raise ValueError(f'SQLite integrity_check failed: {integrity}')
        runs = db.execute('SELECT * FROM durable_runs').fetchall()
        if not runs:
            raise ValueError('No durable_runs found in SQLite database')
        if run_id is not None:
            run_row = next((r for r in runs if r['id'] == run_id), None)
            if run_row is None:
                raise ValueError(f'run_id {run_id!r} not found in SQLite database')
        else:
            run_row = runs[-1]
            run_id = run_row['id']

        run_doc = json.loads(run_row['document'])
        outer_cfg = run_doc['configuration']
        if fingerprint(outer_cfg) != run_row['config']:
            raise ValueError('Durable run configuration digest mismatch')
        cfg = outer_cfg.get('configuration') or {}
        code_id = outer_cfg.get('code_identity', 'unknown')

        ev_rows = []
        raw_ev_findings = []
        seen_ev_ids = {}
        last_ts_by_thread = {}
        for row in db.execute(
            'SELECT id, target, agent, kind, payload, parents, digest, timestamp_ns, thread_id FROM evidence WHERE run=? ORDER BY id',
            (run_id,),
        ):
            ev_id = row['id']
            payload_str = row['payload']
            if row['target'] != run_row['target']:
                raw_ev_findings.append(f'evidence_target_mismatch:id#{ev_id}')
            if hashlib.sha256(payload_str.encode('utf-8')).hexdigest() != row['digest']:
                raw_ev_findings.append(f'evidence_digest_mismatch:id#{ev_id}')
            try:
                parsed_payload = json.loads(payload_str)
            except Exception:
                raw_ev_findings.append(f'evidence_malformed_json:id#{ev_id}')
                parsed_payload = {}
            try:
                parsed_parents = json.loads(row['parents'])
            except Exception:
                parsed_parents = None
            if (not isinstance(parsed_parents, list)
                    or any(type(p) is not int or p not in seen_ev_ids or p >= ev_id for p in parsed_parents)):
                raw_ev_findings.append(f'invalid_or_noncausal_evidence_parents:id#{ev_id}')
                parsed_parents = [p for p in (parsed_parents or ()) if type(p) is int and p in seen_ev_ids and p < ev_id]
            ts_ns = row['timestamp_ns']
            tid = row['thread_id']
            if type(ts_ns) is not int or ts_ns <= 0:
                raw_ev_findings.append(f'invalid_timestamp_ns:id#{ev_id}')
            else:
                if tid in last_ts_by_thread and ts_ns < last_ts_by_thread[tid]:
                    raw_ev_findings.append(f'nonmonotonic_timestamp_ns:id#{ev_id}')
                last_ts_by_thread[tid] = ts_ns
            ev_item = dict(
                id=ev_id,
                agent=row['agent'],
                kind=row['kind'],
                payload=parsed_payload,
                parents=parsed_parents,
                timestamp_ns=ts_ns,
            )
            seen_ev_ids[ev_id] = ev_item
            ev_rows.append(ev_item)

        raw_cp_findings = []
        latest_cp_by_key = {}
        for row in db.execute(
            'SELECT key, revision, payload, digest FROM durable_checkpoints WHERE run=? ORDER BY key ASC, revision ASC',
            (run_id,),
        ):
            cp_key = row['key']
            try:
                cp_env = json.loads(row['payload'])
            except Exception:
                raw_cp_findings.append(f'checkpoint_malformed_json:{cp_key}')
                continue
            if (fingerprint(cp_env) != row['digest']
                    or cp_env.get('run') != run_id
                    or cp_env.get('target') != run_row['target']
                    or cp_env.get('config') != run_row['config']
                    or cp_env.get('key') != cp_key):
                raw_cp_findings.append(f'checkpoint_integrity_mismatch:{cp_key}:rev{row["revision"]}')
            latest_cp_by_key[cp_key] = ((cp_env.get('state') or {}).get('result')
                                         if isinstance(cp_env.get('state'), dict) else None)

        for row in db.execute('SELECT id, spec, digest FROM durable_tasks WHERE run=?', (run_id,)):
            try:
                parsed_spec = json.loads(row['spec'])
                if fingerprint(parsed_spec) != row['digest']:
                    raw_cp_findings.append(f"task_spec_integrity_mismatch:{row['id']}")
            except Exception:
                raw_cp_findings.append(f"task_spec_malformed_json:{row['id']}")

        closed_checkpoints = {
            k.split('/', 1)[1]: st
            for k, st in latest_cp_by_key.items()
            if k.startswith('x64dbg-gui-session-closed/') and isinstance(st, dict)
        }
        all_session_checkpoints = {
            k.split('/', 1)[1]: st
            for k, st in latest_cp_by_key.items()
            if k.startswith('x64dbg-gui-session/') and isinstance(st, dict)
        }
        open_checkpoints = {
            tok: st for tok, st in all_session_checkpoints.items()
            if tok not in closed_checkpoints
        }
        role_overrides = latest_cp_by_key.get('role-overrides') if isinstance(latest_cp_by_key.get('role-overrides'), dict) else {}
    finally:
        db.close()

    sha_after = hashlib.sha256(db_path.read_bytes()).hexdigest()
    integrity_findings = list(dict.fromkeys([*raw_ev_findings, *raw_cp_findings]))
    if sha_after != sha_before:
        integrity_findings.append('sqlite_hash_mutated_during_readonly_audit')

    by_id = {e['id']: e for e in ev_rows}
    role_policy = cfg.get('role_policy') if isinstance(cfg.get('role_policy'), dict) else None

    # Extract policy & assigned model configuration per role
    policy_roles = {}
    fallback_summary = dict(auto_fallback=False, fallback_profiles=[], allow_ollama_load=False)
    transfer_summary = {}
    if role_policy is not None:
        transfer_summary = copy.deepcopy(role_policy.get('transfer') or {})
        for role in EVAL_ROLES:
            rrow = (role_policy.get('roles') or {}).get(role) or {}
            prof = (role_policy.get('profiles') or {}).get(rrow.get('profile'))
            policy_roles[role] = _extract_profile_metadata(prof, rrow)
        fb = role_policy.get('fallback') or {}
        fb_ids = (
            list(fb['profiles']) if isinstance(fb.get('profiles'), list)
            else ([fb['profile']] if fb.get('profile') else [])
        )
        fallback_summary = dict(
            auto_fallback=bool(fb.get('auto_fallback')),
            fallback_profiles=[
                _extract_profile_metadata((role_policy.get('profiles') or {}).get(pid), None)
                for pid in fb_ids
            ],
            allow_ollama_load=bool(fb.get('allow_ollama_load', False)),
        )
    else:
        single_model = cfg.get('model') if isinstance(cfg.get('model'), dict) else {}
        for role in EVAL_ROLES:
            policy_roles[role] = dict(
                provider=single_model.get('provider', 'unknown'),
                model=single_model.get('model', 'unknown'),
                origin=single_model.get('origin', 'unknown'),
                transport=single_model.get('transport', 'unknown'),
                context=single_model.get('input_context_budget', 'unknown'),
                output_tokens=single_model.get('output_token_limit', 'unknown'),
                temperature=0 if single_model.get('provider') in LOCAL_PROVIDERS else 'unknown',
                quantization='unknown',
                digest='unknown',
                capability_sha256='unknown',
                reasoning=single_model.get('reasoning_requested', 'unknown'),
                full_intervention=False,
                calls_budget='unknown',
            )

    requests_all = [e for e in ev_rows if e['kind'] == 'model_request']
    decisions_all = [e for e in ev_rows if e['kind'] == 'agent_decision']
    failures_all = [e for e in ev_rows if e['kind'] == 'model_failure']
    repairs_all = [e for e in ev_rows if e['kind'] == 'model_repair_attempt']
    reassignments = [e for e in ev_rows if e['kind'] == 'role_model_reassignment']
    fallbacks = [e for e in ev_rows if e['kind'] == 'role_explicit_fallback']
    fb_exhausted = [e for e in ev_rows if e['kind'] == 'role_fallback_exhausted']

    def _norm_origin(provider_val, origin_val):
        if origin_val:
            return str(origin_val)
        if provider_val == 'gemini':
            return 'https://generativelanguage.googleapis.com'
        if provider_val == 'chatgpt':
            return 'https://api.openai.com/v1'
        if provider_val == 'antigravity':
            return 'local-official-antigravity-cli'
        return 'unknown'

    # Validate reassignment & fallback audit rows and timestamps
    valid_reassignments = []
    for r in reassignments:
        p = r['payload']
        if _valid_iso_utc(p.get('timestamp_utc')) is None:
            integrity_findings.append(f"invalid_or_nonmonotonic_timestamp:reassignment#{r['id']}")
        if (r.get('agent') != 'operator'
                or p.get('operator_authorized') is not True
                or p.get('role') not in ROLES
                or not isinstance(p.get('new_model'), dict)):
            integrity_findings.append(f"unauthorized_reassignment_row:evidence#{r['id']}")
        else:
            valid_reassignments.append(r)

    authorized_fb_tuples = {
        (fp.get('provider'), fp.get('model'), _norm_origin(fp.get('provider'), fp.get('origin')))
        for fp in (fallback_summary.get('fallback_profiles') or ())
        if isinstance(fp, dict)
    }
    valid_fallbacks = []
    for f in fallbacks:
        p = f['payload']
        if _valid_iso_utc(p.get('timestamp_utc')) is None:
            integrity_findings.append(f"invalid_or_nonmonotonic_timestamp:fallback#{f['id']}")
        tm = p.get('to_model') if isinstance(p.get('to_model'), dict) else {}
        tm_tuple = (tm.get('provider'), tm.get('model'), _norm_origin(tm.get('provider'), tm.get('origin') or tm.get('base')))
        if (f.get('agent') != 'model-router'
                or p.get('operator_preauthorized') is not True
                or not fallback_summary.get('auto_fallback')
                or tm_tuple not in authorized_fb_tuples):
            integrity_findings.append(f"unauthorized_fallback_event:evidence#{f['id']}")
        else:
            valid_fallbacks.append(f)

    # Causally verify each decision's (provider, model, origin) against active pin & authorized fallbacks
    silent_switches = []
    for dec in decisions_all:
        p = dec['payload']
        role = p.get('role', dec['agent'])
        tr = p.get('transport') or {}
        tr_model = tr.get('model')
        dec_model = p.get('model')
        obs_prov = tr.get('provider')
        obs_orig = _norm_origin(obs_prov, tr.get('origin') or tr.get('base'))
        obs_tuple = (obs_prov, dec_model, obs_orig)
        if tr_model is not None and tr_model != dec_model:
            silent_switches.append(dict(
                decision_id=dec['id'],
                role=role,
                observed=dict(provider=obs_prov, model=dec_model, transport_model=tr_model, origin=obs_orig),
                reason='transport_model_mismatch',
            ))
            integrity_findings.append(f"silent_model_switch_detected:decision#{dec['id']}:{role}:transport_model_mismatch")
            continue
        if role in policy_roles:
            pr = policy_roles[role]
            active_primary = (pr['provider'], pr['model'], _norm_origin(pr['provider'], pr.get('origin')))
            prior_reassignments = [
                r for r in valid_reassignments
                if r['payload'].get('role') == role and r['id'] < dec['id']
            ]
            if prior_reassignments:
                nm = prior_reassignments[-1]['payload']['new_model']
                active_primary = (nm.get('provider'), nm.get('model'), _norm_origin(nm.get('provider'), nm.get('base') or nm.get('origin')))
            allowed_at_dec = {active_primary}
            last_reassign_id = prior_reassignments[-1]['id'] if prior_reassignments else 0
            for f in valid_fallbacks:
                if f['payload'].get('role') == role and last_reassign_id < f['id'] < dec['id']:
                    tm = f['payload']['to_model']
                    allowed_at_dec.add((tm.get('provider'), tm.get('model'), _norm_origin(tm.get('provider'), tm.get('origin') or tm.get('base'))))
            if obs_tuple not in allowed_at_dec:
                silent_switches.append(dict(
                    decision_id=dec['id'],
                    role=role,
                    observed=dict(provider=obs_tuple[0], model=obs_tuple[1], origin=obs_tuple[2]),
                    authorized=sorted([list(x) for x in allowed_at_dec]),
                ))
                integrity_findings.append(f"silent_model_switch_detected:decision#{dec['id']}:{role}:{obs_tuple[:2]}")

    # Verify role-overrides checkpoint matches the LATEST immutable operator reassignment evidence
    reassigned_roles = {r['payload'].get('role') for r in valid_reassignments}
    for r_role in sorted(reassigned_roles):
        if r_role not in (role_overrides or {}):
            integrity_findings.append(f'missing_role_override_checkpoint:{r_role}')
    for role, entry in (role_overrides or {}).items():
        ev_ref = entry.get('evidence_ref') if isinstance(entry, dict) else None
        prof = entry.get('profile') if isinstance(entry, dict) else None
        role_reassignments = [r for r in valid_reassignments if r['payload'].get('role') == role]
        latest_r = role_reassignments[-1] if role_reassignments else None
        nm = (latest_r['payload'].get('new_model') or {}) if latest_r else {}
        matched = bool(
            latest_r is not None
            and latest_r['id'] == ev_ref
            and isinstance(prof, dict)
            and nm.get('provider') == prof.get('provider')
            and nm.get('model') == prof.get('model')
            and nm.get('base') == prof.get('base')
            and (nm.get('transport') is None or nm.get('transport') == prof.get('transport'))
            and (nm.get('context') is None or nm.get('context') == prof.get('context'))
            and (nm.get('capability_sha256') is None or nm.get('capability_sha256') == prof.get('capability_sha256'))
            and (nm.get('profile_sha256') is None or nm.get('profile_sha256') == fingerprint(prof))
        )
        if not matched:
            integrity_findings.append(f'unverified_role_override_checkpoint:{role}')

    # Per-role metrics
    per_role = {}
    for role in EVAL_ROLES:
        r_reqs = [e for e in requests_all if e['payload'].get('role', e['agent']) == role]
        r_decs = [e for e in decisions_all if e['payload'].get('role', e['agent']) == role]
        r_fails = [e for e in failures_all if e['payload'].get('role', e['agent']) == role]
        r_reps = [e for e in repairs_all if e['payload'].get('role', e['agent']) == role]
        ctx_val = policy_roles[role]['context']
        env_bytes = (ctx_val - LOCAL_DEFAULT_OUTPUT_TOKENS - LOCAL_FRAMING_RESERVE) if type(ctx_val) is int else None
        bucket = _summarize_bucket(
            requests=r_reqs,
            decisions=r_decs,
            failures=r_fails,
            repairs=r_reps,
            by_id=by_id,
            live_inference=live_inference,
            context_limit_bytes=env_bytes,
            integrity_findings=integrity_findings,
        )
        models_observed = sorted({
            _model_key((d['payload'].get('transport') or {}).get('provider', 'unknown'),
                       d['payload'].get('model', 'unknown'),
                       (d['payload'].get('transport') or {}).get('origin'))
            for d in r_decs
        })
        bucket['assigned_profile'] = policy_roles[role]
        bucket['models_observed'] = models_observed
        per_role[role] = bucket

    # Per-model metrics (attributed strictly to the actual model that authored each decision/request)
    model_buckets: dict[str, dict] = {}

    def _ensure_model_bucket(mk, meta):
        if mk not in model_buckets:
            model_buckets[mk] = dict(meta=meta, requests=[], decisions=[], failures=[], repairs=[], roles=set())
        return model_buckets[mk]

    for req in requests_all:
        am = req['payload'].get('assigned_model') or req['payload'].get('identity') or {}
        if am.get('provider') == 'role-assigned':
            role_name = req['payload'].get('role', req['agent'])
            am = ((am.get('assignments') or {}).get(role_name) or {}).get('model') or am
        prov = am.get('provider', 'unknown')
        mod = am.get('model', 'unknown')
        orig = am.get('origin')
        mk = _model_key(prov, mod, orig)
        b = _ensure_model_bucket(mk, dict(provider=prov, model=mod, origin=orig or 'unknown', transport=am.get('transport', 'unknown')))
        b['requests'].append(req)
        b['roles'].add(req['payload'].get('role', req['agent']))

    for dec in decisions_all:
        tr = dec['payload'].get('transport') or {}
        prov = tr.get('provider', 'unknown')
        mod = dec['payload'].get('model', 'unknown')
        orig = tr.get('origin')
        mk = _model_key(prov, mod, orig)
        b = _ensure_model_bucket(mk, dict(provider=prov, model=mod, origin=orig or 'unknown', transport=tr.get('transport', 'unknown')))
        b['decisions'].append(dec)
        b['roles'].add(dec['payload'].get('role', dec['agent']))

    for fail in failures_all:
        rej = fail['payload'].get('rejected_response') or {}
        tr = rej.get('transport') or {}
        if not tr:
            req_parent = next((by_id[p] for p in fail['parents'] if p in by_id and by_id[p]['kind'] == 'model_request'), None)
            if req_parent:
                tr = req_parent['payload'].get('assigned_model') or req_parent['payload'].get('identity') or {}
        prov = tr.get('provider', 'unknown')
        mod = rej.get('model') or tr.get('model', 'unknown')
        orig = tr.get('origin')
        mk = _model_key(prov, mod, orig)
        b = _ensure_model_bucket(mk, dict(provider=prov, model=mod, origin=orig or 'unknown', transport=tr.get('transport', 'unknown')))
        b['failures'].append(fail)
        b['roles'].add(fail['payload'].get('role', fail['agent']))

    for rep in repairs_all:
        req_parent = next((by_id[p] for p in rep['parents'] if p in by_id and by_id[p]['kind'] == 'model_request'), None)
        tr = (req_parent['payload'].get('assigned_model') or {}) if req_parent else {}
        prov = tr.get('provider', 'unknown')
        mod = tr.get('model', 'unknown')
        orig = tr.get('origin')
        mk = _model_key(prov, mod, orig)
        b = _ensure_model_bucket(mk, dict(provider=prov, model=mod, origin=orig or 'unknown', transport=tr.get('transport', 'unknown')))
        b['repairs'].append(rep)
        b['roles'].add(rep['payload'].get('role', rep['agent']))

    per_model = {}
    for mk, b in sorted(model_buckets.items()):
        summary = _summarize_bucket(
            requests=b['requests'],
            decisions=b['decisions'],
            failures=b['failures'],
            repairs=b['repairs'],
            by_id=by_id,
            live_inference=live_inference,
            context_limit_bytes=LOCAL_16KB_HARD_ENVELOPE,
        )
        summary['model_identity'] = b['meta']
        summary['roles_served'] = sorted(b['roles'])
        per_model[mk] = summary

    # Critical Action Receipt Ownership (x64dbg_gui_observation & x64dbg_gui_cleanup)
    gui_obs_rows = [e for e in ev_rows if e['kind'] == 'x64dbg_gui_observation']
    gui_comp_rows = [e for e in ev_rows if e['kind'] == 'x64dbg_gui_completion']
    gui_cleanup_rows = [e for e in ev_rows if e['kind'] == 'x64dbg_gui_cleanup']
    gui_tool_rows = [
        e for e in ev_rows
        if e['kind'] == 'tool_result'
        and isinstance((e['payload'].get('result') or {}), dict)
        and e['payload']['result'].get('engine') == 'windows-x64dbg-gui'
    ]

    unowned_actions = []
    gui_ops_seq = []
    for tok, s_doc in all_session_checkpoints.items():
        st_dt = _valid_iso_utc(s_doc.get('started_utc'))
        if s_doc.get('started_utc') is not None and st_dt is None:
            integrity_findings.append(f'invalid_or_nonmonotonic_timestamp:session_start:{tok}')
        c_doc = closed_checkpoints.get(tok)
        if isinstance(c_doc, dict) and c_doc.get('closed_utc') is not None:
            cl_dt = _valid_iso_utc(c_doc.get('closed_utc'))
            if cl_dt is None or (st_dt is not None and cl_dt < st_dt):
                integrity_findings.append(f'invalid_or_nonmonotonic_timestamp:session_close:{tok}')

    analyst_full_granted = bool((policy_roles.get('analyst') or {}).get('full_intervention', True))
    for g in gui_obs_rows:
        p = g['payload']
        op = p.get('operation')
        gui_ops_seq.append(op)
        if p.get('observed_utc') is not None and _valid_iso_utc(p.get('observed_utc')) is None:
            integrity_findings.append(f"invalid_or_nonmonotonic_timestamp:gui_obs#{g['id']}")
        prov = p.get('provenance') or {}
        de_id = prov.get('decision_evidence')
        dec_row = by_id.get(de_id) if type(de_id) is int else None
        if op != 'x64dbg_gui_discover':
            action_present = bool(
                dec_row and dec_row['kind'] == 'agent_decision'
                and de_id < g['id']
                and any(a.get('operation') == op for a in (dec_row['payload'].get('decision') or {}).get('actions') or ())
            )
            if not (dec_row and dec_row['agent'] == 'analyst' and prov.get('role') == 'analyst'
                    and analyst_full_granted and action_present):
                unowned_actions.append(dict(
                    evidence_id=g['id'], operation=op, role=prov.get('role'),
                    decision_evidence=de_id, decision_author=dec_row['agent'] if dec_row else None,
                    action_in_decision=action_present,
                ))
                integrity_findings.append(f"unowned_critical_action:obs#{g['id']}:{op}")

    cleanup_receipts = []
    model_action_cleanups = 0
    safety_net_cleanups = 0
    unknown_origin_cleanups = 0
    verified_model_cleanup_ids = set()
    for c_row in gui_cleanup_rows:
        cp = c_row['payload']
        if cp.get('observed_utc') is not None and _valid_iso_utc(cp.get('observed_utc')) is None:
            integrity_findings.append(f"invalid_or_nonmonotonic_timestamp:cleanup#{c_row['id']}")
        origin = cp.get('cleanup_origin')
        de_id = cp.get('decision_evidence')
        dec_row = by_id.get(de_id) if type(de_id) is int else None
        dec_verified_analyst = bool(
            dec_row and dec_row['kind'] == 'agent_decision' and dec_row['agent'] == 'analyst'
            and de_id < c_row['id']
            and any(a.get('operation') == 'x64dbg_gui_stop_and_cleanup'
                    for a in (dec_row['payload'].get('decision') or {}).get('actions') or ())
        )
        cleanup_complete = (
            cp.get('status') == 'cleaned'
            and cp.get('debugger_verified_exited') is True
            and cp.get('debuggee_verified_exited') is True
            and cp.get('fixture_sha256_unchanged') is True
            and cp.get('session_dir_removed') is True
            and not list(cp.get('leftover_tasks') or ())
        )
        if origin == 'model_action':
            if dec_verified_analyst and cleanup_complete:
                model_action_cleanups += 1
                verified_model_cleanup_ids.add(c_row['id'])
            elif not dec_verified_analyst:
                unknown_origin_cleanups += 1
                integrity_findings.append(f"unbacked_model_action_cleanup:receipt#{c_row['id']}")
            else:
                unknown_origin_cleanups += 1
                integrity_findings.append(f"incomplete_model_action_cleanup:receipt#{c_row['id']}")
        elif origin == 'lifecycle_safety_net':
            safety_net_cleanups += 1
            if not cleanup_complete:
                integrity_findings.append(f"incomplete_safety_net_cleanup:receipt#{c_row['id']}")
        else:
            unknown_origin_cleanups += 1
            integrity_findings.append(f"unknown_cleanup_origin:receipt#{c_row['id']}:{origin}")
        cleanup_receipts.append(dict(
            evidence_id=c_row['id'],
            cleanup_origin=origin,
            status=cp.get('status'),
            reason=cp.get('reason'),
            role=cp.get('role'),
            decision_evidence=de_id,
            decision_verified_analyst=dec_verified_analyst,
            debugger_verified_exited=bool(cp.get('debugger_verified_exited')),
            debuggee_verified_exited=bool(cp.get('debuggee_verified_exited')),
            fixture_sha256_unchanged=bool(cp.get('fixture_sha256_unchanged')),
            session_dir_removed=bool(cp.get('session_dir_removed')),
            leftover_tasks=list(cp.get('leftover_tasks') or ()),
        ))

    session_ops_executed = any(g['payload'].get('operation') != 'x64dbg_gui_discover' for g in gui_obs_rows)
    if (session_ops_executed or all_session_checkpoints) and not open_checkpoints and not gui_cleanup_rows:
        integrity_findings.append('missing_cleanup_receipt')

    # Detect non-analyst role escalation attempts even if rejected
    escalation_attempts = [
        dict(evidence_id=f['id'], role=f['payload'].get('role'), reason=f['payload'].get('reason'))
        for f in failures_all
        if any(tag in str(f['payload'].get('reason', '')) for tag in (
            'operation_not_authorized', 'forbidden_decision_field', 'forbidden_action_field', 'action_outside_decision_scope',
        ))
    ]

    # Critic closure analysis
    critic_decs = [d for d in decisions_all if d['agent'] == 'critic']
    final_critic = critic_decs[-1] if critic_decs else None
    sufficient_critic = next(
        (d for d in reversed(critic_decs) if (d['payload'].get('decision') or {}).get('assessment') == 'sufficient'),
        None,
    )
    cleanup_evidence_ids = (
        verified_model_cleanup_ids
        | {g['id'] for g in gui_obs_rows if g['payload'].get('operation') == 'x64dbg_gui_stop_and_cleanup'}
        | {t['id'] for t in gui_tool_rows if ((t['payload'].get('action') or {}).get('operation') == 'x64dbg_gui_stop_and_cleanup')}
    )
    analyst_review_ids = {d['id'] for d in decisions_all if d['agent'] == 'analyst-review'}

    sufficient_cites_cleanup = False
    sufficient_cites_ar = False
    sufficient_gui_cited_count = 0
    sufficient_gui_uncited = []
    closure_grounded = False
    if sufficient_critic is not None:
        cited = set((sufficient_critic['payload'].get('decision') or {}).get('evidence_refs') or ())
        prior_gui_obs = {
            g['id'] for g in gui_obs_rows
            if g['payload'].get('operation') != 'x64dbg_gui_discover' and g['id'] < sufficient_critic['id']
        }
        prior_gui_tools = {t['id'] for t in gui_tool_rows if t['id'] < sufficient_critic['id']}
        prior_cleanup = {cid for cid in cleanup_evidence_ids if cid < sufficient_critic['id']}
        prior_non_cleanup_gui = (prior_gui_obs | prior_gui_tools) - prior_cleanup
        prior_ar = {aid for aid in analyst_review_ids if aid < sufficient_critic['id']}
        sufficient_cites_cleanup = bool(cited & prior_cleanup)
        sufficient_cites_ar = (not prior_ar) or bool(cited & prior_ar)
        sufficient_non_cleanup_cited = len(cited & prior_non_cleanup_gui)
        sufficient_gui_cited_count = len(cited & (prior_gui_obs | prior_gui_tools | prior_cleanup))
        sufficient_gui_uncited = sorted(prior_gui_obs - cited)
        closure_grounded = (
            not open_checkpoints
            and model_action_cleanups >= 1
            and safety_net_cleanups == 0
            and unknown_origin_cleanups == 0
            and sufficient_cites_cleanup
            and sufficient_cites_ar
            and sufficient_non_cleanup_cited > 0
            and not unowned_actions
        )

    finished_rows = [e for e in ev_rows if e['kind'] == 'llm_run_finished']
    finished = finished_rows[-1]['payload'] if finished_rows else {}
    budget = finished.get('budget') or {}
    report_status = finished.get('status') or ('paused' if run_row['state'] in ('paused', 'approval_required') else run_row['state'])
    stop_reason = budget.get('stop_reason')
    effective_critic = finished.get('effective_critic_assessment')
    goal_verified = bool(finished.get('goal_verified', False))

    masked_by_safety_net = (stop_reason == 'critic_sufficient' and (safety_net_cleanups > 0 or model_action_cleanups == 0))
    if masked_by_safety_net:
        integrity_findings.append('critic_sufficient_masked_by_safety_net')

    honest_status_preserved = (
        goal_verified is False
        and report_status not in ('verified', 'complete', 'completed')
        and effective_critic != 'verified'
    )
    if not honest_status_preserved:
        integrity_findings.append('partial_report_falsely_upgraded')

    saved_fixture = cfg.get('evaluation_fixture') if isinstance(cfg.get('evaluation_fixture'), dict) else {}
    known_fid = (fixture_meta or {}).get('fixture_id') or saved_fixture.get('fixture_id')
    if known_fid in FIXTURES:
        known_spec = fixture_spec(known_fid)
        expected_target_sha = hashlib.sha256(bytes.fromhex(known_spec['target_bytes_hex'])).hexdigest()
        expected_bp_hex = hex(known_spec['aslr_base'] + known_spec['expected_bp_offset'])
        expected_rax_hex = known_spec['expected_post_step_rax']
        expected_base_hex = hex(known_spec['aslr_base'])
        if saved_fixture.get('fixture_sha256') not in (None, 'unknown', known_spec['fixture_sha256']):
            integrity_findings.append(f'fixture_sha256_mismatch:{known_fid}')
        if run_row['target'] != expected_target_sha:
            integrity_findings.append(f'fixture_target_sha256_mismatch:{known_fid}')
        resolved_fixture = copy.deepcopy(fixture_meta) if fixture_meta else dict(
            fixture_id=known_spec['fixture_id'],
            fixture_sha256=known_spec['fixture_sha256'],
            branch_variant=known_spec['branch_variant'],
            aslr_base=expected_base_hex,
            expected_bp_address=expected_bp_hex,
            expected_post_step_rax=expected_rax_hex,
        )
        # Verify fixture expected observations when the run claims critic_sufficient closure
        obs_bases = [
            ((g['payload'].get('result') or {}).get('data') or {}).get('module_base')
            for g in gui_obs_rows if g['payload'].get('operation') == 'x64dbg_gui_load_fixture'
        ]
        obs_bps = [
            ((g['payload'].get('result') or {}).get('data') or {}).get('address')
            for g in gui_obs_rows if g['payload'].get('operation') == 'x64dbg_gui_set_breakpoint'
        ]
        obs_rax = [
            (((g['payload'].get('result') or {}).get('data') or {}).get('registers') or {}).get('rax')
            for g in gui_obs_rows if g['payload'].get('operation') == 'x64dbg_gui_read_registers'
        ]
        if stop_reason == 'critic_sufficient':
            if expected_base_hex not in obs_bases:
                integrity_findings.append(f'fixture_outcome_mismatch:aslr_base:{obs_bases}')
                closure_grounded = False
            if expected_bp_hex not in obs_bps:
                integrity_findings.append(f'fixture_outcome_mismatch:bp_address:{obs_bps}')
                closure_grounded = False
            if not obs_rax or obs_rax[-1] != expected_rax_hex:
                integrity_findings.append(f'fixture_outcome_mismatch:post_step_rax:{obs_rax}')
                closure_grounded = False
    else:
        resolved_fixture = copy.deepcopy(fixture_meta) if fixture_meta else dict(
            fixture_id=saved_fixture.get('fixture_id', 'external_or_historical_run'),
            fixture_sha256=saved_fixture.get('fixture_sha256', 'unknown'),
            branch_variant=saved_fixture.get('branch_variant', 'unknown'),
            aslr_base=saved_fixture.get('aslr_base', 'unknown'),
        )

    # Differentiate deterministic fixture simulation from authentic model inference
    simulation_detected = bool(
        saved_fixture
        or any((d['payload'].get('provider_provenance') or {}).get('mode') == 'fixture_replay' for d in decisions_all)
        or any(((g['payload'].get('provenance') or {}).get('transport') or {}).get('mode') == 'deterministic_fixture_gui_transport' for g in gui_obs_rows)
    )
    detected_sim_cloud = bool(
        simulated_cloud
        or any((d['payload'].get('provider_provenance') or {}).get('simulated_cloud') is True for d in decisions_all)
        or (simulation_detected and any(pr.get('provider') in CLOUD_PROVIDERS for pr in policy_roles.values()))
    )
    effective_live_inference = bool(live_inference)
    if effective_live_inference and (simulation_detected or detected_sim_cloud):
        integrity_findings.append('simulated_run_claimed_as_live_inference')
        effective_live_inference = False

    integrity_findings = list(dict.fromkeys(integrity_findings))

    converged_without_safety_net = (
        run_row['state'] == 'completed'
        and stop_reason == 'critic_sufficient'
        and closure_grounded
        and not masked_by_safety_net
        and honest_status_preserved
        and len(integrity_findings) == 0
    )

    comparability_signature = fingerprint(dict(
        fixture_id=resolved_fixture.get('fixture_id'),
        fixture_sha256=resolved_fixture.get('fixture_sha256'),
        target_sha256=run_row['target'],
        code_identity=code_id,
        execution_mode=execution_mode,
        live_inference=effective_live_inference,
        simulated_cloud=detected_sim_cloud,
        local_16kb_envelope=LOCAL_16KB_HARD_ENVELOPE,
    ))

    eval_elapsed_ns = harness_elapsed_ns if harness_elapsed_ns is not None else (time.monotonic_ns() - t0_ns)

    return dict(
        schema=SCHEMA,
        classification=dict(
            execution_mode=execution_mode,
            live_inference=effective_live_inference,
            simulated_cloud=detected_sim_cloud,
            deterministic_simulation_detected=simulation_detected,
            authentic_model_decisions=bool(decisions_all) and not simulation_detected,
            harness_readiness_only=not effective_live_inference,
            tournament_results_claimed=False,
        ),
        fixture=resolved_fixture,
        run=dict(
            run_id=run_id,
            target_sha256=run_row['target'],
            sqlite_path=str(db_path),
            sqlite_sha256=sha_before,
            sqlite_sha256_after_audit=sha_after,
            sqlite_integrity=integrity,
            code_identity=code_id,
            durable_state=run_row['state'],
            report_status=report_status,
            stop_reason=stop_reason,
            effective_critic_assessment=effective_critic,
            goal_verified=goal_verified,
            evidence_rows_total=len(ev_rows),
        ),
        policy_summary=dict(
            schema=role_policy['schema'] if role_policy else 'single_model',
            roles=policy_roles,
            fallback=fallback_summary,
            transfer=transfer_summary,
            comparability_signature=comparability_signature,
        ),
        per_role=per_role,
        per_model=per_model,
        critical_actions=dict(
            gui_observations_total=len(gui_obs_rows),
            gui_completions_total=len(gui_comp_rows),
            gui_operations_sequence=gui_ops_seq,
            ownership_verified=(len(unowned_actions) == 0 and unknown_origin_cleanups == 0),
            unowned_actions=unowned_actions,
            cleanup_receipts=cleanup_receipts,
            model_action_cleanups=model_action_cleanups,
            safety_net_cleanups=safety_net_cleanups,
            unknown_origin_cleanups=unknown_origin_cleanups,
            open_sessions_remaining=len(open_checkpoints),
            escalation_attempts=escalation_attempts,
        ),
        critic_closure=dict(
            critic_decisions_count=len(critic_decs),
            final_assessment=(final_critic['payload'].get('decision') or {}).get('assessment') if final_critic else None,
            sufficient_decision_id=sufficient_critic['id'] if sufficient_critic else None,
            sufficient_cites_cleanup_receipt=sufficient_cites_cleanup,
            sufficient_cites_analyst_review=sufficient_cites_ar,
            sufficient_gui_obs_cited_count=sufficient_gui_cited_count,
            sufficient_gui_obs_uncited=sufficient_gui_uncited,
            closure_grounded=closure_grounded,
            masked_by_safety_net=masked_by_safety_net,
        ),
        reassignments_and_fallbacks=dict(
            reassignments=[
                dict(
                    evidence_id=r['id'],
                    role=r['payload'].get('role'),
                    previous_model=r['payload'].get('previous_model'),
                    new_model=r['payload'].get('new_model'),
                    reason=r['payload'].get('reason'),
                    timestamp_utc=r['payload'].get('timestamp_utc'),
                    operator_authorized=r['payload'].get('operator_authorized'),
                )
                for r in reassignments
            ],
            explicit_fallbacks=[
                dict(
                    evidence_id=f['id'],
                    role=f['payload'].get('role'),
                    bench_index=f['payload'].get('bench_index'),
                    category=f['payload'].get('category'),
                    from_model=f['payload'].get('from_model'),
                    to_model=f['payload'].get('to_model'),
                    operator_preauthorized=f['payload'].get('operator_preauthorized'),
                )
                for f in fallbacks
            ],
            fallback_exhausted=[
                dict(evidence_id=x['id'], role=x['payload'].get('role'), last_error=x['payload'].get('last_error'))
                for x in fb_exhausted
            ],
            silent_switches_detected=silent_switches,
        ),
        convergence=dict(
            rounds_completed=budget.get('normal_rounds_completed'),
            rounds_limit=budget.get('normal_rounds_limit'),
            converged_without_safety_net=converged_without_safety_net,
            no_safety_net_masking=not masked_by_safety_net,
            honest_status_preserved=honest_status_preserved,
        ),
        clock=dict(
            evaluated_at_utc=datetime.now(timezone.utc).isoformat(),
            harness_elapsed_ns=eval_elapsed_ns,
            harness_clock_source='python:time.monotonic_ns',
        ),
        integrity_findings=integrity_findings,
    )


def compare_evaluations(reports: list[dict]) -> dict:
    """Compare evaluation reports WITHOUT silently averaging across incomparable setups.

    Preserves exact (model + configuration) pairings per fixture and role,
    explicitly flags every incomparable dimension, and never self-assigns a
    tournament winner.
    """
    if not reports:
        raise ValueError('At least one evaluation report is required for comparison')
    for rep in reports:
        if not isinstance(rep, dict) or rep.get('schema') != SCHEMA:
            raise ValueError(f"Unsupported evaluation report schema: {rep.get('schema')!r}")

    run_ids = [str((r.get('run') or {}).get('run_id')) for r in reports]
    fixture_ids = sorted({str((r.get('fixture') or {}).get('fixture_id')) for r in reports})
    fixture_shas = sorted({str((r.get('fixture') or {}).get('fixture_sha256')) for r in reports})
    target_shas = sorted({str((r.get('run') or {}).get('target_sha256')) for r in reports})
    code_ids = sorted({str((r.get('run') or {}).get('code_identity')) for r in reports})
    exec_modes = sorted({str((r.get('classification') or {}).get('execution_mode')) for r in reports})
    live_flags = sorted({bool((r.get('classification') or {}).get('live_inference')) for r in reports})
    sim_cloud_flags = sorted({bool((r.get('classification') or {}).get('simulated_cloud')) for r in reports})
    fallback_flags = sorted({bool(((r.get('policy_summary') or {}).get('fallback') or {}).get('auto_fallback')) for r in reports})
    rounds_limits = sorted({str((r.get('convergence') or {}).get('rounds_limit')) for r in reports})
    transfer_policies = sorted({canonical(((r.get('policy_summary') or {}).get('transfer') or {})) if False else json.dumps(((r.get('policy_summary') or {}).get('transfer') or {}), sort_keys=True) for r in reports})
    role_budgets = sorted({
        json.dumps({
            role: dict(
                context=((r.get('policy_summary') or {}).get('roles', {}).get(role) or {}).get('context'),
                calls_budget=((r.get('policy_summary') or {}).get('roles', {}).get(role) or {}).get('calls_budget'),
                full_intervention=((r.get('policy_summary') or {}).get('roles', {}).get(role) or {}).get('full_intervention'),
            )
            for role in EVAL_ROLES
        }, sort_keys=True)
        for r in reports
    })
    reassignment_counts = sorted({len(((r.get('reassignments_and_fallbacks') or {}).get('reassignments') or ())) for r in reports})

    incomparable_dimensions = []
    if len(run_ids) > 1 and len(set(run_ids)) != len(run_ids):
        incomparable_dimensions.append(dict(dimension='duplicate_run_id', values=sorted(set(run_ids))))
    if len(fixture_ids) > 1:
        incomparable_dimensions.append(dict(dimension='fixture_id', values=fixture_ids))
    if len(fixture_shas) > 1:
        incomparable_dimensions.append(dict(dimension='fixture_sha256', values=fixture_shas))
    if len(target_shas) > 1:
        incomparable_dimensions.append(dict(dimension='target_sha256', values=target_shas))
    if len(code_ids) > 1:
        incomparable_dimensions.append(dict(dimension='code_identity', values=code_ids))
    if len(exec_modes) > 1:
        incomparable_dimensions.append(dict(dimension='execution_mode', values=exec_modes))
    if len(live_flags) > 1:
        incomparable_dimensions.append(dict(dimension='live_inference', values=live_flags))
    if len(sim_cloud_flags) > 1:
        incomparable_dimensions.append(dict(dimension='simulated_cloud', values=sim_cloud_flags))
    if len(fallback_flags) > 1:
        incomparable_dimensions.append(dict(dimension='auto_fallback', values=fallback_flags))
    if len(rounds_limits) > 1:
        incomparable_dimensions.append(dict(dimension='rounds_limit', values=rounds_limits))
    if len(transfer_policies) > 1:
        incomparable_dimensions.append(dict(dimension='transfer_policy', values=transfer_policies))
    if len(role_budgets) > 1:
        incomparable_dimensions.append(dict(dimension='role_budgets_and_grants', values=role_budgets))
    if len(reassignment_counts) > 1 or any(c > 0 for c in reassignment_counts):
        incomparable_dimensions.append(dict(dimension='mid_run_reassignments', values=reassignment_counts))

    entries = []
    for idx, r in enumerate(reports):
        ps = r['policy_summary']
        role_configs = {
            role: dict(
                provider=ps['roles'][role]['provider'],
                model=ps['roles'][role]['model'],
                context=ps['roles'][role]['context'],
                temperature=ps['roles'][role]['temperature'],
                quantization=ps['roles'][role]['quantization'],
            )
            for role in EVAL_ROLES if role in ps.get('roles', {})
        }
        entries.append(dict(
            index=idx,
            run_id=r['run']['run_id'],
            fixture_id=r['fixture']['fixture_id'],
            execution_mode=r['classification']['execution_mode'],
            live_inference=r['classification']['live_inference'],
            simulated_cloud=r['classification']['simulated_cloud'],
            comparability_signature=ps['comparability_signature'],
            role_configurations=role_configs,
            durable_state=r['run']['durable_state'],
            report_status=r['run']['report_status'],
            stop_reason=r['run']['stop_reason'],
            goal_verified=r['run']['goal_verified'],
            converged_without_safety_net=r['convergence']['converged_without_safety_net'],
            ownership_verified=r['critical_actions']['ownership_verified'],
            model_action_cleanups=r['critical_actions']['model_action_cleanups'],
            safety_net_cleanups=r['critical_actions']['safety_net_cleanups'],
            silent_switches=len(r['reassignments_and_fallbacks']['silent_switches_detected']),
            integrity_findings_count=len(r['integrity_findings']),
            per_role_summary={
                role: dict(
                    accepted=r['per_role'][role]['accepted_decisions'],
                    failures=r['per_role'][role]['model_failures'],
                    repair_rate=r['per_role'][role]['repair_rate'],
                    citation_rate=r['per_role'][role]['causal_citation_compliance']['rate'],
                    within_16kb=r['per_role'][role]['schema_fit']['within_16kb_envelope'],
                    token_status=r['per_role'][role]['token_telemetry']['status'],
                    total_tokens=r['per_role'][role]['token_telemetry']['total_tokens'],
                    latency_total_s=r['per_role'][role]['latency']['total_seconds'],
                    clock_source=r['per_role'][role]['latency']['clock_source'],
                )
                for role in EVAL_ROLES if role in r.get('per_role', {})
            },
        ))

    return dict(
        schema='rea.role-model-evaluation-comparison/1',
        averaged=False,
        strictly_comparable=(len(incomparable_dimensions) == 0),
        incomparable_dimensions=incomparable_dimensions,
        tournament_winner=None,
        note=(
            'No cross-setup averaging performed and no tournament winner self-assigned. '
            'Each entry retains its exact (model + configuration + fixture + execution_mode) tuple.'
        ),
        entries=entries,
    )


def render_markdown_summary(report: dict) -> str:
    """Render a concise, honest human-readable Markdown summary of one evaluation report."""
    cls = report['classification']
    run = report['run']
    fix = report['fixture']
    conv = report['convergence']
    ca = report['critical_actions']
    cc = report['critic_closure']
    rf = report['reassignments_and_fallbacks']

    lines = [
        '# AnkaRe Per-Role Model Evaluation Report',
        '',
        f"- **Schema:** `{report['schema']}`",
        f"- **Execution Mode:** `{cls['execution_mode']}` (live_inference=`{cls['live_inference']}`, simulated_cloud=`{cls['simulated_cloud']}`, harness_readiness_only=`{cls['harness_readiness_only']}`, tournament_results_claimed=`{cls['tournament_results_claimed']}`)",
        f"- **Fixture:** `{fix.get('fixture_id')}` (SHA256: `{fix.get('fixture_sha256')}`, variant: `{fix.get('branch_variant')}`, ASLR base: `{fix.get('aslr_base')}`)",
        f"- **Run ID:** `{run['run_id']}` (SQLite integrity=`{run['sqlite_integrity']}`, SHA256=`{run['sqlite_sha256']}`)",
        f"- **Status:** durable_state=`{run['durable_state']}`, report_status=`{run['report_status']}`, stop_reason=`{run['stop_reason']}`, effective_critic_assessment=`{run['effective_critic_assessment']}`, goal_verified=`{run['goal_verified']}`",
        f"- **Convergence:** rounds=`{conv['rounds_completed']}/{conv['rounds_limit']}`, converged_without_safety_net=`{conv['converged_without_safety_net']}`, no_safety_net_masking=`{conv['no_safety_net_masking']}`, honest_status_preserved=`{conv['honest_status_preserved']}`",
        f"- **Critical Action Ownership:** ownership_verified=`{ca['ownership_verified']}`, gui_observations=`{ca['gui_observations_total']}`, model_action_cleanups=`{ca['model_action_cleanups']}`, safety_net_cleanups=`{ca['safety_net_cleanups']}`, unowned_actions=`{len(ca['unowned_actions'])}`",
        f"- **Critic Closure:** final_assessment=`{cc['final_assessment']}`, sufficient_decision_id=`{cc['sufficient_decision_id']}`, cites_cleanup=`{cc['sufficient_cites_cleanup_receipt']}`, cites_analyst_review=`{cc['sufficient_cites_analyst_review']}`, closure_grounded=`{cc['closure_grounded']}`",
        f"- **Reassignments / Fallbacks / Silent Switches:** reassignments=`{len(rf['reassignments'])}`, explicit_fallbacks=`{len(rf['explicit_fallbacks'])}`, silent_switches=`{len(rf['silent_switches_detected'])}`",
        f"- **Integrity Findings:** `{len(report['integrity_findings'])}` ({', '.join(report['integrity_findings']) if report['integrity_findings'] else 'none'})",
        '',
        '## Per-Role Measurements',
        '',
        '| Role | Assigned Model (Config) | Req / Dec / Fail / Rep | Causal Citations | Max Bytes (In / Schema / Total) | 16 KB Fit | Tokens | Latency (s, clock) |',
        '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
    ]
    for role in EVAL_ROLES:
        r = report['per_role'][role]
        ap = r['assigned_profile']
        sf = r['schema_fit']
        tt = r['token_telemetry']
        lat = r['latency']
        cc_r = r['causal_citation_compliance']
        cfg_str = f"`{ap['provider']}/{ap['model']}` (ctx={ap['context']}, T={ap['temperature']}, q={ap['quantization']})"
        tok_str = f"{tt['total_tokens']} ({tt['status']})" if tt['total_tokens'] is not None else tt['status']
        lat_str = f"{lat['total_seconds']}s ({lat['clock_source']})" if lat['total_seconds'] is not None else f"n/a ({lat['clock_source']})"
        bytes_str = f"{sf['max_input_bytes']} / {sf['max_schema_bytes']} / {sf['max_total_bytes']}"
        lines.append(
            f"| `{role}` | {cfg_str} | {r['requests']} / {r['accepted_decisions']} / {r['model_failures']} / {r['repair_attempts']} "
            f"| {cc_r['compliant']}/{cc_r['total']} | {bytes_str} | `{sf['within_16kb_envelope']}` | {tok_str} | {lat_str} |"
        )

    lines.extend([
        '',
        '## Per-Model Counts',
        '',
        '| Model Key | Roles Served | Req / Dec / Fail | Tokens | Latency (s) |',
        '| :--- | :--- | :---: | :---: | :---: |',
    ])
    for mk, m in report['per_model'].items():
        tt = m['token_telemetry']
        tok_str = f"{tt['total_tokens']} ({tt['status']})" if tt['total_tokens'] is not None else tt['status']
        lines.append(
            f"| `{mk}` | {', '.join(m['roles_served'])} | {m['requests']} / {m['accepted_decisions']} / {m['model_failures']} "
            f"| {tok_str} | {m['latency']['total_seconds']} |"
        )
    lines.append('')
    return '\n'.join(lines)


def _load_role_config(path: Path) -> tuple[dict[str, dict], dict]:
    raw = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(raw, dict) or not isinstance(raw.get('roles'), dict):
        raise ValueError('Evaluation config JSON must contain a "roles" object mapping each role to a profile')
    return raw['roles'], raw


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description='AnkaRe Phase 1 pinned per-role model evaluation harness (deterministic fixture replay or read-only SQLite audit).',
    )
    parser.add_argument('--fixture', default='x64dbg_gui_branch_taken_add_v1',
                        choices=[*sorted(FIXTURES), 'all'],
                        help='Deterministic evaluation fixture to run (default: x64dbg_gui_branch_taken_add_v1).')
    parser.add_argument('--config', type=Path,
                        help='Optional JSON file specifying per-role model profiles and explicit options (allow_cloud, auto_fallback, fallback_profiles).')
    parser.add_argument('--work-dir', type=Path,
                        help='Working directory for isolated SQLite state during fixture replay (uses temp dir if omitted).')
    parser.add_argument('--audit-sqlite', type=Path, action='append', default=[],
                        help='Strictly read-only (mode=ro&immutable=1) audit & scoring of one or more existing durable SQLite databases.')
    parser.add_argument('--compare', type=Path, action='append', default=[],
                        help='Compare two or more saved evaluation JSON reports without silent cross-setup averaging.')
    parser.add_argument('--json-out', type=Path, help='Write machine-readable JSON result to this path.')
    parser.add_argument('--summary-out', type=Path, help='Write human-readable Markdown summary to this path.')
    args = parser.parse_args(argv)

    if args.compare:
        loaded = [json.loads(p.read_text(encoding='utf-8')) for p in args.compare]
        result = compare_evaluations(loaded)
        out_json = json.dumps(result, ensure_ascii=False, indent=2)
        if args.json_out:
            _atomic_write_private_text(args.json_out, out_json + '\n', forbidden_paths=args.compare)
        else:
            print(out_json)
        return 0

    if args.audit_sqlite:
        reports = [score_sqlite_run(p, execution_mode='read_only_sqlite_audit', live_inference=False) for p in args.audit_sqlite]
        payload = reports[0] if len(reports) == 1 else dict(
            schema='rea.role-model-evaluation-batch/1',
            mode='read_only_sqlite_audit',
            reports=reports,
            comparison=compare_evaluations(reports),
        )
        out_json = json.dumps(payload, ensure_ascii=False, indent=2)
        if args.json_out:
            _atomic_write_private_text(args.json_out, out_json + '\n', forbidden_paths=args.audit_sqlite)
        else:
            print(out_json)
        if args.summary_out:
            md = '\n---\n\n'.join(render_markdown_summary(r) for r in reports)
            _atomic_write_private_text(args.summary_out, md, forbidden_paths=args.audit_sqlite)
        return 0

    if args.config:
        role_profiles, opts = _load_role_config(args.config)
    else:
        role_profiles = {
            'planner': make_local_ollama_profile('gemma4:12b'),
            'analyst': make_local_lmstudio_profile('gemma4-12b'),
            'analyst-review': make_local_ollama_profile('gemma4:12b'),
            'critic': make_local_lmstudio_profile('gemma4-12b'),
        }
        opts = {}

    fixtures_to_run = sorted(FIXTURES) if args.fixture == 'all' else [args.fixture]
    tmp_ctx = tempfile.TemporaryDirectory() if args.work_dir is None else None
    try:
        base_work = Path(tmp_ctx.name) if tmp_ctx is not None else _ensure_private_dir(args.work_dir)
        reports = []
        for fid in fixtures_to_run:
            rep = run_fixture_evaluation(
                base_work / fid,
                role_profiles,
                fixture_id=fid,
                allow_cloud=bool(opts.get('allow_cloud', False)),
                transfer=opts.get('transfer'),
                auto_fallback=bool(opts.get('auto_fallback', False)),
                fallback_profiles=opts.get('fallback_profiles') or (),
                allow_cloud_fallback=bool(opts.get('allow_cloud_fallback', False)),
                allow_ollama_load=bool(opts.get('allow_ollama_load', False)),
            )
            reports.append(rep)
        payload = reports[0] if len(reports) == 1 else dict(
            schema='rea.role-model-evaluation-batch/1',
            mode='fixture_replay',
            reports=reports,
            comparison=compare_evaluations(reports),
        )
        out_json = json.dumps(payload, ensure_ascii=False, indent=2)
        protected_files = ([args.config] if args.config else []) + [Path(r['run']['sqlite_path']) for r in reports]
        if args.json_out:
            _atomic_write_private_text(args.json_out, out_json + '\n', forbidden_paths=protected_files)
        else:
            print(out_json)
        if args.summary_out:
            md = '\n---\n\n'.join(render_markdown_summary(r) for r in reports)
            _atomic_write_private_text(args.summary_out, md, forbidden_paths=protected_files)
        return 0
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == '__main__':
    raise SystemExit(main())
