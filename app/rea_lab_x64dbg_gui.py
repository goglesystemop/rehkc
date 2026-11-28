"""Typed, versioned, Session-1 interactive x64dbg GUI debugger controller.

Executes strictly on the operator-selected Windows LAB VM in interactive
Console Session 1 (never Session 0, never Kubuntu local host) via an isolated
owned x64dbg GUI process and our reviewed official-SDK Named Pipe plugin
(User-SID DACL + 256-bit per-session secret + per-call nonce).

Policy:
- Existing W5-A/W5-B headless x64dbg (rea_lab_windows_debugger.py) remains intact
  and preferred when headless suffices.
- This interactive GUI connector serves intrinsically interactive Session 1 GUI
  workflows and exposes honest readiness/lock/conflict status.
- Read-only discovery (x64dbg_gui_discover) uses separate read-only selected-LAB
  grant semantics; all active GUI debugger session operations require BOTH
  explicit per-role LAB geniş (full_intervention) in rea.role-policy/2 AND
  verified interactive Session 1 readiness.
- Every dispatch records a durable pre-send fence before SSH I/O and never
  automatically retries ambiguous transport, timeout, lock, logoff, or lost GUI.
"""
import base64
import copy
import gzip
import hashlib
import os
from pathlib import Path
import re
import secrets
import tempfile
import time

from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_lab_selection import check_binding, enrollment as load_enrollment
from rea_lab_ssh import ECHO, AccessBlocked, InvalidObservation, SSHObserver, bounded_process, decode_output
from rea_lab_tools import assert_path_allowed, validate_windows_literal_path
from rea_model_adapter import object_schema, validate
from rea_operations import Operation, canonical, fingerprint
from rea_orchestrator import Context
from rea_task_store import RecoveryRequired

GUI_MANIFEST_SCHEMA = 'rea.x64dbg-gui-manifest/1'
GUI_REQUEST_SCHEMA = 'rea.x64dbg-gui-request/1'
GUI_RESPONSE_SCHEMA = 'rea.x64dbg-gui-response/1'
GUI_VERSION = '1'

TEMPLATES_DIR = Path(__file__).parent / 'lab_templates'
CTL_TEMPLATE = TEMPLATES_DIR / 'windows_x64dbg_gui_ctl_v1.ps1'
BROKER_TEMPLATE = TEMPLATES_DIR / 'windows_x64dbg_gui_broker_v1.py'
PLUGIN_SOURCE = TEMPLATES_DIR / 'rea_x64dbg_gui_plugin_v1.cpp'
DEFAULT_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / 'tests/fixtures/windows_interactive_gui_fixture.c'

X64DBG_GUI_DISCOVER_OP = 'x64dbg_gui_discover'
X64DBG_GUI_READ_OPS = (
    'x64dbg_gui_read_registers',
    'x64dbg_gui_read_memory',
    'x64dbg_gui_read_disassembly',
)
X64DBG_GUI_MUTATION_OPS = (
    'x64dbg_gui_start',
    'x64dbg_gui_load_fixture',
    'x64dbg_gui_pause',
    'x64dbg_gui_set_breakpoint',
    'x64dbg_gui_remove_breakpoint',
    'x64dbg_gui_step',
    'x64dbg_gui_continue',
    'x64dbg_gui_stop_and_cleanup',
)
X64DBG_GUI_SESSION_OPS = X64DBG_GUI_READ_OPS + X64DBG_GUI_MUTATION_OPS
X64DBG_GUI_OPERATIONS = (X64DBG_GUI_DISCOVER_OP,) + X64DBG_GUI_SESSION_OPS

GUI_OPERATION_EFFECTS = {
    'x64dbg_gui_discover': 'read',
    'x64dbg_gui_read_registers': 'read',
    'x64dbg_gui_read_memory': 'read',
    'x64dbg_gui_read_disassembly': 'read',
    'x64dbg_gui_start': 'instrumentation',
    'x64dbg_gui_load_fixture': 'instrumentation',
    'x64dbg_gui_pause': 'instrumentation',
    'x64dbg_gui_set_breakpoint': 'instrumentation',
    'x64dbg_gui_remove_breakpoint': 'instrumentation',
    'x64dbg_gui_step': 'instrumentation',
    'x64dbg_gui_continue': 'instrumentation',
    'x64dbg_gui_stop_and_cleanup': 'instrumentation',
}

SESSION_TOKEN_RE = re.compile(r'^[a-f0-9]{16,32}$')
HEX_ADDR_RE = re.compile(r'^0x[0-9a-fA-F]{1,16}$')
SHA256_RE = re.compile(r'^[a-f0-9]{64}$')
WIN_SID_RE = re.compile(r'^S-1-5-[0-9-]{6,120}$')

# Bounded Win64 user-mode & benign-fixture code RVA limits (respecting ASLR).
MIN_USER_ADDR = 0x10000
MAX_USER_ADDR = 0x00007FFFFFFFFFFF
MIN_SAFE_BP_RVA = 0x1000
MAX_SAFE_BP_RVA = 0x01000000
BP_RIP_VICINITY_BYTES = 0x4000

SESSION_TOKEN_SCHEMA = {'type': 'string', 'minLength': 16, 'maxLength': 32, 'pattern': r'^[a-f0-9]{16,32}$'}
OPT_HEX_ADDR_SCHEMA = {'type': 'string', 'minLength': 0, 'maxLength': 18}
OPT_RVA_SCHEMA = {'type': 'integer', 'minimum': -1, 'maximum': 0x0FFFFFFF}
OPT_SHA256_SCHEMA = {'type': 'string', 'minLength': 0, 'maxLength': 64}
OPT_WIN_PATH_SCHEMA = {'type': 'string', 'minLength': 0, 'maxLength': 512}

X64DBG_GUI_PARAM_SCHEMAS = {
    'x64dbg_gui_discover': object_schema({}),
    'x64dbg_gui_start': object_schema({
        'fixture_mode': {'type': 'string', 'enum': ['benign_builtin', 'copied_fixture']},
        'source_fixture_path': OPT_WIN_PATH_SCHEMA,
        'expected_fixture_sha256': OPT_SHA256_SCHEMA,
    }),
    'x64dbg_gui_load_fixture': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
        'timeout_seconds': {'type': 'integer', 'minimum': 5, 'maximum': 20},
    }),
    'x64dbg_gui_pause': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
    }),
    'x64dbg_gui_set_breakpoint': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
        'address': OPT_HEX_ADDR_SCHEMA,
        'rva': OPT_RVA_SCHEMA,
    }),
    'x64dbg_gui_remove_breakpoint': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
        'address': OPT_HEX_ADDR_SCHEMA,
        'rva': OPT_RVA_SCHEMA,
    }),
    'x64dbg_gui_step': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
        'mode': {'type': 'string', 'enum': ['into', 'over']},
    }),
    'x64dbg_gui_continue': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 15},
    }),
    'x64dbg_gui_read_registers': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
    }),
    'x64dbg_gui_read_memory': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
        'address': OPT_HEX_ADDR_SCHEMA,
        'rva': OPT_RVA_SCHEMA,
        'size': {'type': 'integer', 'minimum': 1, 'maximum': 256},
    }),
    'x64dbg_gui_read_disassembly': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
        'address': OPT_HEX_ADDR_SCHEMA,
        'rva': OPT_RVA_SCHEMA,
        'count': {'type': 'integer', 'minimum': 1, 'maximum': 16},
    }),
    'x64dbg_gui_stop_and_cleanup': object_schema({
        'session_token': SESSION_TOKEN_SCHEMA,
    }),
}


def gui_action_schemas(*, include_session_ops=True):
    """Return typed JSON Schema branches for LlmAnalysis decision_schema."""
    ops = X64DBG_GUI_OPERATIONS if include_session_ops else (X64DBG_GUI_DISCOVER_OP,)
    branches = []
    for name in ops:
        props = {'operation': {'type': 'string', 'enum': [name]}}
        props.update(copy.deepcopy(X64DBG_GUI_PARAM_SCHEMAS[name]['properties']))
        branches.append(object_schema(props))
    return branches


def ctl_template_source():
    return CTL_TEMPLATE.read_text(encoding='utf-8')


def ctl_template_sha256():
    return hashlib.sha256(ctl_template_source().encode('utf-8')).hexdigest()


def broker_source_bytes():
    return BROKER_TEMPLATE.read_bytes()


def broker_sha256():
    return hashlib.sha256(broker_source_bytes()).hexdigest()


def plugin_source_text():
    return PLUGIN_SOURCE.read_text(encoding='utf-8')


def plugin_source_sha256():
    return hashlib.sha256(plugin_source_text().encode('utf-8')).hexdigest()


def default_fixture_source():
    return DEFAULT_FIXTURE_SOURCE.read_text(encoding='utf-8')


def encode_ctl_template(source=None):
    src = ctl_template_source() if source is None else source
    zipped = base64.b64encode(gzip.compress(src.encode('utf-8'), mtime=0)).decode('ascii')
    loader = (
        "$b=[Convert]::FromBase64String('" + zipped + "');"
        "$g=[IO.Compression.GzipStream]::new([IO.MemoryStream]::new($b),"
        "[IO.Compression.CompressionMode]::Decompress);"
        "&([ScriptBlock]::Create(([IO.StreamReader]::new($g,"
        "[Text.Encoding]::UTF8)).ReadToEnd()))"
    )
    encoded = base64.b64encode(loader.encode('utf-16le')).decode('ascii')
    if len(encoded) > 7600:
        raise ValueError('x64dbg GUI control SSH command-line budget exceeded')
    return encoded


def _validate_target_address_params(params, *, allow_empty=False, is_breakpoint=False):
    addr = params.get('address', '')
    rva = params.get('rva', -1)
    has_addr = bool(addr)
    has_rva = rva >= 0
    if has_addr and has_rva:
        raise ValueError('Specify either hex address or non-negative rva, not both')
    if not has_addr and not has_rva:
        if allow_empty:
            return
        raise ValueError('Either hex address or non-negative rva is required')
    if has_addr:
        if not HEX_ADDR_RE.fullmatch(addr) or int(addr, 16) == 0:
            raise ValueError('Address must be a non-zero 0x-prefixed hex value (no expressions/commands)')
        if is_breakpoint:
            val = int(addr, 16)
            if val < MIN_USER_ADDR or val > MAX_USER_ADDR:
                raise ValueError('Breakpoint address outside canonical Win64 user-mode range')
    if has_rva and is_breakpoint:
        if rva < MIN_SAFE_BP_RVA or rva > MAX_SAFE_BP_RVA:
            raise ValueError('Breakpoint RVA outside bounded executable range (0x1000..0x01000000)')


def validate_x64dbg_gui_action(action, *, protected_paths=()):
    """Strict typed validation; refuses command/IPC/URL injection, unowned PID attach, bad paths."""
    if not isinstance(action, dict):
        raise ValueError('x64dbg GUI action must be an object')
    op = action.get('operation')
    if op not in X64DBG_GUI_OPERATIONS:
        raise ValueError('Unknown x64dbg GUI operation: ' + str(op))
    params = {k: v for k, v in action.items() if k != 'operation'}
    validate(params, X64DBG_GUI_PARAM_SCHEMAS[op])

    if op == 'x64dbg_gui_discover':
        return

    if op == 'x64dbg_gui_start':
        mode = params['fixture_mode']
        src_path = params['source_fixture_path']
        exp_sha = params['expected_fixture_sha256']
        if exp_sha and not SHA256_RE.fullmatch(exp_sha):
            raise ValueError('expected_fixture_sha256 must be empty or 64 lowercase hex chars')
        if mode == 'benign_builtin':
            if src_path:
                raise ValueError('benign_builtin mode does not accept source_fixture_path')
        else:
            if not src_path:
                raise ValueError('copied_fixture mode requires literal Windows source_fixture_path')
            norm = validate_windows_literal_path(src_path)
            if not norm.lower().endswith('.exe'):
                raise ValueError('copied_fixture must be a literal .exe file')
            # Refuse staging protected original PE/IDB or system binaries
            assert_path_allowed(norm, write=True, protected=protected_paths)
        return

    token = params['session_token']
    if not SESSION_TOKEN_RE.fullmatch(token):
        raise ValueError('Invalid x64dbg GUI session_token (expected 16..32 lowercase hex)')

    if op in ('x64dbg_gui_set_breakpoint', 'x64dbg_gui_remove_breakpoint'):
        _validate_target_address_params(params, allow_empty=False, is_breakpoint=True)
    elif op == 'x64dbg_gui_read_memory':
        _validate_target_address_params(params, allow_empty=False)
    elif op == 'x64dbg_gui_read_disassembly':
        _validate_target_address_params(params, allow_empty=True)


def gui_capability_manifest():
    ops = {}
    for name in X64DBG_GUI_OPERATIONS:
        ops['analysis.' + name] = dict(
            version=GUI_VERSION,
            effect=GUI_OPERATION_EFFECTS[name],
            requires_full_intervention=(name != X64DBG_GUI_DISCOVER_OP),
            schema=X64DBG_GUI_PARAM_SCHEMAS[name],
        )
    doc = dict(
        schema=GUI_MANIFEST_SCHEMA,
        version=GUI_VERSION,
        execution_host='selected-windows-lab-session1-gui',
        ipc_mechanism='official_x64dbg_sdk_user_sid_dacl_named_pipe',
        ctl_template_sha256=ctl_template_sha256(),
        broker_sha256=broker_sha256(),
        plugin_source_sha256=plugin_source_sha256(),
        operations=ops,
        headless_policy='Reuse existing W5-A/W5-B x64dbg-headless when headless suffices; use GUI connector only for interactive Session 1 needs.',
        security_boundary=(
            'Owned x64dbg GUI runs in interactive Console Session 1 under an explicit User-SID DACL Named Pipe '
            'with a per-session 256-bit secret and per-call nonce. No open TCP port, no arbitrary DbgCmdExec, '
            'no attach to foreign PIDs, no auto-login or UAC bypass. Remote responses are untrusted until validated.'
        ),
    )
    doc['manifest_sha256'] = fingerprint({k: v for k, v in doc.items() if k != 'manifest_sha256'})
    return doc


def validate_gui_attestation(operation, response, *, pinned_session=None):
    """Validate untrusted Windows broker/plugin response and Session 1 / birth-time attestation."""
    data = response.get('data')
    if not isinstance(data, dict):
        raise RecoveryRequired('x64dbg GUI response data must be an object')
    resp_sid = response.get('user_sid', '')
    if not isinstance(resp_sid, str) or not WIN_SID_RE.fullmatch(resp_sid):
        raise RecoveryRequired('Invalid Windows User SID in x64dbg GUI response')

    if operation == 'x64dbg_gui_discover':
        sess = data.get('session')
        if (not isinstance(sess, dict) or type(data.get('gui_ready')) is not bool
                or not isinstance(sess.get('user_sid'), str) or sess.get('user_sid') != resp_sid
                or type(sess.get('active_console_session_id')) is not int):
            raise RecoveryRequired('Malformed x64dbg GUI discovery response')
        return

    if operation == 'x64dbg_gui_start':
        session = data.get('session')
        launcher = data.get('launcher')
        dbg = data.get('debugger')
        wmeta = data.get('window_meta')
        if not all(isinstance(x, dict) for x in (session, launcher, dbg, wmeta)):
            raise RecoveryRequired('Incomplete x64dbg GUI start attestation')
        if (launcher.get('session_id') != 1
                or str(launcher.get('desktop', '')).lower() != 'default'
                or launcher.get('user_sid') != resp_sid):
            raise RecoveryRequired('x64dbg GUI was not launched on unlocked interactive Session 1 Default desktop')
        if (dbg.get('session_id') != 1
                or dbg.get('user_sid') != resp_sid
                or type(dbg.get('pid')) is not int or dbg['pid'] <= 0
                or type(dbg.get('created_filetime')) is not int or dbg['created_filetime'] <= 0
                or dbg.get('window_visible') is not True
                or type(dbg.get('hwnd')) is not int or dbg['hwnd'] <= 0):
            raise RecoveryRequired('x64dbg GUI process/Session-1/SID/window visibility attestation failed')
        if (not SESSION_TOKEN_RE.fullmatch(str(session.get('session_token', '')))
                or session.get('debugger_pid') != dbg['pid']
                or session.get('debugger_created_filetime') != dbg['created_filetime']
                or session.get('allowed_sid') != resp_sid
                or session.get('allowed_session_id') != 1
                or not SHA256_RE.fullmatch(str(session.get('debugger_exe_sha256', '')))
                or not SHA256_RE.fullmatch(str(session.get('plugin_sha256', '')))
                or session.get('plugin_sha256') != dbg.get('plugin_sha256')
                or not SHA256_RE.fullmatch(str(session.get('owned_fixture_sha256', '')))):
            raise RecoveryRequired('x64dbg GUI binary/plugin/fixture hash or session binding mismatch')
        if data.get('leftover_tasks'):
            raise RecoveryRequired('Temporary interactive launcher task was not cleaned up')
        if wmeta.get('owner_pid') != dbg['pid'] or wmeta.get('visible') is not True:
            raise RecoveryRequired('Window ownership metadata does not match owned debugger PID')
        return

    if pinned_session is None:
        raise RecoveryRequired('No pinned owned x64dbg GUI session found for this session_token')

    if operation == 'x64dbg_gui_stop_and_cleanup':
        if (data.get('session_token') != pinned_session['session_token']
                or data.get('debugger_pid') != pinned_session['debugger_pid']
                or data.get('debugger_created_filetime') != pinned_session['debugger_created_filetime']):
            raise RecoveryRequired('Stop/cleanup response does not match pinned owned debugger generation')
        dc = data.get('debugger_cleanup') or {}
        tc = data.get('debuggee_cleanup') or {}
        if dc.get('verified_exited') is not True or tc.get('verified_exited') is not True:
            raise RecoveryRequired('Owned debugger or debuggee exit not verified during cleanup')
        if (data.get('fixture_expected_sha256') != pinned_session['owned_fixture_sha256']
                or data.get('fixture_sha256_unchanged') is not True):
            raise RecoveryRequired('Owned benign fixture SHA256 changed or missing before cleanup')
        if data.get('leftover_tasks'):
            raise RecoveryRequired('Leftover temporary interactive tasks remain after cleanup')
        return

    # All active session RPC operations
    dbg = data.get('debugger')
    if not isinstance(dbg, dict):
        raise RecoveryRequired('Missing debugger attestation in x64dbg GUI RPC response')
    if (data.get('session_token') != pinned_session['session_token']
            or dbg.get('pid') != pinned_session['debugger_pid']
            or dbg.get('created_filetime') != pinned_session['debugger_created_filetime']
            or dbg.get('session_id') != 1
            or dbg.get('user_sid') != pinned_session['allowed_sid']
            or dbg.get('user_sid') != resp_sid
            or dbg.get('window_visible') is not True
            or dbg.get('plugin_sha256') != pinned_session['plugin_sha256']
            or data.get('debugger_exe_sha256') != pinned_session['debugger_exe_sha256']
            or data.get('fixture_sha256') != pinned_session['owned_fixture_sha256']):
        raise RecoveryRequired('x64dbg GUI process birth/SID/Session-1/window/hash attestation drift detected')

    inner = data.get('data') or {}
    if operation == 'x64dbg_gui_load_fixture':
        dbgee = data.get('debuggee') or {}
        if (not dbgee.get('is_debugging')
                or type(dbgee.get('pid')) is not int or dbgee['pid'] <= 0
                or type(dbgee.get('created_filetime')) is not int or dbgee['created_filetime'] <= 0
                or inner.get('fixture_sha256') != pinned_session['owned_fixture_sha256']
                or str(dbgee.get('exe_path', '')).casefold() != pinned_session['owned_fixture_path'].casefold()):
            raise RecoveryRequired('Loaded debuggee does not match owned benign fixture identity')
    elif operation == 'x64dbg_gui_read_memory':
        bhex = inner.get('bytes_hex', '')
        sz = inner.get('size')
        if (type(sz) is not int or not 1 <= sz <= 256
                or not isinstance(bhex, str) or len(bhex) != sz * 2
                or not re.fullmatch(r'[0-9a-f]+', bhex)):
            raise RecoveryRequired('Bounded memory read response invalid or exceeds limit')
    elif operation == 'x64dbg_gui_read_disassembly':
        ins = inner.get('instructions')
        if not isinstance(ins, list) or not 1 <= len(ins) <= 16:
            raise RecoveryRequired('Bounded disassembly response invalid or exceeds limit')
    elif operation == 'x64dbg_gui_read_registers':
        regs = inner.get('registers')
        if not isinstance(regs, dict) or not {'rip', 'rsp', 'rax', 'rcx', 'rdx', 'eflags'} <= set(regs):
            raise RecoveryRequired('Register read response missing core x64 registers')


class SshX64DbgGuiTransport:
    """Executes reviewed windows_x64dbg_gui_ctl_v1.ps1 + broker over the pinned SSH route."""

    def __init__(self, registry_profile):
        self.registry = registry_profile
        self.observer = SSHObserver(registry_profile)
        self.ctl_source = ctl_template_source()
        self.ctl_sha256 = hashlib.sha256(self.ctl_source.encode('utf-8')).hexdigest()
        self.broker_bytes = broker_source_bytes()
        self.broker_sha256 = hashlib.sha256(self.broker_bytes).hexdigest()
        self.broker_gz_b64 = base64.b64encode(gzip.compress(self.broker_bytes, mtime=0)).decode('ascii')
        self._broker_staged = False

    def invoke(self, operation, operation_id, broker_request, *, timeout=60, check=lambda: None):
        if operation not in X64DBG_GUI_OPERATIONS:
            raise ValueError('Unknown x64dbg GUI operation')
        encoded = encode_ctl_template(self.ctl_source)
        t = self.registry['transport']
        keytype, key = self.observer._pin(check)
        if keytype not in ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
            raise AccessBlocked('Unsupported enrolled host key algorithm')
        nonce = secrets.token_hex(16)
        request = dict(
            schema=GUI_REQUEST_SCHEMA,
            version=GUI_VERSION,
            operation=operation,
            operation_id=operation_id,
            nonce=nonce,
            echo=ECHO,
            broker_sha256=self.broker_sha256,
            broker_gz_b64='' if self._broker_staged else self.broker_gz_b64,
            timeout_seconds=min(max(int(timeout), 10), 120),
            broker_request=broker_request,
        )
        raw_input = canonical(request).encode('utf-8')
        if len(raw_input) > 262144:
            raise ValueError('x64dbg GUI request input budget exceeded')
        algorithm = 'rsa-sha2-512,rsa-sha2-256' if keytype == 'ssh-rsa' else keytype
        with tempfile.TemporaryDirectory(prefix='rea-x64dbg-gui-ssh-') as directory:
            known = Path(directory) / 'known_hosts'
            fd = get_platform().storage.open_file(known, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            with os.fdopen(fd, 'w') as stream:
                stream.write('rea-x64dbg-gui-pin ' + keytype + ' ' + key + '\n')
            command = ['ssh'] + (['-F', '/dev/null'] if t['mode'] == 'endpoint' else []) + [
                '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=' + str(known), '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', 'HostKeyAlias=rea-x64dbg-gui-pin', '-o', 'CheckHostIP=no',
                '-o', 'UpdateHostKeys=no', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
                '-o', 'ForwardX11=no', '-o', 'PermitLocalCommand=no', '-o', 'RemoteCommand=none',
                '-o', 'SessionType=default', '-o', 'ConnectTimeout=5', '-o', 'HostKeyAlgorithms=' + algorithm,
            ]
            if 'identity_file' in t:
                command += ['-i', t['identity_file'], '-o', 'IdentitiesOnly=yes']
            if t['mode'] == 'endpoint':
                command += ['-p', str(t['port']), '-l', t['user'], t['host']]
            else:
                command += [t['ssh_alias']]
            command += [t['launcher'] + ' -NoLogo -NoProfile -NonInteractive -EncodedCommand ' + encoded]
            start = time.monotonic()
            try:
                rc, out, err = bounded_process(command, raw_input, 2 * 1024 ** 2, 131072, timeout + 15, check)
            except TimeoutError as exc:
                raise RecoveryRequired('x64dbg GUI operation timed out after send; unresolved without auto-retry') from exc
            except (OSError, InvalidObservation) as exc:
                raise RecoveryRequired('x64dbg GUI transport failed after send; unresolved: ' + type(exc).__name__) from exc
        if rc != 0:
            err_text = err.decode('utf-8', 'replace').strip()[-500:]
            raise RecoveryRequired(f'x64dbg GUI remote execution failed (exit {rc}); unresolved without retry: {err_text}')
        try:
            reply = decode_output(out)
        except InvalidObservation as exc:
            raise RecoveryRequired('Invalid x64dbg GUI JSON response; outcome unresolved (no auto-retry)') from exc
        self._validate_envelope(reply, operation, operation_id, nonce)
        self._broker_staged = True
        return dict(
            response=reply,
            transport=dict(
                mode='pinned_ssh_session1_named_pipe',
                host_key_sha256=t['host_key_sha256'],
                ctl_template_sha256=self.ctl_sha256,
                broker_sha256=self.broker_sha256,
                operation=operation,
                elapsed_seconds=round(time.monotonic() - start, 4),
                stdout_sha256=hashlib.sha256(out).hexdigest(),
                stderr_sha256=hashlib.sha256(err).hexdigest(),
                remote_cancellation_confirmed=False,
            ),
        )

    def _validate_envelope(self, reply, operation, operation_id, nonce):
        expected_keys = {
            'schema', 'version', 'operation', 'operation_id', 'nonce', 'echo',
            'observed_utc', 'host_name', 'account', 'user_sid', 'elevated', 'broker_sha256', 'data',
        }
        if (not isinstance(reply, dict) or set(reply) != expected_keys
                or reply.get('schema') != GUI_RESPONSE_SCHEMA or reply.get('version') != GUI_VERSION
                or reply.get('operation') != operation or reply.get('operation_id') != operation_id
                or reply.get('nonce') != nonce or reply.get('echo') != ECHO
                or reply.get('broker_sha256') != self.broker_sha256
                or not isinstance(reply.get('data'), dict)
                or type(reply.get('elevated')) is not bool
                or not isinstance(reply.get('host_name'), str)
                or not isinstance(reply.get('account'), str)
                or not isinstance(reply.get('user_sid'), str)):
            raise RecoveryRequired('x64dbg GUI response envelope/nonce/broker-hash mismatch')


def discover_x64dbg_gui(profile_path_or_dict, *, worker_identity=None, timeout=25, check=lambda: None):
    """Read-only interactive Session 1 + x64dbg GUI/headless + Procmon discovery. Never mutates or starts GUI."""
    if worker_identity is not None:
        from rea_lab_os_context import build_guest_os_context, require_guest_os_adapter
        require_guest_os_adapter(build_guest_os_context(worker_identity), 'windows_x64dbg_gui')
    if isinstance(profile_path_or_dict, (str, Path)):
        profile, _, _ = load_enrollment(profile_path_or_dict)
    elif isinstance(profile_path_or_dict, dict):
        profile = profile_path_or_dict
    else:
        raise ValueError('Expected LAB enrollment path or dict')
    if 'registry_profile' not in profile:
        return dict(supported=False, gui_ready=False, blocked_reasons=['no_ssh_registry_profile'],
                    reason='LAB enrollment does not use an SSH registry profile')
    registry = load_json(profile['registry_profile'], private=True)
    transport = SshX64DbgGuiTransport(registry)
    op_id = fingerprint(dict(kind='read_only_gui_discover', nonce=secrets.token_hex(8)))
    raw = transport.invoke('x64dbg_gui_discover', op_id, {'action': 'discover'}, timeout=timeout, check=check)
    resp = raw['response']
    validate_gui_attestation('x64dbg_gui_discover', resp)
    data = resp['data']
    return dict(
        supported=True,
        gui_ready=bool(data.get('gui_ready')),
        blocked_reasons=list(data.get('blocked_reasons') or ()),
        host_name=resp['host_name'],
        account=resp['account'],
        user_sid=resp['user_sid'],
        observed_utc=resp['observed_utc'],
        ctl_template_sha256=transport.ctl_sha256,
        broker_sha256=transport.broker_sha256,
        session=data.get('session') or {},
        x64dbg_gui=data.get('x64dbg_gui') or {},
        x64dbg_headless=data.get('x64dbg_headless') or {},
        procmon_discovery=data.get('procmon_discovery') or {},
        owned_sessions=data.get('owned_sessions') or [],
        foreign_x64dbg_processes=data.get('foreign_x64dbg_processes') or [],
        user_interaction_conflict=bool(data.get('user_interaction_conflict')),
    )


def _broker_request_for(op, params, *, capture_screenshot=False):
    if op == 'x64dbg_gui_discover':
        return {'action': 'discover'}
    if op == 'x64dbg_gui_start':
        req = dict(action='start', plugin_cpp=plugin_source_text())
        if params['fixture_mode'] == 'benign_builtin':
            req['fixture_c_source'] = default_fixture_source()
        else:
            req['source_fixture_path'] = validate_windows_literal_path(params['source_fixture_path'])
        if params.get('expected_fixture_sha256'):
            req['expected_fixture_sha256'] = params['expected_fixture_sha256']
        return req
    if op == 'x64dbg_gui_stop_and_cleanup':
        return dict(action='stop', session_token=params['session_token'])

    ipc_map = {
        'x64dbg_gui_load_fixture': 'load_fixture',
        'x64dbg_gui_pause': 'pause',
        'x64dbg_gui_set_breakpoint': 'set_breakpoint',
        'x64dbg_gui_remove_breakpoint': 'remove_breakpoint',
        'x64dbg_gui_continue': 'continue',
        'x64dbg_gui_read_registers': 'read_registers',
        'x64dbg_gui_read_memory': 'read_memory',
        'x64dbg_gui_read_disassembly': 'read_disassembly',
    }
    ipc_op = ('step_into' if params['mode'] == 'into' else 'step_over') if op == 'x64dbg_gui_step' else ipc_map[op]
    req = dict(action='rpc', session_token=params['session_token'], ipc_op=ipc_op)
    if capture_screenshot:
        req['capture_screenshot'] = True
        req['screenshot_label'] = op
    if params.get('address'):
        req['address'] = params['address']
    if isinstance(params.get('rva'), int) and params['rva'] >= 0:
        req['rva'] = params['rva']
    if 'size' in params:
        req['size'] = params['size']
    if 'count' in params:
        req['count'] = params['count']
    if 'timeout_seconds' in params:
        req['timeout_ms'] = int(params['timeout_seconds']) * 1000
    return req


class X64DbgGuiController:
    """Durable, attested interactive Session 1 x64dbg GUI adapter attached to selected LAB."""

    def __init__(self, binding, ssh_transport, *, protected_paths=(), gui_ready=False, discovery_snapshot=None,
                 capture_screenshots=False):
        from rea_lab_os_context import build_guest_os_context, require_guest_os_adapter
        worker_meta = dict((binding or {}).get('worker') or {})
        require_guest_os_adapter(build_guest_os_context(worker_meta), 'windows_x64dbg_gui')
        self.binding = copy.deepcopy(binding)
        self.transport = ssh_transport
        self.protected_paths = list(protected_paths)
        self.gui_ready = bool(gui_ready)
        self.discovery_snapshot = copy.deepcopy(discovery_snapshot) if isinstance(discovery_snapshot, dict) else None
        self.capture_screenshots = bool(capture_screenshots)
        self.manifest = gui_capability_manifest()
        self.machine_id = binding['worker']['machine_id']

    @classmethod
    def recovery_only(cls, binding, manifest=None, *, gui_ready=False):
        ctrl = cls.__new__(cls)
        ctrl.binding = copy.deepcopy(binding or {})
        ctrl.transport = None
        ctrl.protected_paths = []
        ctrl.gui_ready = bool(gui_ready)
        ctrl.discovery_snapshot = None
        ctrl.capture_screenshots = False
        ctrl.manifest = copy.deepcopy(manifest) if isinstance(manifest, dict) else gui_capability_manifest()
        ctrl.machine_id = (ctrl.binding.get('worker') or {}).get('machine_id', '')
        return ctrl

    def _operation_identity(self, master, task_id, action, *, idempotency_key='', decision_evidence=None,
                            role=None, policy_sha256=None, full_intervention=False):
        params = {k: v for k, v in action.items() if k != 'operation'}
        return dict(
            schema='rea.x64dbg-gui-identity/1',
            run_id=master.run_id,
            task_id=task_id,
            idempotency_key=idempotency_key or task_id,
            target_sha256=master.digest,
            operation='analysis.' + action['operation'],
            version=GUI_VERSION,
            parameters=params,
            parameters_sha256=fingerprint(params),
            lab_id=self.binding['lab_id'],
            enrollment_sha256=self.binding['enrollment_sha256'],
            worker_id=self.binding['worker']['worker_id'],
            machine_id=self.binding['worker']['machine_id'],
            worker_manifest_sha256=self.binding['worker']['manifest_sha256'],
            gui_manifest_sha256=self.manifest['manifest_sha256'],
            ctl_template_sha256=self.manifest['ctl_template_sha256'],
            broker_sha256=self.manifest['broker_sha256'],
            plugin_source_sha256=self.manifest['plugin_source_sha256'],
            decision_evidence=decision_evidence,
            role=role,
            policy_sha256=policy_sha256,
            operator_full_intervention=bool(full_intervention),
        )

    def _load_pinned_session(self, coordinator, run_id, token):
        cp = coordinator.journal.load_checkpoint(run_id, 'x64dbg-gui-session/' + token)
        if cp is None:
            return None
        doc = copy.deepcopy(cp['result'] if isinstance(cp, dict) and 'result' in cp else cp)
        closed_cp = coordinator.journal.load_checkpoint(run_id, 'x64dbg-gui-session-closed/' + token)
        if closed_cp is not None:
            closed_doc = closed_cp['result'] if isinstance(closed_cp, dict) and 'result' in closed_cp else closed_cp
            doc['closed'] = True
            if isinstance(closed_doc, dict):
                if closed_doc.get('closed_utc'):
                    doc['closed_utc'] = closed_doc['closed_utc']
                if closed_doc.get('cleanup_origin'):
                    doc['cleanup_origin'] = closed_doc['cleanup_origin']
                if closed_doc.get('role'):
                    doc['role'] = closed_doc['role']
                if closed_doc.get('decision_evidence') is not None:
                    doc['decision_evidence'] = closed_doc['decision_evidence']
        return doc

    def _run_sessions(self, coordinator, run_id):
        """Load all pinned owned x64dbg GUI sessions for this exact run_id."""
        with coordinator.journal.lock:
            rows = coordinator.journal.db.execute(
                "SELECT DISTINCT key FROM durable_checkpoints WHERE run=? AND key LIKE 'x64dbg-gui-session/%' ORDER BY key",
                (run_id,),
            ).fetchall()
        sessions = []
        for (key,) in rows:
            token = key.removeprefix('x64dbg-gui-session/')
            doc = self._load_pinned_session(coordinator, run_id, token)
            if isinstance(doc, dict) and doc.get('run_id') == run_id and doc.get('machine_id') == self.machine_id:
                sessions.append(doc)
        return sessions

    def _session_observed_context(self, coordinator, run_id, token):
        """Derive observed debuggee state, factual milestones & legitimate addresses from committed evidence."""
        rows = coordinator.master.store.read(run_id, coordinator.master.digest, 'x64dbg_gui_observation')
        cleanup_rows = coordinator.master.store.read(run_id, coordinator.master.digest, 'x64dbg_gui_cleanup')
        debuggee_loaded = False
        debuggee_pid = None
        module_base = 0
        current_rip = 0
        pause_seq = 0
        last_event = 'idle'
        last_bp_addr = None
        observed_addrs = set()
        observed_instructions = []
        recent_registers = {}
        active_bps = set()
        mutation_epoch = 0
        last_obs_ref = None
        gui_ready = self.gui_ready

        # Factual committed-evidence milestones (purely derived from tool receipts; never fabricated).
        session_started_ref = None
        fixture_loaded_ref = None
        initial_registers = None
        disassembly_ref = None
        breakpoints_set = []
        breakpoint_hit = None
        step_observed = None
        post_step_registers = None
        breakpoints_removed = []
        cleanup_observed = None
        key_observation_refs = []

        def _parse_hex(val):
            if isinstance(val, str) and HEX_ADDR_RE.fullmatch(val):
                return int(val, 16)
            return 0

        def _reg_delta(before_regs, after_regs):
            delta = {}
            for reg in ('rip', 'rsp', 'rax', 'eflags'):
                b_raw = before_regs.get(reg)
                a_raw = after_regs.get(reg)
                if b_raw and a_raw and b_raw != a_raw:
                    bv, av = _parse_hex(b_raw), _parse_hex(a_raw)
                    diff = av - bv
                    delta[reg] = dict(
                        before=b_raw,
                        after=a_raw,
                        diff=('+' + hex(diff)) if diff >= 0 else ('-' + hex(-diff)),
                    )
            return delta

        for row in rows:
            payload = row.get('payload') or {}
            op = payload.get('operation')
            res = payload.get('result') or {}
            last_obs_ref = row['id']
            if op == X64DBG_GUI_DISCOVER_OP and isinstance(res.get('gui_ready'), bool):
                gui_ready = res['gui_ready']
            if op in X64DBG_GUI_MUTATION_OPS:
                mutation_epoch += 1
            res_tok = res.get('session_token') or (res.get('session') or {}).get('session_token')
            if token is None or res_tok != token:
                continue
            key_observation_refs.append(row['id'])
            dbgee = res.get('debuggee') or {}
            if dbgee.get('is_debugging'):
                debuggee_loaded = True
                if isinstance(dbgee.get('pid'), int) and dbgee['pid'] > 0:
                    debuggee_pid = dbgee['pid']
                mb = _parse_hex(dbgee.get('module_base'))
                if mb:
                    module_base = mb
                if isinstance(dbgee.get('pause_seq'), int):
                    pause_seq = dbgee['pause_seq']
                if isinstance(dbgee.get('last_event'), str) and dbgee['last_event']:
                    last_event = dbgee['last_event']
                lbp = _parse_hex(dbgee.get('last_bp_addr'))
                if lbp:
                    last_bp_addr = hex(lbp)
                    observed_addrs.add(lbp)
            inner = res.get('data') or {}
            if op == 'x64dbg_gui_start':
                if session_started_ref is None:
                    session_started_ref = row['id']
            elif op == 'x64dbg_gui_load_fixture':
                debuggee_loaded = True
                if fixture_loaded_ref is None:
                    fixture_loaded_ref = row['id']
                mb = _parse_hex(inner.get('module_base'))
                if mb:
                    module_base = mb
                er = _parse_hex(inner.get('entry_rip'))
                if er:
                    current_rip = er
                    observed_addrs.add(er)
            elif op in ('x64dbg_gui_read_registers', 'x64dbg_gui_pause'):
                regs = inner.get('registers') or {}
                if isinstance(regs, dict):
                    rip_v = _parse_hex(regs.get('rip'))
                    if rip_v:
                        current_rip = rip_v
                        observed_addrs.add(rip_v)
                    recent_registers = {k: regs[k] for k in ('rip', 'rsp', 'rbp', 'rax', 'rcx', 'rdx', 'eflags') if k in regs}
                    compact_regs = {k: regs[k] for k in ('rip', 'rsp', 'rax', 'eflags') if k in regs}
                    if op == 'x64dbg_gui_read_registers':
                        if initial_registers is None:
                            initial_registers = dict(evidence_ref=row['id'], **compact_regs)
                        elif step_observed is not None and post_step_registers is None:
                            post_step_registers = dict(
                                evidence_ref=row['id'],
                                **compact_regs,
                                delta=_reg_delta(initial_registers, compact_regs),
                            )
            elif op == 'x64dbg_gui_read_disassembly':
                disassembly_ref = row['id']
                ins = inner.get('instructions') or []
                if isinstance(ins, list):
                    observed_instructions = []
                    for item in ins[:8]:
                        if isinstance(item, dict) and isinstance(item.get('address'), str):
                            av = _parse_hex(item['address'])
                            if av:
                                observed_addrs.add(av)
                            observed_instructions.append(dict(
                                address=item['address'],
                                instruction=str(item.get('instruction', ''))[:80],
                            ))
            elif op == 'x64dbg_gui_set_breakpoint' and inner.get('confirmed'):
                av = _parse_hex(inner.get('address'))
                if av:
                    addr_h = hex(av)
                    active_bps.add(addr_h)
                    observed_addrs.add(av)
                    breakpoints_set.append(dict(evidence_ref=row['id'], address=addr_h))
            elif op == 'x64dbg_gui_remove_breakpoint' and inner.get('confirmed'):
                av = _parse_hex(inner.get('address'))
                if av:
                    addr_h = hex(av)
                    active_bps.discard(addr_h)
                    breakpoints_removed.append(dict(evidence_ref=row['id'], address=addr_h))
            elif op == 'x64dbg_gui_continue':
                ar = _parse_hex(inner.get('after_rip'))
                if ar:
                    current_rip = ar
                    observed_addrs.add(ar)
                br = _parse_hex(inner.get('before_rip'))
                if br:
                    observed_addrs.add(br)
                if inner.get('paused_within_timeout') is True and breakpoint_hit is None:
                    breakpoint_hit = dict(
                        evidence_ref=row['id'],
                        before_rip=inner.get('before_rip'),
                        after_rip=inner.get('after_rip'),
                        last_bp_addr=dbgee.get('last_bp_addr'),
                        paused_within_timeout=True,
                    )
            elif op == 'x64dbg_gui_step':
                ar = _parse_hex(inner.get('after_rip'))
                if ar:
                    current_rip = ar
                    observed_addrs.add(ar)
                br = _parse_hex(inner.get('before_rip'))
                if br:
                    observed_addrs.add(br)
                if step_observed is None:
                    step_observed = dict(
                        evidence_ref=row['id'],
                        mode=inner.get('mode'),
                        before_rip=inner.get('before_rip'),
                        after_rip=inner.get('after_rip'),
                        next_instruction=inner.get('next_instruction'),
                        eflags=inner.get('eflags'),
                    )
            elif op == 'x64dbg_gui_stop_and_cleanup':
                cleanup_observed = dict(
                    evidence_ref=row['id'],
                    cleanup_origin=payload.get('cleanup_origin') or (payload.get('provenance') or {}).get('cleanup_origin') or 'unknown',
                    graceful_ipc=bool(res.get('graceful_ipc')),
                    debugger_verified_exited=bool((res.get('debugger_cleanup') or {}).get('verified_exited')),
                    debuggee_verified_exited=bool((res.get('debuggee_cleanup') or {}).get('verified_exited')),
                    fixture_sha256_unchanged=bool(res.get('fixture_sha256_unchanged')),
                    session_dir_removed=bool(res.get('session_dir_removed')),
                    leftover_tasks=list(res.get('leftover_tasks') or ()),
                )

        if token is not None:
            for crow in cleanup_rows:
                cp = crow.get('payload') or {}
                if cp.get('session_token') == token:
                    if cleanup_observed is None:
                        cleanup_observed = dict(
                            evidence_ref=crow['id'],
                            cleanup_origin=cp.get('cleanup_origin'),
                            status=cp.get('status'),
                            graceful_ipc=bool(cp.get('graceful_ipc')),
                            debugger_verified_exited=bool(cp.get('debugger_verified_exited')),
                            debuggee_verified_exited=bool(cp.get('debuggee_verified_exited')),
                            fixture_sha256_unchanged=bool(cp.get('fixture_sha256_unchanged')),
                            session_dir_removed=bool(cp.get('session_dir_removed')),
                            leftover_tasks=list(cp.get('leftover_tasks') or ()),
                        )
                    key_observation_refs.append(crow['id'])

        milestones = dict(
            session_started_ref=session_started_ref,
            fixture_loaded_ref=fixture_loaded_ref,
            initial_registers=initial_registers,
            disassembly_ref=disassembly_ref,
            breakpoints_set=breakpoints_set[-4:],
            breakpoint_hit=breakpoint_hit,
            step_observed=step_observed,
            post_step_registers=post_step_registers,
            breakpoints_removed=breakpoints_removed[-4:],
            cleanup_observed=cleanup_observed,
        )

        return dict(
            gui_ready=gui_ready,
            debuggee_loaded=debuggee_loaded,
            debuggee_pid=debuggee_pid,
            module_base=module_base,
            current_rip=current_rip,
            pause_seq=pause_seq,
            last_event=last_event,
            last_bp_addr=last_bp_addr,
            observed_addrs=observed_addrs,
            observed_instructions=observed_instructions,
            recent_registers=recent_registers,
            active_breakpoints=sorted(active_bps),
            mutation_epoch=mutation_epoch,
            last_obs_ref=last_obs_ref,
            milestones=milestones,
            key_observation_refs=list(dict.fromkeys(key_observation_refs)),
        )

    def session_state_summary(self, coordinator, run_id):
        """Return non-secret deterministic GUI session state for model decisions and UI."""
        sessions = self._run_sessions(coordinator, run_id)
        open_sessions = [s for s in sessions if not s.get('closed')]
        closed_sessions = [s for s in sessions if s.get('closed')]
        closed_count = len(closed_sessions)
        active = open_sessions[-1] if open_sessions else None
        last_closed = closed_sessions[-1] if (active is None and closed_sessions) else None
        tok = active['session_token'] if active else (last_closed['session_token'] if last_closed else None)
        obs = self._session_observed_context(coordinator, run_id, tok)
        active_doc = None
        if active is not None:
            active_doc = dict(
                session_token=active['session_token'],
                debugger_pid=active.get('debugger_pid'),
                hwnd=active.get('hwnd'),
                window_visible=True,
                owned_fixture_sha256=active.get('owned_fixture_sha256'),
                debuggee_loaded=obs['debuggee_loaded'],
                debuggee_pid=obs['debuggee_pid'],
                module_base=hex(obs['module_base']) if obs['module_base'] else None,
                current_rip=hex(obs['current_rip']) if obs['current_rip'] else None,
                pause_seq=obs['pause_seq'],
                last_event=obs['last_event'],
                last_bp_addr=obs['last_bp_addr'],
                active_breakpoints=obs['active_breakpoints'],
                observed_instructions=obs['observed_instructions'],
                recent_registers=obs['recent_registers'],
                milestones=obs['milestones'],
                closed=False,
            )
        summary = dict(
            gui_ready=bool(obs['gui_ready']),
            session_open=active_doc is not None,
            cleanup_required=active_doc is not None,
            closed_sessions_count=closed_count,
            mutation_epoch=obs['mutation_epoch'],
            last_observation_ref=obs['last_obs_ref'],
            key_observation_refs=obs['key_observation_refs'],
            active_session=active_doc,
        )
        if last_closed is not None:
            summary['last_closed_session'] = dict(
                session_token=last_closed['session_token'],
                debugger_pid=last_closed.get('debugger_pid'),
                owned_fixture_sha256=last_closed.get('owned_fixture_sha256'),
                closed=True,
                closed_utc=last_closed.get('closed_utc'),
                cleanup_origin=last_closed.get('cleanup_origin') or (obs['milestones'].get('cleanup_observed') or {}).get('cleanup_origin'),
                role=last_closed.get('role'),
                decision_evidence=last_closed.get('decision_evidence'),
                active_breakpoints_remaining=obs['active_breakpoints'],
                milestones=obs['milestones'],
            )
        return summary

    def _validate_observed_breakpoint_target(self, coordinator, run_id, params):
        obs = self._session_observed_context(coordinator, run_id, params['session_token'])
        if not obs['debuggee_loaded']:
            raise ValueError('Cannot set breakpoint before owned benign fixture is loaded (run x64dbg_gui_load_fixture first)')
        addr_str = params.get('address', '')
        if addr_str:
            target = int(addr_str, 16)
            in_observed = target in obs['observed_addrs']
            in_module = (
                obs['module_base'] > 0
                and obs['module_base'] + MIN_SAFE_BP_RVA <= target < obs['module_base'] + MAX_SAFE_BP_RVA
            )
            near_rip = obs['current_rip'] > 0 and abs(target - obs['current_rip']) <= BP_RIP_VICINITY_BYTES
            if not (in_observed or in_module or near_rip):
                raise ValueError(
                    'Breakpoint address is not grounded in observed disassembly, current RIP vicinity, '
                    'or owned fixture ASLR module range'
                )

    def cleanup_active_sessions(self, coordinator, *, reason='workflow_teardown'):
        """Deterministic lifecycle safety-net: close any still-open owned sessions of THIS run only."""
        if (self.transport is None or coordinator is None
                or coordinator.fence is None or getattr(coordinator, 'was_completed', False)):
            return []
        run_id = coordinator.run_id
        open_sessions = [s for s in self._run_sessions(coordinator, run_id) if not s.get('closed')]
        results = []
        for pinned in open_sessions:
            token = pinned['session_token']
            op_id = fingerprint(dict(
                schema='rea.x64dbg-gui-safety-cleanup/1',
                run_id=run_id,
                machine_id=self.machine_id,
                session_token=token,
                debugger_pid=pinned['debugger_pid'],
                debugger_created_filetime=pinned['debugger_created_filetime'],
            ))
            try:
                outcome = self.transport.invoke(
                    'x64dbg_gui_stop_and_cleanup',
                    op_id,
                    dict(action='stop', session_token=token),
                    timeout=45,
                    check=lambda: None,
                )
                resp = outcome['response']
                validate_gui_attestation('x64dbg_gui_stop_and_cleanup', resp, pinned_session=pinned)
                data = resp['data']
                closed_doc = copy.deepcopy(pinned)
                closed_doc['closed'] = True
                closed_doc['closed_utc'] = resp['observed_utc']
                closed_doc['cleanup_origin'] = 'lifecycle_safety_net'
                coordinator.once('x64dbg-gui-session-closed/' + token, lambda d=closed_doc: d)
                rec = dict(
                    schema='rea.x64dbg-gui-cleanup/1',
                    status='cleaned',
                    cleanup_origin='lifecycle_safety_net',
                    reason=str(reason)[:240],
                    session_token=token,
                    debugger_pid=pinned['debugger_pid'],
                    debugger_created_filetime=pinned['debugger_created_filetime'],
                    graceful_ipc=bool(data.get('graceful_ipc')),
                    debugger_verified_exited=bool((data.get('debugger_cleanup') or {}).get('verified_exited')),
                    debuggee_verified_exited=bool((data.get('debuggee_cleanup') or {}).get('verified_exited')),
                    fixture_sha256_unchanged=bool(data.get('fixture_sha256_unchanged')),
                    session_dir_removed=bool(data.get('session_dir_removed')),
                    leftover_tasks=list(data.get('leftover_tasks') or ()),
                    observed_utc=resp['observed_utc'],
                )
                ev_id = coordinator.master.record('x64dbg-gui-lifecycle', 'x64dbg_gui_cleanup', rec)
                rec['evidence_ref'] = ev_id
                results.append(rec)
            except Exception as exc:
                rec = dict(
                    schema='rea.x64dbg-gui-cleanup/1',
                    status='failed_unresolved',
                    cleanup_origin='lifecycle_safety_net',
                    reason=str(reason)[:240],
                    session_token=token,
                    debugger_pid=pinned.get('debugger_pid'),
                    error=f'{type(exc).__name__}: {str(exc)[:400]}',
                )
                try:
                    ev_id = coordinator.master.record('x64dbg-gui-lifecycle', 'x64dbg_gui_cleanup', rec)
                    rec['evidence_ref'] = ev_id
                except Exception:
                    pass
                results.append(rec)
        return results

    def execute(self, ctx, action, *, bind_fn=None, capture_screenshot=False):
        if self.transport is None:
            raise RecoveryRequired('Offline recovery mode cannot dispatch live x64dbg GUI operations')
        validate_x64dbg_gui_action(action, protected_paths=self.protected_paths)
        op = action['operation']
        identity_ctx = getattr(ctx, 'operation_identity', None)
        if (not isinstance(identity_ctx, dict)
                or identity_ctx.get('machine') != self.machine_id
                or identity_ctx.get('machine') == 'local'):
            raise RecoveryRequired('x64dbg GUI operation machine mismatch or local host refused')
        coordinator = ctx.master.coordinator
        if coordinator is None:
            raise RecoveryRequired('x64dbg GUI operations require RunCoordinator')

        from rea_role_policy import require_role_gui_discover, require_role_lab_intervention
        if op == X64DBG_GUI_DISCOVER_OP:
            grant = require_role_gui_discover(coordinator, ctx, action)
            full_flag = bool(grant.get('full_intervention', False))
        else:
            if not self.gui_ready:
                raise RecoveryRequired('Interactive x64dbg GUI Session 1 readiness is not verified; refusing session operation')
            grant = require_role_lab_intervention(coordinator, ctx, action)
            full_flag = True

        if bind_fn is not None:
            bind_fn(ctx.master)

        params = {k: v for k, v in action.items() if k != 'operation'}
        pinned_session = None
        if op == 'x64dbg_gui_start':
            open_sessions = [s for s in self._run_sessions(coordinator, ctx.master.run_id) if not s.get('closed')]
            if open_sessions:
                raise ValueError('An owned x64dbg GUI session is already open in this run; close it before starting another')
        elif op != 'x64dbg_gui_discover':
            pinned_session = self._load_pinned_session(coordinator, ctx.master.run_id, params['session_token'])
            if pinned_session is None:
                raise RecoveryRequired('Unknown or unowned x64dbg GUI session_token; refusing foreign session access')
            if pinned_session.get('run_id') != ctx.master.run_id or pinned_session.get('machine_id') != self.machine_id:
                raise RecoveryRequired('x64dbg GUI session_token does not belong to this run/machine')
            if pinned_session.get('closed'):
                raise RecoveryRequired('x64dbg GUI session already closed; stale session reuse refused')
            if op == 'x64dbg_gui_set_breakpoint':
                self._validate_observed_breakpoint_target(coordinator, ctx.master.run_id, params)

        identity = self._operation_identity(
            ctx.master, identity_ctx['task'], action,
            idempotency_key=identity_ctx.get('idempotency_key', ''),
            decision_evidence=grant['decision_evidence'],
            role=grant['role'],
            policy_sha256=grant['policy_sha256'],
            full_intervention=full_flag,
        )
        op_id = fingerprint(identity)
        if any(row['payload'].get('operation_id') == op_id for row in ctx.evidence('x64dbg_gui_completion')):
            raise RecoveryRequired('x64dbg GUI terminal already committed; replay via recovery only')
        dispatch_key = 'x64dbg-gui-dispatch/' + op_id
        if coordinator.journal.load_checkpoint(ctx.master.run_id, dispatch_key) is not None:
            raise RecoveryRequired('Duplicate or unresolved x64dbg GUI dispatch refused; automatic retry prohibited')

        # Durable pre-send fence BEFORE sending any remote SSH bytes.
        coordinator.once(dispatch_key, lambda: dict(
            schema='rea.x64dbg-gui-dispatch/1',
            operation_id=op_id,
            state='dispatched',
            identity=identity,
            dispatched_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        ))

        want_shot = bool(capture_screenshot or (self.capture_screenshots and op in ('x64dbg_gui_continue', 'x64dbg_gui_step')))
        broker_req = _broker_request_for(op, params, capture_screenshot=want_shot)
        timeout = 110 if op == 'x64dbg_gui_start' else 45
        outcome = self.transport.invoke(op, op_id, broker_req, timeout=timeout, check=ctx.check)
        ctx.check()
        response = outcome['response']
        transport_meta = outcome['transport']
        validate_gui_attestation(op, response, pinned_session=pinned_session)

        # Update pinned session state durably on start/stop
        data = response['data']
        if op == 'x64dbg_gui_discover':
            self.gui_ready = bool(data.get('gui_ready'))
            self.discovery_snapshot = copy.deepcopy(data)
        elif op == 'x64dbg_gui_start':
            sdoc = copy.deepcopy(data['session'])
            sdoc['closed'] = False
            sdoc['run_id'] = ctx.master.run_id
            sdoc['machine_id'] = self.machine_id
            coordinator.once('x64dbg-gui-session/' + sdoc['session_token'], lambda: sdoc)
        elif op == 'x64dbg_gui_stop_and_cleanup':
            closed_doc = copy.deepcopy(pinned_session)
            closed_doc['closed'] = True
            closed_doc['closed_utc'] = response['observed_utc']
            closed_doc['cleanup_origin'] = 'model_action'
            closed_doc['role'] = grant['role']
            closed_doc['decision_evidence'] = grant['decision_evidence']
            coordinator.once('x64dbg-gui-session-closed/' + closed_doc['session_token'], lambda: closed_doc)

        observation_payload = dict(
            schema='rea.x64dbg-gui-observation/1',
            engine='windows-x64dbg-gui',
            execution_host='selected-windows-lab-session1-gui',
            operation=op,
            version=GUI_VERSION,
            host_name=response['host_name'],
            account=response['account'],
            user_sid=response['user_sid'],
            elevated=response['elevated'],
            observed_utc=response['observed_utc'],
            result=data,
            provenance=dict(
                target_sha256=ctx.master.digest,
                lab_id=self.binding['lab_id'],
                worker_id=self.binding['worker']['worker_id'],
                machine_id=self.binding['worker']['machine_id'],
                gui_manifest_sha256=self.manifest['manifest_sha256'],
                ctl_template_sha256=transport_meta['ctl_template_sha256'],
                broker_sha256=transport_meta['broker_sha256'],
                plugin_source_sha256=self.manifest['plugin_source_sha256'],
                decision_evidence=grant['decision_evidence'],
                role=grant['role'],
                policy_sha256=grant['policy_sha256'],
                operator_full_intervention=full_flag,
                grant_kind=('read_only_gui_discover' if op == X64DBG_GUI_DISCOVER_OP else 'role_full_intervention'),
                transport=transport_meta,
            ),
        )
        if op == 'x64dbg_gui_stop_and_cleanup':
            observation_payload['cleanup_origin'] = 'model_action'
            observation_payload['provenance']['cleanup_origin'] = 'model_action'
        proof = dict(
            schema='rea.x64dbg-gui-completion/1',
            operation_id=op_id,
            identity=identity,
            result_sha256=fingerprint(observation_payload),
            transport=transport_meta,
            operator_authorized=True,
        )
        limitation = (
            'Interactive x64dbg GUI operation executed in Windows Console Session 1 on the selected LAB VM '
            'over an authenticated User-SID DACL Named Pipe. Screenshot metadata is a visual aid only and never '
            'standalone completion proof. Remote observations are untrusted until schema/attestation validated.'
        )
        row = coordinator.journal.tasks(ctx.master.run_id)[identity_ctx['task']]
        parents = tuple(row['spec']['invocation']['evidence_refs'])
        with coordinator.journal.transaction():
            scope_ref = ctx.publish('x64dbg_gui_completion', proof, parents)
            obs_ref = ctx.publish('x64dbg_gui_observation', observation_payload, [scope_ref])
            if op == 'x64dbg_gui_stop_and_cleanup':
                cleanup_rec = dict(
                    schema='rea.x64dbg-gui-cleanup/1',
                    status='cleaned',
                    cleanup_origin='model_action',
                    role=grant['role'],
                    decision_evidence=grant['decision_evidence'],
                    operation_id=op_id,
                    reason='model_requested_stop_and_cleanup',
                    session_token=pinned_session['session_token'],
                    debugger_pid=pinned_session['debugger_pid'],
                    debugger_created_filetime=pinned_session['debugger_created_filetime'],
                    graceful_ipc=bool(data.get('graceful_ipc')),
                    debugger_verified_exited=bool((data.get('debugger_cleanup') or {}).get('verified_exited')),
                    debuggee_verified_exited=bool((data.get('debuggee_cleanup') or {}).get('verified_exited')),
                    fixture_sha256_unchanged=bool(data.get('fixture_sha256_unchanged')),
                    session_dir_removed=bool(data.get('session_dir_removed')),
                    leftover_tasks=list(data.get('leftover_tasks') or ()),
                    observed_utc=response['observed_utc'],
                )
                ctx.publish('x64dbg_gui_cleanup', cleanup_rec, [scope_ref, obs_ref, *parents])
            result = dict(observation_payload, evidence_ref=obs_ref, lab_operation=proof)
            payload = dict(action=action, result=result, status='observed', limitations=[limitation])
            if coordinator.task_contract is not None:
                payload['task_binding'] = dict(
                    coordinator.task_contract.binding(action, observation_payload, ctx.master.digest),
                    operation_identity=identity_ctx,
                )
            ctx.publish('tool_result', payload, [scope_ref, obs_ref, *parents])
        return result

    def recover(self, master, invocation, row):
        op_short = invocation.operation.removeprefix('analysis.')
        if invocation.machine != self.machine_id:
            raise RecoveryRequired('x64dbg GUI recovery selects a different machine')
        coordinator = master.coordinator
        config = coordinator.journal.run(master.run_id)['document']['configuration']['configuration']
        policy = config.get('role_policy') or {}
        action = dict(operation=op_short, **invocation.parameters)
        evidence = Context(master, row['id']).evidence()
        decisions = [e for e in evidence if e['kind'] == 'agent_decision' and e['id'] in invocation.evidence_refs]
        matching_terminals = []
        for dec in decisions:
            role = dec['payload'].get('role')
            for full_flag in ((True, False) if op_short == X64DBG_GUI_DISCOVER_OP else (True,)):
                ident = self._operation_identity(
                    master, row['id'], action,
                    idempotency_key=invocation.idempotency_key or row['id'],
                    decision_evidence=dec['id'],
                    role=role,
                    policy_sha256=fingerprint(policy) if isinstance(policy, dict) and policy else None,
                    full_intervention=full_flag,
                )
                op_id = fingerprint(ident)
                for item in evidence:
                    if item['kind'] == 'x64dbg_gui_completion' and item['payload'].get('operation_id') == op_id:
                        matching_terminals.append((item, ident))
        if not matching_terminals:
            return dict(state='wait',
                        reason='x64dbg GUI operation has no committed terminal receipt; unresolved outcome is never auto-retried')
        if len(matching_terminals) != 1:
            raise RecoveryRequired('Ambiguous x64dbg GUI terminal receipts')
        terminal, expected_identity = matching_terminals[0]
        proof = terminal['payload']
        if proof.get('identity') != expected_identity:
            raise RecoveryRequired('x64dbg GUI terminal identity mismatch')
        observations = [e for e in evidence if e['kind'] == 'x64dbg_gui_observation' and e['parents'] == [terminal['id']]]
        if len(observations) != 1 or fingerprint(observations[0]['payload']) != proof['result_sha256']:
            raise RecoveryRequired('x64dbg GUI terminal observation integrity mismatch')
        obs = observations[0]
        result = dict(obs['payload'], evidence_ref=obs['id'], lab_operation=proof)
        refs = [terminal['id'], obs['id']]
        tool_rows = [e for e in evidence if e['kind'] == 'tool_result' and set(refs) <= set(e['parents'])]
        if len(tool_rows) != 1 or tool_rows[0]['payload'].get('result') != result:
            raise RecoveryRequired('x64dbg GUI tool_result receipt mismatch')
        return dict(state='complete', result=result, evidence_refs=[*refs, tool_rows[0]['id']],
                    reason='Committed x64dbg GUI terminal replayed without redispatch')
