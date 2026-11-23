"""Operator-authorized selected-LAB terminal, filesystem, and RE tool operations.

Executes strictly on the operator-selected Windows LAB VM over the existing
pinned SSH channel and enrolled Worker identity. Never executes on local Kubuntu.
Requires an explicit per-role full_intervention ("LAB geniş") grant in the pinned
rea.role-policy/2 document for the executing role's accepted agent_decision.
"""
import base64
import copy
import gzip
import hashlib
import ntpath
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
from types import SimpleNamespace

from rea_lab_os_context import (
    build_guest_os_context,
    canonical_guest_os_identity,
    check_guest_os_drift,
    require_guest_os_adapter,
)
from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_lab_selection import check_binding, enrollment as load_enrollment
from rea_lab_ssh import ECHO, AccessBlocked, InvalidObservation, SSHObserver, bounded_process, decode_output
from rea_model_adapter import object_schema, validate
from rea_operations import Operation, canonical, fingerprint
from rea_orchestrator import Context
from rea_task_store import RecoveryRequired

MANIFEST_SCHEMA = 'rea.lab-tools-manifest/1'
REQUEST_SCHEMA = 'rea.lab-tools-request/1'
RESPONSE_SCHEMA = 'rea.lab-tools-response/1'
VERSION = '1'
TEMPLATE = Path(__file__).parent / 'lab_templates/windows_lab_tools_v1.ps1'

LAB_TOOL_CATALOG = (
    dict(id='powershell', category='terminal',
         paths=(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',),
         exe_names=('powershell.exe', 'pwsh.exe'), reg_hints=('powershell',)),
    dict(id='cmd', category='terminal',
         paths=(r'C:\Windows\System32\cmd.exe',),
         exe_names=('cmd.exe',), reg_hints=()),
    dict(id='ida', category='disassembler',
         paths=(r'C:\Program Files\IDA Professional 9.5\idat.exe', r'C:\Program Files\IDA Professional 9.5\ida.exe'),
         exe_names=('idat.exe', 'idat64.exe', 'ida.exe', 'ida64.exe'), reg_hints=('ida pro', 'ida professional', 'hex-rays')),
    dict(id='ida_free', category='disassembler', runnable=False,
         paths=(r'C:\Program Files\IDA Free 9.4\ida.exe', r'C:\Program Files\IDA Freeware 9.4\ida.exe',
                r'C:\Program Files\IDA Free 9.0\ida.exe'),
         exe_names=('ida.exe', 'ida64.exe'), reg_hints=('ida free',)),
    dict(id='x64dbg', category='debugger',
         paths=(r'C:\Tools\x64dbg\release\x64\x64dbg.exe', r'C:\Program Files\x64dbg\release\x64\x64dbg.exe',
                r'C:\ProgramData\chocolatey\bin\x64dbg.exe'),
         exe_names=('x64dbg.exe',), reg_hints=('x64dbg',)),
    dict(id='x64dbg_headless', category='debugger',
         paths=(r'C:\Tools\x64dbg\release\x64\headless.exe', r'C:\Program Files\x64dbg\release\x64\headless.exe'),
         exe_names=('headless.exe',), reg_hints=('x64dbg',)),
    dict(id='x32dbg', category='debugger', runnable=False,
         paths=(r'C:\Tools\x64dbg\release\x32\x32dbg.exe', r'C:\Program Files\x64dbg\release\x32\x32dbg.exe',
                r'C:\ProgramData\chocolatey\bin\x32dbg.exe'),
         exe_names=('x32dbg.exe',), reg_hints=('x64dbg',)),
    dict(id='binary_ninja', category='disassembler', runnable=False,
         paths=(r'C:\Program Files\Vector35\BinaryNinja\binaryninja.exe', r'C:\Tools\binaryninja\binaryninja.exe'),
         exe_names=('binaryninja.exe', 'binaryninja-cli.exe'), reg_hints=('binary ninja', 'vector35')),
    dict(id='ghidra', category='disassembler', runnable=False,
         paths=(r'C:\Tools\ghidra\support\analyzeHeadless.bat', r'C:\Program Files\ghidra\support\analyzeHeadless.bat',
                r'C:\Tools\ghidra\ghidraRun.bat'),
         exe_names=('analyzeHeadless.bat', 'ghidraRun.bat', 'ghidra.exe'), reg_hints=('ghidra',)),
    dict(id='frida', category='instrumentation',
         paths=(r'C:\Python313\Scripts\frida.exe', r'C:\Python312\Scripts\frida.exe', r'C:\Python311\Scripts\frida.exe'),
         exe_names=('frida.exe',), reg_hints=('python',)),
    dict(id='tshark', category='network',
         paths=(r'C:\Program Files\Wireshark\tshark.exe', r'C:\ProgramData\chocolatey\bin\tshark.exe'),
         exe_names=('tshark.exe',), reg_hints=('wireshark',)),
    dict(id='rizin', category='disassembler',
         paths=(r'C:\Tools\Cutter\Cutter-v2.5.0-Windows-x86_64\rizin.exe',),
         exe_names=('rizin.exe',), reg_hints=('cutter', 'rizin')),
    dict(id='rz_bin', category='binary_analysis',
         paths=(r'C:\Tools\Cutter\Cutter-v2.5.0-Windows-x86_64\rz-bin.exe',),
         exe_names=('rz-bin.exe',), reg_hints=('cutter', 'rizin')),
    dict(id='capa', category='binary_analysis',
         paths=(r'C:\Tools\capa\capa.exe',),
         exe_names=('capa.exe',), reg_hints=('capa',)),
    dict(id='yara', category='signature',
         paths=(r'C:\ProgramData\chocolatey\bin\yara64.exe', r'C:\ProgramData\chocolatey\bin\yara.exe'),
         exe_names=('yara64.exe', 'yara.exe'), reg_hints=('yara',)),
    dict(id='strings', category='binary_analysis',
         paths=(r'C:\Tools\sysinternals\strings64.exe', r'C:\Tools\sysinternals\strings.exe',
                r'C:\ProgramData\chocolatey\bin\strings.exe'),
         exe_names=('strings64.exe', 'strings.exe'), reg_hints=('sysinternals',)),
    dict(id='sigcheck', category='binary_analysis',
         paths=(r'C:\Tools\sysinternals\sigcheck.exe', r'C:\Tools\sysinternals\sigcheck64.exe'),
         exe_names=('sigcheck64.exe', 'sigcheck.exe'), reg_hints=('sysinternals',)),
    dict(id='procmon', category='monitor', runnable=False,
         paths=(r'C:\Tools\sysinternals\Procmon64.exe', r'C:\Tools\sysinternals\Procmon.exe'),
         exe_names=('Procmon64.exe', 'Procmon.exe'), reg_hints=('sysinternals', 'procmon')),
    dict(id='certutil', category='system',
         paths=(r'C:\Windows\System32\certutil.exe',),
         exe_names=('certutil.exe',), reg_hints=()),
    dict(id='python', category='runtime',
         paths=(r'C:\Python311\python.exe', r'C:\Python312\python.exe', r'C:\Python313\python.exe', r'C:\ProgramData\chocolatey\bin\python.exe'),
         exe_names=('python.exe',), reg_hints=('python',)),
    dict(id='windbg', category='debugger', runnable=False,
         paths=(r'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe', r'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\windbg.exe'),
         exe_names=('cdb.exe', 'windbg.exe'), reg_hints=('windows software development kit', 'debugging tools', 'windbg')),
)
CATALOG_BY_ID = {row['id']: row for row in LAB_TOOL_CATALOG}
ALL_CATALOG_TOOL_IDS = tuple(row['id'] for row in LAB_TOOL_CATALOG)
RUNNABLE_TOOL_IDS = tuple(row['id'] for row in LAB_TOOL_CATALOG if row['category'] != 'terminal' and row.get('runnable', True))

TRUSTED_TOOL_INSTALL_ROOTS = (
    r'c:\windows\system32',
    r'c:\program files',
    r'c:\program files (x86)',
    r'c:\programdata\chocolatey',
    r'c:\tools',
    r'c:\msys64',
)
_UNTRUSTED_PATH_SEGMENTS = frozenset({'temp', 'tmp', 'downloads', 'desktop', 'public', 'recycle.bin'})


def is_trusted_windows_tool_path(path, *, allowed_exe_names=()):
    """Protect against PATH injection and wrong-binary selection before reusing/running a discovered tool."""
    try:
        norm = validate_windows_literal_path(path)
    except ValueError:
        return False
    low = norm.lower()
    parts = [seg for seg in low.split('\\')[1:] if seg]
    if not parts:
        return False
    if any(seg in _UNTRUSTED_PATH_SEGMENTS for seg in parts[:-1]):
        return False
    exe_name = parts[-1]
    if allowed_exe_names and exe_name not in {n.lower() for n in allowed_exe_names}:
        return False
    in_trusted = (
        any(_under(low, root) for root in TRUSTED_TOOL_INSTALL_ROOTS)
        or bool(re.match(r'^c:\\python[0-9]{2,4}\\', low))
        or bool(re.match(r'^c:\\users\\[^\\]+\\appdata\\local\\programs\\', low))
    )
    return in_trusted

LAB_TOOL_OPERATIONS = (
    'lab_terminal_exec',
    'lab_fs_list',
    'lab_fs_stat',
    'lab_fs_read',
    'lab_fs_hash',
    'lab_fs_write',
    'lab_fs_copy',
    'lab_fs_move',
    'lab_fs_remove',
    'lab_tools_discover',
    'lab_tool_run',
)

OPERATION_HELPERS = {
    'lab_terminal_exec': ('exec',),
    'lab_tool_run': ('hash', 'exec'),
    'lab_fs_list': (),
    'lab_fs_stat': ('hash', 'state'),
    'lab_fs_read': ('hash', 'state'),
    'lab_fs_hash': ('hash', 'state'),
    'lab_fs_write': ('hash', 'state', 'write'),
    'lab_fs_copy': ('hash', 'state', 'write'),
    'lab_fs_move': ('hash', 'state', 'write'),
    'lab_fs_remove': ('hash', 'state', 'write'),
    'lab_tools_discover': ('hash',),
}

OPERATION_EFFECTS = {
    'lab_terminal_exec': 'temporary',
    'lab_tool_run': 'temporary',
    'lab_fs_list': 'read',
    'lab_fs_stat': 'read',
    'lab_fs_read': 'read',
    'lab_fs_hash': 'read',
    'lab_tools_discover': 'read',
    'lab_fs_write': 'persistent',
    'lab_fs_copy': 'persistent',
    'lab_fs_move': 'persistent',
    'lab_fs_remove': 'persistent',
}

SYSTEM_PROTECTED_PREFIXES = (
    r'c:\windows',
    r'c:\program files',
    r'c:\program files (x86)',
    r'c:\programdata\ssh',
)

WIN_PATH_SCHEMA = {'type': 'string', 'minLength': 3, 'maxLength': 512}
OPT_WIN_PATH_SCHEMA = {'type': 'string', 'minLength': 0, 'maxLength': 512}

LAB_TOOL_PARAM_SCHEMAS = {
    'lab_terminal_exec': object_schema({
        'interpreter': {'type': 'string', 'enum': ['powershell', 'cmd']},
        'input_text': {'type': 'string', 'minLength': 1, 'maxLength': 4096},
        'working_dir': OPT_WIN_PATH_SCHEMA,
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 60},
    }),
    'lab_fs_list': object_schema({
        'path': WIN_PATH_SCHEMA,
        'max_entries': {'type': 'integer', 'minimum': 1, 'maximum': 200},
    }),
    'lab_fs_stat': object_schema({
        'path': WIN_PATH_SCHEMA,
    }),
    'lab_fs_read': object_schema({
        'path': WIN_PATH_SCHEMA,
        'max_bytes': {'type': 'integer', 'minimum': 1, 'maximum': 65536},
        'encoding': {'type': 'string', 'enum': ['utf8', 'base64']},
    }),
    'lab_fs_hash': object_schema({
        'path': WIN_PATH_SCHEMA,
    }),
    'lab_fs_write': object_schema({
        'path': WIN_PATH_SCHEMA,
        'content': {'type': 'string', 'minLength': 0, 'maxLength': 87384},
        'encoding': {'type': 'string', 'enum': ['utf8', 'base64']},
        'overwrite': {'type': 'boolean'},
    }),
    'lab_fs_copy': object_schema({
        'source_path': WIN_PATH_SCHEMA,
        'dest_path': WIN_PATH_SCHEMA,
        'overwrite': {'type': 'boolean'},
    }),
    'lab_fs_move': object_schema({
        'source_path': WIN_PATH_SCHEMA,
        'dest_path': WIN_PATH_SCHEMA,
        'overwrite': {'type': 'boolean'},
    }),
    'lab_fs_remove': object_schema({
        'path': WIN_PATH_SCHEMA,
    }),
    'lab_tools_discover': object_schema({
        'tool_ids': {'type': 'array', 'items': {'type': 'string', 'enum': list(ALL_CATALOG_TOOL_IDS)}, 'maxItems': max(24, len(ALL_CATALOG_TOOL_IDS))},
    }),
    'lab_tool_run': object_schema({
        'tool_id': {'type': 'string', 'enum': list(RUNNABLE_TOOL_IDS)},
        'args': {'type': 'array', 'items': {'type': 'string', 'maxLength': 512}, 'maxItems': 24},
        'working_dir': OPT_WIN_PATH_SCHEMA,
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 60},
    }),
}


def action_schemas():
    """Return typed JSON Schema branches for LlmAnalysis decision_schema."""
    branches = []
    for name in LAB_TOOL_OPERATIONS:
        props = {'operation': {'type': 'string', 'enum': [name]}}
        props.update(copy.deepcopy(LAB_TOOL_PARAM_SCHEMAS[name]['properties']))
        branches.append(object_schema(props))
    return branches


def template_source():
    return TEMPLATE.read_text(encoding='utf-8')


def template_sha256():
    return hashlib.sha256(template_source().encode('utf-8')).hexdigest()


def encode_operation(source, operation):
    """Compile one reviewed operation + its required helpers from windows_lab_tools_v1.ps1."""
    if operation not in LAB_TOOL_OPERATIONS:
        raise ValueError('Unknown LAB tool operation: ' + str(operation))
    markers = []
    for line_marker in ('# HELPER:hash', '# HELPER:state', '# HELPER:write', '# HELPER:exec',
                        *(f'# OP:{n}' for n in LAB_TOOL_OPERATIONS), '# FOOTER'):
        markers.append((source.index(line_marker), line_marker))
    markers.sort()
    blocks = {}
    for idx, (pos, tag) in enumerate(markers):
        end = markers[idx + 1][0] if idx + 1 < len(markers) else len(source)
        blocks[tag] = source[pos:end]
    header = source[:markers[0][0]]
    parts = [header]
    for helper in OPERATION_HELPERS[operation]:
        parts.append(blocks['# HELPER:' + helper])
    parts.append(blocks['# OP:' + operation])
    parts.append(blocks['# FOOTER'])
    # LAB tools use a shorter, equivalent reviewed gzip loader. The generic
    # SSH observer loader exceeds Windows OpenSSH argv length after path hardening.
    return _encode_lab_template(''.join(parts))


def _encode_lab_template(source):
    zipped = base64.b64encode(gzip.compress(source.encode('utf-8'), mtime=0)).decode('ascii')
    loader = (
        "$b=[Convert]::FromBase64String('" + zipped + "');"
        "$g=[IO.Compression.GzipStream]::new([IO.MemoryStream]::new($b),"
        "[IO.Compression.CompressionMode]::Decompress);"
        "&([ScriptBlock]::Create(([IO.StreamReader]::new($g,"
        "[Text.Encoding]::UTF8)).ReadToEnd()))"
    )
    encoded = base64.b64encode(loader.encode('utf-16le')).decode('ascii')
    if len(encoded) > 7600:
        raise ValueError('LAB tools fixed SSH command-line budget exceeded')
    return encoded


def validate_windows_literal_path(value):
    """Strict absolute local Windows path validation; refuses traversal, UNC, ADS, wildcards, control chars."""
    if not isinstance(value, str) or not 3 <= len(value) <= 512:
        raise ValueError('Absolute local Windows path required')
    if any(ord(ch) < 32 for ch in value) or any(ch in value for ch in '*?"<>|/'):
        raise ValueError('Forbidden character in Windows path')
    drive, tail = ntpath.splitdrive(value)
    if not re.fullmatch(r'[A-Za-z]:', drive) or not tail.startswith('\\') or ':' in tail:
        raise ValueError('Literal local drive Windows path required (no UNC or ADS)')
    # Win32 resolves DOS 8.3 short aliases (PROGRA~1), trailing dots/spaces
    # (Windows.), and reserved device names differently from string comparisons.
    # Refuse these spellings *before* comparing against protected paths/write roots.
    segments = tail[1:].split('\\')
    if segments and segments[-1] == '':
        segments.pop()  # A single trailing directory slash is harmless.
    if (any(not seg or seg in ('.', '..') or '~' in seg
            or seg.endswith(('.', ' '))
            or re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?', seg, re.I)
            for seg in segments)):
        raise ValueError('Noncanonical or reserved Windows path segment refused')
    norm = ntpath.normpath(value)
    if norm.endswith(':'):
        norm += '\\'
    return norm


def _norm_lower(path):
    p = validate_windows_literal_path(path)
    return p.lower() if len(p) <= 3 else p.rstrip('\\').lower()


def _under(candidate, base):
    return candidate == base or candidate.startswith(base + '\\')


def assert_path_allowed(path, *, write=False, check_ancestors=False, protected=(), allowed_write_roots=()):
    """Defense-in-depth path policy before any remote LAB I/O."""
    norm = validate_windows_literal_path(path)
    if not write:
        return norm
    lower = _norm_lower(norm)
    if re.fullmatch(r'[a-z]:\\?', lower):
        raise ValueError('Drive root mutation refused')
    for sys_prefix in SYSTEM_PROTECTED_PREFIXES:
        if _under(lower, sys_prefix):
            raise ValueError('Windows system path mutation refused: ' + norm)
    if lower.startswith(r'c:\programdata\rea-lab-'):
        raise ValueError('Enrolled REA Worker directory mutation refused')
    for prot in protected:
        if not prot:
            continue
        p_low = _norm_lower(prot)
        if _under(lower, p_low):
            raise ValueError('Protected target/database path mutation refused: ' + norm)
        if check_ancestors and _under(p_low, lower):
            raise ValueError('Protected ancestor directory mutation refused: ' + norm)
    if allowed_write_roots:
        roots = [_norm_lower(r) for r in allowed_write_roots]
        if not any(lower != r and lower.startswith(r + '\\') for r in roots):
            raise ValueError('Write path crosses outside allowed LAB workspace root: ' + norm)
    return norm


def validate_lab_tool_action(action):
    """Validate typed LAB tool action structure, literal paths, encodings, and bounded arguments."""
    if not isinstance(action, dict):
        raise ValueError('LAB tool action must be an object')
    op = action.get('operation')
    if op not in LAB_TOOL_OPERATIONS:
        raise ValueError('Unknown LAB tool operation: ' + str(op))
    params = {k: v for k, v in action.items() if k != 'operation'}
    validate(params, LAB_TOOL_PARAM_SCHEMAS[op])
    if op == 'lab_terminal_exec':
        text = params['input_text']
        if '\x00' in text:
            raise ValueError('NUL byte in terminal input refused')
        if params['interpreter'] == 'cmd' and ('\n' in text or '\r' in text):
            raise ValueError('CMD interpreter requires single-line input; use powershell for multiline scripts')
        if params['working_dir']:
            validate_windows_literal_path(params['working_dir'])
    elif op in ('lab_fs_list', 'lab_fs_stat', 'lab_fs_read', 'lab_fs_hash', 'lab_fs_remove'):
        validate_windows_literal_path(params['path'])
    elif op == 'lab_fs_write':
        validate_windows_literal_path(params['path'])
        if params['encoding'] == 'base64':
            try:
                raw = base64.b64decode(params['content'].encode('ascii'), validate=True)
            except Exception as exc:
                raise ValueError('Invalid base64 write content') from exc
        else:
            raw = params['content'].encode('utf-8')
        if len(raw) > 65536:
            raise ValueError('Write content exceeds 65536 bytes')
    elif op in ('lab_fs_copy', 'lab_fs_move'):
        src = validate_windows_literal_path(params['source_path'])
        dst = validate_windows_literal_path(params['dest_path'])
        if _norm_lower(src) == _norm_lower(dst):
            raise ValueError('Source and destination paths must differ')
    elif op == 'lab_tools_discover':
        if len(params['tool_ids']) != len(set(params['tool_ids'])):
            raise ValueError('Duplicate tool_ids in discovery request')
    elif op == 'lab_tool_run':
        if params['working_dir']:
            validate_windows_literal_path(params['working_dir'])
        for arg in params['args']:
            if any(ord(ch) < 32 for ch in arg):
                raise ValueError('Control characters refused in tool arguments')


def capability_manifest(protected_paths=(), allowed_write_roots=()):
    """Versioned LAB tool capability manifest with pinned template digest."""
    ops = {}
    for name in LAB_TOOL_OPERATIONS:
        ops['analysis.' + name] = dict(
            version=VERSION,
            helpers=list(OPERATION_HELPERS[name]),
            effect=OPERATION_EFFECTS[name],
            schema=LAB_TOOL_PARAM_SCHEMAS[name],
        )
    doc = dict(
        schema=MANIFEST_SCHEMA,
        version=VERSION,
        execution_host='selected-windows-lab-ssh',
        template_sha256=template_sha256(),
        operations=ops,
        catalog_ids=list(ALL_CATALOG_TOOL_IDS),
        runnable_tool_ids=list(RUNNABLE_TOOL_IDS),
        protected_paths=sorted({_norm_lower(p) for p in protected_paths if p}),
        allowed_write_roots=sorted({_norm_lower(p) for p in allowed_write_roots if p}),
        sandbox_guarantee=False,
        security_boundary=(
            'Typed lab_fs_* operations enforce literal Windows paths, reject reparse points and '
            'protected PE/IDB/system/Worker directories. lab_terminal_exec and lab_tool_run run under '
            'the enrolled LAB Windows account without an OS kernel sandbox; Kubuntu host remains isolated.'
        ),
    )
    doc['manifest_sha256'] = fingerprint({k: v for k, v in doc.items() if k != 'manifest_sha256'})
    return doc


def protected_paths_for(base_tools=None, extra=()):
    """Collect original PE/IDB paths from enrolled LAB/IDA contexts so typed FS ops cannot mutate them."""
    paths = list(extra)
    if base_tools is not None:
        ida = getattr(base_tools, 'ida', None)
        if ida is not None:
            for mapping in (getattr(ida, 'targets', None), getattr(ida, 'input_paths', None)):
                if isinstance(mapping, dict):
                    paths.extend(v for v in mapping.values() if isinstance(v, str))
        static_ctx = getattr(base_tools, 'static_context', None)
        if isinstance(static_ctx, dict) and isinstance(static_ctx.get('target_path'), str):
            paths.append(static_ctx['target_path'])
        lab = getattr(base_tools, 'lab', None)
        if lab is not None:
            prov = getattr(lab, 'capabilities', {}).get('providers', {})
            targets = prov.get('targets', {}) if isinstance(prov, dict) else {}
            if isinstance(targets, dict):
                paths.extend(v for v in targets.values() if isinstance(v, str))
    result = []
    for item in paths:
        try:
            result.append(validate_windows_literal_path(item))
        except ValueError:
            pass
    return sorted(set(result), key=str.lower)


class SshLabToolTransport:
    """Executes reviewed windows_lab_tools_v1.ps1 sections over the existing pinned SSH route."""

    def __init__(self, registry_profile):
        self.registry = registry_profile
        self.observer = SSHObserver(registry_profile)
        self.source = template_source()
        self.template_sha256 = hashlib.sha256(self.source.encode('utf-8')).hexdigest()

    def invoke(self, operation, operation_id, parameters, *, protected_paths=(), allowed_write_roots=(),
               catalog=None, resolved_executable=None, expected_executable_sha256=None, timeout=65, check=lambda: None):
        if operation not in LAB_TOOL_OPERATIONS:
            raise ValueError('Unknown LAB tool operation')
        encoded = encode_operation(self.source, operation)
        t = self.registry['transport']
        keytype, key = self.observer._pin(check)
        if keytype not in ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
            raise AccessBlocked('Unsupported enrolled host key algorithm')
        nonce = secrets.token_hex(16)
        request = dict(
            schema=REQUEST_SCHEMA,
            version=VERSION,
            operation=operation,
            operation_id=operation_id,
            nonce=nonce,
            echo=ECHO,
            parameters=parameters,
            protected_paths=list(protected_paths),
            allowed_write_roots=list(allowed_write_roots),
        )
        if operation == 'lab_terminal_exec' and parameters.get('interpreter') == 'powershell':
            request['ps_encoded'] = base64.b64encode(parameters['input_text'].encode('utf-16le')).decode('ascii')
        if catalog is not None:
            request['catalog'] = catalog
            request['dp'] = {
                'roots': list(TRUSTED_TOOL_INSTALL_ROOTS),
                'root_re': r'^c:\\(python\d+|msys64|users\\[^\\]+\\appdata\\local\\programs)(\\|$)',
                'env_key': r'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment',
                'reg_keys': [
                    r'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    r'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    r'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                ],
                'subdirs': ['', 'bin', 'Scripts', 'x64', r'release\x64', r'release\x32'],
                'bad_re': r'\\(temp|tmp|downloads|desktop|public|users)(\\|$)|\\appdata\\local\\temp',
            }
        if resolved_executable is not None:
            request['resolved_executable'] = validate_windows_literal_path(resolved_executable)
            request['arg_string'] = subprocess.list2cmdline(parameters.get('args', []))
            if expected_executable_sha256 is not None:
                if not isinstance(expected_executable_sha256, str) or not re.fullmatch(r'[a-f0-9]{64}', expected_executable_sha256.lower()):
                    raise ValueError('expected_executable_sha256 must be a 64-char hex SHA-256 digest')
                request['expected_executable_sha256'] = expected_executable_sha256.lower()
        raw_input = canonical(request).encode('utf-8')
        if len(raw_input) > 196608:
            raise ValueError('LAB tool request input budget exceeded')
        algorithm = 'rsa-sha2-512,rsa-sha2-256' if keytype == 'ssh-rsa' else keytype
        with tempfile.TemporaryDirectory(prefix='rea-lab-tools-ssh-') as directory:
            known = Path(directory) / 'known_hosts'
            fd = get_platform().storage.open_file(known, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            with os.fdopen(fd, 'w') as stream:
                stream.write('rea-lab-tools-pin ' + keytype + ' ' + key + '\n')
            command = ['ssh'] + (['-F', '/dev/null'] if t['mode'] == 'endpoint' else []) + [
                '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=' + str(known), '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', 'HostKeyAlias=rea-lab-tools-pin', '-o', 'CheckHostIP=no',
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
            # Only the fixed reviewed loader enters remote argv; all parameters travel via stdin JSON.
            command += [t['launcher'] + ' -NoLogo -NoProfile -NonInteractive -EncodedCommand ' + encoded]
            start = time.monotonic()
            try:
                rc, out, err = bounded_process(command, raw_input, 2 * 1024 ** 2, 131072, timeout, check)
            except TimeoutError as exc:
                raise RecoveryRequired('LAB tool timed out after send; remote completion unresolved (no auto-retry)') from exc
            except (OSError, InvalidObservation) as exc:
                raise RecoveryRequired('LAB tool transport failed after send; remote completion unresolved: ' + type(exc).__name__) from exc
        if rc != 0:
            err_text = err.decode('utf-8', 'replace').strip()[-400:]
            raise RecoveryRequired(f'LAB tool remote execution failed (exit {rc}); unresolved without retry: {err_text}')
        try:
            reply = decode_output(out)
        except InvalidObservation as exc:
            raise RecoveryRequired('Invalid LAB tool JSON response; outcome unresolved (no auto-retry)') from exc
        self._validate_response(reply, operation, operation_id, nonce)
        return dict(
            response=reply,
            transport=dict(
                mode='pinned_ssh_reviewed_template',
                host_key_sha256=t['host_key_sha256'],
                template_sha256=self.template_sha256,
                operation=operation,
                elapsed_seconds=round(time.monotonic() - start, 4),
                stdout_sha256=hashlib.sha256(out).hexdigest(),
                stderr_sha256=hashlib.sha256(err).hexdigest(),
                remote_cancellation_confirmed=False,
            ),
        )

    @staticmethod
    def _validate_response(reply, operation, operation_id, nonce):
        expected_keys = {
            'schema', 'version', 'operation', 'operation_id', 'nonce', 'echo',
            'observed_utc', 'host_name', 'account', 'elevated', 'powershell_version', 'data',
        }
        if (not isinstance(reply, dict) or set(reply) != expected_keys
                or reply.get('schema') != RESPONSE_SCHEMA or reply.get('version') != VERSION
                or reply.get('operation') != operation or reply.get('operation_id') != operation_id
                or reply.get('nonce') != nonce or reply.get('echo') != ECHO
                or not isinstance(reply.get('data'), dict)
                or type(reply.get('elevated')) is not bool
                or not isinstance(reply.get('host_name'), str)
                or not isinstance(reply.get('account'), str)):
            raise RecoveryRequired('LAB tool response envelope/nonce/identity mismatch')


def _sanitize_discovered_tools(raw_tools):
    """Filter discovered Windows tool paths through trusted-root and exact exe-name allowlist."""
    sanitized = []
    for row in raw_tools if isinstance(raw_tools, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get('id'), str):
            continue
        spec = CATALOG_BY_ID.get(row['id'])
        if spec is None:
            continue
        allowed_exes = spec.get('exe_names', ())
        entry = copy.deepcopy(row)
        cands = entry.get('candidates')
        trusted_fallback = None
        any_blocked = False
        if isinstance(cands, list):
            for c in cands:
                if not isinstance(c, dict):
                    continue
                cpath = c.get('path')
                if c.get('state') == 'available':
                    if not cpath or not is_trusted_windows_tool_path(cpath, allowed_exe_names=allowed_exes):
                        c['state'] = 'blocked'
                        c['blocked_reason'] = 'untrusted_root_or_wrong_binary_name'
                        any_blocked = True
                    elif trusted_fallback is None:
                        trusted_fallback = c
                elif c.get('state') == 'blocked':
                    any_blocked = True
        rpath = entry.get('resolved_path')
        if entry.get('state') == 'available':
            if not rpath or not is_trusted_windows_tool_path(rpath, allowed_exe_names=allowed_exes):
                if trusted_fallback is not None:
                    entry['resolved_path'] = trusted_fallback.get('path')
                    entry['discovery_source'] = trusted_fallback.get('source')
                    entry['version'] = trusted_fallback.get('version') or entry.get('version')
                    entry['sha256'] = trusted_fallback.get('sha256')
                    entry['state'] = 'available'
                else:
                    entry['state'] = 'blocked'
                    entry['resolved_path'] = None
                    entry['discovery_source'] = None
                    entry['sha256'] = None
                    entry['blocked_reason'] = 'untrusted_root_or_wrong_binary_name'
        elif any_blocked and entry.get('state') != 'available':
            entry['state'] = 'blocked'
        if entry.get('state') == 'available' and isinstance(cands, list):
            primary_low = (entry.get('resolved_path') or '').lower()
            alternates = []
            seen_alt = {primary_low} if primary_low else set()
            for c in cands:
                if isinstance(c, dict) and c.get('state') == 'available':
                    cp = c.get('path') or ''
                    if cp and cp.lower() not in seen_alt:
                        seen_alt.add(cp.lower())
                        alternates.append({
                            'path': cp,
                            'source': c.get('source') or '',
                            'sha256': c.get('sha256') or '',
                            'version': c.get('version') or '',
                        })
            if alternates:
                entry['alternate_installs'] = alternates
        sanitized.append(entry)
    return sanitized


def discover_lab_tools(profile_path_or_dict, *, tool_ids=(), worker_identity=None, timeout=20, check=lambda: None):
    """Read-only catalog discovery over an enrolled SSH LAB profile. Never executes discovered tools."""
    if worker_identity is not None:
        guest_os = build_guest_os_context(worker_identity)
        require_guest_os_adapter(guest_os, 'windows_lab_tools')
    if isinstance(profile_path_or_dict, (str, Path)):
        profile, _, _ = load_enrollment(profile_path_or_dict)
    elif isinstance(profile_path_or_dict, dict):
        profile = profile_path_or_dict
    else:
        raise ValueError('Expected LAB enrollment path or dict')
    if 'registry_profile' not in profile:
        return dict(available=[], unavailable=[], blocked=[], tools=[], supported=False,
                    reason='LAB enrollment does not use an SSH registry profile')
    registry = load_json(profile['registry_profile'], private=True)
    selected = [CATALOG_BY_ID[tid] for tid in (tool_ids or ALL_CATALOG_TOOL_IDS)]
    transport = SshLabToolTransport(registry)
    op_id = fingerprint(dict(kind='read_only_discover', ids=[x['id'] for x in selected], nonce=secrets.token_hex(8)))
    raw = transport.invoke('lab_tools_discover', op_id, {'tool_ids': list(tool_ids)},
                           catalog=selected, timeout=timeout, check=check)
    tools = _sanitize_discovered_tools(raw['response']['data'].get('tools', []))
    return dict(
        supported=True,
        discovery_mode=raw['response']['data'].get('discovery_mode', 'windows_system_first_trusted_v2'),
        host_name=raw['response']['host_name'],
        account=raw['response']['account'],
        elevated=raw['response']['elevated'],
        powershell_version=raw['response']['powershell_version'],
        observed_utc=raw['response']['observed_utc'],
        template_sha256=transport.template_sha256,
        tools=tools,
        available=[t['id'] for t in tools if t.get('state') == 'available'],
        unavailable=[t['id'] for t in tools if t.get('state') == 'unavailable'],
        blocked=[t['id'] for t in tools if t.get('state') == 'blocked'],
    )


class LabInterventionTools:
    """Composes existing selected-LAB tools (LabIda or LabTools) with operator-granted LAB geniş tools."""

    sandbox = None
    input_scope = None

    def __init__(self, enrollment_path, binding, base_tools, *, ssh_transport=None,
                 protected_paths=(), allowed_write_roots=(),
                 enable_x64dbg_gui=False, gui_transport=None, gui_ready=False, gui_discovery=None,
                 guest_os_context=None, privilege_manager=None, privilege_grant_id=None,
                 guest_identity=None):
        self.enrollment = Path(enrollment_path).absolute() if enrollment_path is not None else None
        self.binding = copy.deepcopy(binding)
        self.base = base_tools
        self.privilege_manager = privilege_manager
        self.privilege_grant_id = privilege_grant_id
        self.guest_identity = copy.deepcopy(guest_identity) if isinstance(guest_identity, dict) else None
        self.ida = getattr(base_tools, 'ida', None)
        self.lab = getattr(base_tools, 'lab', base_tools if hasattr(base_tools, 'transport') else None)
        worker_meta = copy.deepcopy((binding or {}).get('worker') or {})
        if not worker_meta.get('architecture'):
            inv = (getattr(self.lab, 'capabilities', None) or {}).get('inventory') or {}
            if inv.get('architecture'):
                worker_meta['architecture'] = inv['architecture']
        self.guest_os_context = (
            copy.deepcopy(guest_os_context)
            if isinstance(guest_os_context, dict)
            else build_guest_os_context(worker_meta, x64dbg_gui_report=gui_discovery)
        )
        # OS-FIRST hard gate: never construct Windows PowerShell/FS/x64dbg adapters on non-Windows guests.
        require_guest_os_adapter(self.guest_os_context, 'windows_lab_tools')
        if enable_x64dbg_gui or gui_transport is not None:
            require_guest_os_adapter(self.guest_os_context, 'windows_x64dbg_gui')
        self.protected_paths = protected_paths_for(base_tools, extra=protected_paths)
        self.allowed_write_roots = [validate_windows_literal_path(r) for r in allowed_write_roots]
        self.lab_tools_manifest = capability_manifest(self.protected_paths, self.allowed_write_roots)
        if ssh_transport is not None:
            self.ssh_tools = ssh_transport
        elif self.lab is not None and hasattr(getattr(self.lab, 'transport', None), 'registry'):
            self.ssh_tools = SshLabToolTransport(self.lab.transport.registry)
        else:
            raise RecoveryRequired('LAB geniş tools require an SSH-enrolled selected Windows LAB')
        self.x64dbg_gui = None
        gui_ops = set()
        gui_op_docs = {}
        if enable_x64dbg_gui or gui_transport is not None:
            from rea_lab_x64dbg_gui import SshX64DbgGuiTransport, X64DBG_GUI_OPERATIONS, X64DbgGuiController
            g_transport = gui_transport
            if g_transport is None:
                if self.lab is None or not hasattr(getattr(self.lab, 'transport', None), 'registry'):
                    raise RecoveryRequired('Interactive x64dbg GUI requires an SSH-enrolled selected Windows LAB')
                g_transport = SshX64DbgGuiTransport(self.lab.transport.registry)
            self.x64dbg_gui = X64DbgGuiController(
                binding, g_transport,
                protected_paths=self.protected_paths,
                gui_ready=gui_ready,
                discovery_snapshot=gui_discovery,
            )
            gui_ops = {'analysis.' + name for name in X64DBG_GUI_OPERATIONS}
            gui_op_docs = self.x64dbg_gui.manifest['operations']
        base_ops = set(getattr(base_tools, 'analysis_allowlist', ()) or ())
        lab_ops = {'analysis.' + name for name in LAB_TOOL_OPERATIONS}
        self.analysis_allowlist = frozenset(base_ops | lab_ops | gui_ops)
        self.capabilities = {
            'operations': {
                **(getattr(base_tools, 'capabilities', {}).get('operations', {})),
                **self.lab_tools_manifest['operations'],
                **gui_op_docs,
            }
        }
        base_wi = copy.deepcopy(getattr(base_tools, 'worker_identity', {}))
        base_wi['lab_tools_sidecar'] = dict(
            schema=MANIFEST_SCHEMA,
            version=VERSION,
            manifest_sha256=self.lab_tools_manifest['manifest_sha256'],
            template_sha256=self.lab_tools_manifest['template_sha256'],
            operations=sorted(lab_ops),
            execution_host='selected-windows-lab-ssh',
            protected_paths=self.lab_tools_manifest['protected_paths'],
            allowed_write_roots=self.lab_tools_manifest['allowed_write_roots'],
            sandbox_guarantee=False,
        )
        if self.x64dbg_gui is not None:
            base_wi['x64dbg_gui_sidecar'] = dict(
                schema=self.x64dbg_gui.manifest['schema'],
                version=self.x64dbg_gui.manifest['version'],
                manifest_sha256=self.x64dbg_gui.manifest['manifest_sha256'],
                ctl_template_sha256=self.x64dbg_gui.manifest['ctl_template_sha256'],
                broker_sha256=self.x64dbg_gui.manifest['broker_sha256'],
                plugin_source_sha256=self.x64dbg_gui.manifest['plugin_source_sha256'],
                operations=sorted(gui_ops),
                execution_host='selected-windows-lab-session1-gui',
                gui_ready=self.x64dbg_gui.gui_ready,
            )
        self.worker_identity = base_wi
        self.engine = getattr(base_tools, 'engine', 'lab-worker:' + binding['worker']['worker_id'])
        base_ctx = copy.deepcopy(getattr(base_tools, 'static_context', {}) or {})
        extra_gui_ctx = dict(
            x64dbg_gui_enabled=True,
            x64dbg_gui_ready=self.x64dbg_gui.gui_ready,
            x64dbg_gui_manifest_sha256=self.x64dbg_gui.manifest['manifest_sha256'],
        ) if self.x64dbg_gui is not None else {}
        self.static_context = dict(
            base_ctx,
            lab_id=binding['lab_id'],
            worker_id=binding['worker']['worker_id'],
            machine_id=binding['worker']['machine_id'],
            os=binding['worker']['os'],
            architecture=binding['worker'].get('architecture', 'AMD64'),
            guest_os=canonical_guest_os_identity(self.guest_os_context),
            execution_host='selected-windows-lab',
            operations=sorted(self.analysis_allowlist),
            lab_tools_enabled=True,
            lab_tools_manifest_sha256=self.lab_tools_manifest['manifest_sha256'],
            protected_paths=self.lab_tools_manifest['protected_paths'],
            allowed_write_roots=self.lab_tools_manifest['allowed_write_roots'],
            **extra_gui_ctx,
        )
        self._tool_cache = None
        self._pinned_tool_hashes = {}

    def pin_tool_sha256(self, tool_id, sha256):
        """Pin an expected SHA-256 digest for a catalog tool before execution."""
        if tool_id not in RUNNABLE_TOOL_IDS:
            raise ValueError(f'Cannot pin non-runnable tool: {tool_id!r}')
        if not isinstance(sha256, str) or not re.fullmatch(r'[a-f0-9]{64}', sha256.lower()):
            raise ValueError('Tool SHA-256 pin must be 64 lowercase hex characters')
        self._pinned_tool_hashes[tool_id] = sha256.lower()

    @classmethod
    def from_selected_lab(cls, enrollment_path, binding, base_tools=None, *, ssh_transport=None,
                          protected_paths=(), allowed_write_roots=(),
                          enable_x64dbg_gui=False, gui_ready=False, gui_discovery=None, guest_os_context=None,
                          privilege_manager=None, privilege_grant_id=None, guest_identity=None):
        """Verify selected LAB enrollment and attach LAB geniş tool execution over existing SSH transport."""
        from rea_lab_client import LabTools
        if guest_os_context is not None:
            require_guest_os_adapter(guest_os_context, 'windows_lab_tools')
            if enable_x64dbg_gui:
                require_guest_os_adapter(guest_os_context, 'windows_x64dbg_gui')
        owns_base = False
        if base_tools is None:
            profile = check_binding(enrollment_path, binding)
            base_tools = LabTools(profile)
            owns_base = True
            try:
                check_binding(enrollment_path, binding, base_tools)
                live_guest_os = guest_os_context or build_guest_os_context(binding['worker'])
                require_guest_os_adapter(live_guest_os, 'windows_lab_tools')
                if enable_x64dbg_gui:
                    require_guest_os_adapter(live_guest_os, 'windows_x64dbg_gui')
                ready = base_tools.capabilities.get('readiness', {})
                if ready.get('ready') is not True or ready.get('draining') is not False:
                    raise RecoveryRequired('Selected LAB Worker is not ready')
                base_tools.analysis_allowlist = frozenset()
                base_tools.static_context = dict(
                    lab_id=binding['lab_id'],
                    worker_id=binding['worker']['worker_id'],
                    machine_id=binding['worker']['machine_id'],
                    os=binding['worker']['os'],
                    architecture=binding['worker']['architecture'],
                    guest_os=canonical_guest_os_identity(live_guest_os),
                    operations=[],
                )
            except BaseException:
                base_tools.close()
                raise
        try:
            return cls(enrollment_path, binding, base_tools, ssh_transport=ssh_transport,
                       protected_paths=protected_paths, allowed_write_roots=allowed_write_roots,
                       enable_x64dbg_gui=enable_x64dbg_gui, gui_ready=gui_ready, gui_discovery=gui_discovery,
                       guest_os_context=guest_os_context,
                       privilege_manager=privilege_manager, privilege_grant_id=privilege_grant_id,
                       guest_identity=guest_identity)
        except BaseException:
            if owns_base:
                base_tools.close()
            raise

    @classmethod
    def recovery_only(cls, configuration, base_tools=None):
        """Offline read-only reconstruction for reopening/recovering completed runs without SSH."""
        tool = cls.__new__(cls)
        tool.enrollment = None
        tool.binding = copy.deepcopy(configuration.get('lab_selection') or {})
        tool.base = base_tools
        tool.ida = getattr(base_tools, 'ida', None) if base_tools is not None else None
        tool.lab = None
        tool.ssh_tools = None
        tool.worker_identity = copy.deepcopy(configuration['lab_worker'])
        sidecar = tool.worker_identity.get('lab_tools_sidecar') or {}
        tool.protected_paths = list(sidecar.get('protected_paths') or ())
        tool.allowed_write_roots = list(sidecar.get('allowed_write_roots') or ())
        tool.lab_tools_manifest = capability_manifest(tool.protected_paths, tool.allowed_write_roots)
        if sidecar.get('manifest_sha256'):
            tool.lab_tools_manifest['manifest_sha256'] = sidecar['manifest_sha256']
        if sidecar.get('template_sha256'):
            tool.lab_tools_manifest['template_sha256'] = sidecar['template_sha256']
        gui_sidecar = tool.worker_identity.get('x64dbg_gui_sidecar')
        tool.x64dbg_gui = None
        gui_ops = set()
        gui_op_docs = {}
        if isinstance(gui_sidecar, dict):
            from rea_lab_x64dbg_gui import X64DBG_GUI_OPERATIONS, X64DbgGuiController, gui_capability_manifest
            gman = gui_capability_manifest()
            for k in ('manifest_sha256', 'ctl_template_sha256', 'broker_sha256', 'plugin_source_sha256'):
                if gui_sidecar.get(k):
                    gman[k] = gui_sidecar[k]
            tool.x64dbg_gui = X64DbgGuiController.recovery_only(
                tool.binding, gman, gui_ready=bool(gui_sidecar.get('gui_ready', False)))
            gui_ops = set(gui_sidecar.get('operations') or ('analysis.' + n for n in X64DBG_GUI_OPERATIONS))
            gui_op_docs = gman['operations']
        base_ops = set(getattr(base_tools, 'analysis_allowlist', ()) or ())
        lab_ops = set(sidecar.get('operations') or ('analysis.' + n for n in LAB_TOOL_OPERATIONS))
        tool.analysis_allowlist = frozenset(base_ops | lab_ops | gui_ops)
        tool.capabilities = {'operations': {**(getattr(base_tools, 'capabilities', {}).get('operations', {})),
                                            **tool.lab_tools_manifest['operations'],
                                            **gui_op_docs}}
        tool.engine = None
        tool.static_context = copy.deepcopy(configuration.get('lab_scope') or dict(
            lab_id=tool.binding.get('lab_id', ''),
            worker_id=tool.worker_identity.get('worker_id', ''),
            machine_id=tool.worker_identity.get('machine_id', ''),
            os=(tool.binding.get('worker') or {}).get('os', ''),
            execution_host='selected-windows-lab',
            operations=sorted(tool.analysis_allowlist),
            lab_tools_enabled=True,
            lab_tools_manifest_sha256=tool.lab_tools_manifest['manifest_sha256'],
        ))
        tool.guest_os_context = copy.deepcopy(configuration.get('lab_guest_os')) if isinstance(configuration.get('lab_guest_os'), dict) else None
        tool._tool_cache = None
        return tool

    def bind(self, master):
        if self.lab is None or self.ssh_tools is None:
            raise RecoveryRequired('Offline recovery mode cannot dispatch live LAB tool operations')
        require_guest_os_adapter(self.guest_os_context, 'windows_lab_tools')
        if self.base is not None and hasattr(self.base, 'bind') and self.base is not self.lab:
            self.base.bind(master)
        else:
            check_binding(self.enrollment, self.binding, self.lab)
            live = self.lab.transport.call('capabilities', {})
            for key in ('worker_id', 'machine_id', 'manifest_sha256'):
                if live.get(key) != self.lab.capabilities[key]:
                    raise RecoveryRequired('Enrolled LAB Worker identity changed')
            if 'inventory' in self.lab.capabilities or 'inventory' in live:
                inv = live.get('inventory')
                if not isinstance(inv, dict) or not inv.get('os') or not inv.get('architecture'):
                    raise RecoveryRequired('Live LAB Worker capabilities missing guest OS/architecture inventory')
                live_os_ctx = build_guest_os_context(dict(inv))
                check_guest_os_drift(self.guest_os_context, live_os_ctx, allow_unprobed_live_build=True)

    def _operation_identity(self, master, task_id, action, *, idempotency_key='', decision_evidence=None,
                            role=None, policy_sha256=None):
        params = {k: v for k, v in action.items() if k != 'operation'}
        return dict(
            schema='rea.lab-tool-identity/1',
            run_id=master.run_id,
            task_id=task_id,
            idempotency_key=idempotency_key or task_id,
            target_sha256=master.digest,
            operation='analysis.' + action['operation'],
            version=VERSION,
            parameters=params,
            parameters_sha256=fingerprint(params),
            lab_id=self.binding['lab_id'],
            enrollment_sha256=self.binding['enrollment_sha256'],
            worker_id=self.binding['worker']['worker_id'],
            machine_id=self.binding['worker']['machine_id'],
            worker_manifest_sha256=self.binding['worker']['manifest_sha256'],
            manifest_sha256=self.lab_tools_manifest['manifest_sha256'],
            template_sha256=self.lab_tools_manifest['template_sha256'],
            decision_evidence=decision_evidence,
            role=role,
            policy_sha256=policy_sha256,
            operator_full_intervention=True,
        )

    def _enforce_paths(self, action):
        op = action['operation']
        if op == 'lab_fs_write':
            assert_path_allowed(action['path'], write=True, protected=self.protected_paths,
                                allowed_write_roots=self.allowed_write_roots)
        elif op == 'lab_fs_copy':
            assert_path_allowed(action['source_path'], write=False)
            assert_path_allowed(action['dest_path'], write=True, protected=self.protected_paths,
                                allowed_write_roots=self.allowed_write_roots)
        elif op == 'lab_fs_move':
            assert_path_allowed(action['source_path'], write=True, check_ancestors=True,
                                protected=self.protected_paths, allowed_write_roots=self.allowed_write_roots)
            assert_path_allowed(action['dest_path'], write=True, protected=self.protected_paths,
                                allowed_write_roots=self.allowed_write_roots)
        elif op == 'lab_fs_remove':
            assert_path_allowed(action['path'], write=True, check_ancestors=True,
                                protected=self.protected_paths, allowed_write_roots=self.allowed_write_roots)

    def _resolve_catalog_executable(self, tool_id, check):
        if tool_id not in RUNNABLE_TOOL_IDS:
            raise ValueError(f'Catalog tool "{tool_id}" is not runnable/integrated on the selected LAB')
        if self._tool_cache is None:
            op_id = fingerprint(dict(kind='catalog_resolve', machine=self.static_context['machine_id'],
                                     nonce=secrets.token_hex(8)))
            res = self.ssh_tools.invoke('lab_tools_discover', op_id, {'tool_ids': []},
                                        catalog=list(LAB_TOOL_CATALOG), timeout=20, check=check)
            sanitized = _sanitize_discovered_tools(res['response']['data'].get('tools', []))
            self._tool_cache = {row['id']: row for row in sanitized}
        entry = self._tool_cache.get(tool_id)
        if not entry or entry.get('state') != 'available' or not entry.get('resolved_path'):
            raise ValueError(f'Catalog tool "{tool_id}" is not available on the selected LAB')
        resolved = validate_windows_literal_path(entry['resolved_path'])
        spec = CATALOG_BY_ID.get(tool_id) or {}
        if not is_trusted_windows_tool_path(resolved, allowed_exe_names=spec.get('exe_names', ())):
            raise ValueError(f'Discovered executable for "{tool_id}" failed trusted-root/binary-name check: {resolved}')
        discovered_sha = (entry.get('sha256') or '').lower() or None
        pinned_sha = getattr(self, '_pinned_tool_hashes', {}).get(tool_id)
        if pinned_sha and discovered_sha and discovered_sha != pinned_sha:
            raise RecoveryRequired(
                f'Executable SHA-256 tamper/drift for "{tool_id}": expected {pinned_sha}, discovered {discovered_sha}'
            )
        return resolved, (pinned_sha or discovered_sha)

    def execute(self, ctx, action):
        op = action.get('operation') if isinstance(action, dict) else None
        from rea_lab_x64dbg_gui import X64DBG_GUI_OPERATIONS
        if op in X64DBG_GUI_OPERATIONS:
            if self.x64dbg_gui is None:
                raise RecoveryRequired('Interactive x64dbg GUI adapter is not enabled on this selected LAB')
            return self.x64dbg_gui.execute(ctx, action, bind_fn=self.bind)
        if op not in LAB_TOOL_OPERATIONS:
            if self.base is None:
                raise RecoveryRequired('Base LAB tool adapter unavailable')
            return self.base.execute(ctx, action)
        validate_lab_tool_action(action)
        self._enforce_paths(action)
        from rea_lab_guest_privilege import check_no_hypervisor_or_host_escape
        check_no_hypervisor_or_host_escape(op, action)
        identity_ctx = getattr(ctx, 'operation_identity', None)
        if (not isinstance(identity_ctx, dict)
                or identity_ctx.get('machine') != self.static_context['machine_id']
                or identity_ctx.get('machine') == 'local'):
            raise RecoveryRequired('LAB tool invocation machine mismatch or local host refused')
        coordinator = ctx.master.coordinator
        if coordinator is None:
            raise RecoveryRequired('LAB tool operations require RunCoordinator')
        if self.privilege_manager is not None:
            from rea_privilege_grants import LAB_AUTHORITY_MODE_DISPOSABLE_FULL, PrivilegeDenied
            if isinstance(self.guest_identity, dict) and self.guest_identity.get('lab_authority_mode') == LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
                base_caps = getattr(self.base, 'capabilities', None) if self.base is not None else None
                base_gp = base_caps.get('guest_privilege') if isinstance(base_caps, dict) and isinstance(base_caps.get('guest_privilege'), dict) else None
                if (self.base is None
                        or not hasattr(getattr(self.base, 'transport', None), 'key')
                        or not isinstance(base_gp, dict)
                        or base_gp.get('production_backend') is not True
                        or base_gp.get('authority_mode') != LAB_AUTHORITY_MODE_DISPOSABLE_FULL
                        or base_gp.get('disposable_guest_confirmed') is not True):
                    raise PrivilegeDenied(
                        'disposable_guest_confirmation_required',
                        'Tek kullanımlık tam konuk yetkisi doğrulanmış tek kullanımlık Worker HMAC oturumu gerektirir (SSH/onaysız hedef reddedildi)',
                    )
            self.privilege_manager.verify_lab_full_grant(
                self.privilege_grant_id,
                run_id=coordinator.run_id,
                target_sha256=ctx.master.digest,
                guest_identity=self.guest_identity,
                run_lifecycle_fence=coordinator.fence,
                action_summary={'operation': op, 'machine_id': self.static_context['machine_id']},
            )
        from rea_role_policy import require_role_lab_intervention
        grant = require_role_lab_intervention(coordinator, ctx, action)
        self.bind(ctx.master)
        identity = self._operation_identity(
            ctx.master, identity_ctx['task'], action,
            idempotency_key=identity_ctx.get('idempotency_key', ''),
            decision_evidence=grant['decision_evidence'],
            role=grant['role'],
            policy_sha256=grant['policy_sha256'],
        )
        op_id = fingerprint(identity)
        if any(row['payload'].get('operation_id') == op_id for row in ctx.evidence('lab_tool_completion')):
            raise RecoveryRequired('LAB tool terminal already committed; replay via recovery only')
        dispatch_key = 'lab-tool-dispatch/' + op_id
        if coordinator.journal.load_checkpoint(ctx.master.run_id, dispatch_key) is not None:
            raise RecoveryRequired('Duplicate or unresolved LAB tool dispatch refused; automatic retry prohibited')
        # Record durable pre-send fence BEFORE sending any remote SSH bytes.
        coordinator.once(dispatch_key, lambda: dict(
            schema='rea.lab-tool-dispatch/1',
            operation_id=op_id,
            state='dispatched',
            identity=identity,
            dispatched_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        ))
        params = {k: v for k, v in action.items() if k != 'operation'}
        extra_kwargs = {}
        expected_tool_sha = None
        resolved_tool_path = None
        if op == 'lab_tools_discover':
            ids = params['tool_ids'] or list(ALL_CATALOG_TOOL_IDS)
            extra_kwargs['catalog'] = [CATALOG_BY_ID[i] for i in ids]
        elif op == 'lab_tool_run':
            resolved_tool_path, expected_tool_sha = self._resolve_catalog_executable(params['tool_id'], ctx.check)
            extra_kwargs['resolved_executable'] = resolved_tool_path
            if expected_tool_sha is not None:
                extra_kwargs['expected_executable_sha256'] = expected_tool_sha
        timeout = (params.get('timeout_seconds', 30) + 15) if op in ('lab_terminal_exec', 'lab_tool_run') else 35
        outcome = self.ssh_tools.invoke(
            op, op_id, params,
            protected_paths=self.protected_paths,
            allowed_write_roots=self.allowed_write_roots,
            timeout=timeout,
            check=ctx.check,
            **extra_kwargs,
        )
        ctx.check()
        response = outcome['response']
        transport_meta = outcome['transport']
        result_data = copy.deepcopy(response['data'])
        if op == 'lab_tools_discover' and isinstance(result_data, dict):
            result_data['tools'] = _sanitize_discovered_tools(result_data.get('tools', []))
        if op == 'lab_tool_run' and expected_tool_sha is not None:
            actual_sha = str((result_data or {}).get('executable_sha256') or '').lower()
            if actual_sha != expected_tool_sha:
                raise RecoveryRequired(
                    f'LAB tool executable SHA-256 mismatch after run for "{params["tool_id"]}": '
                    f'expected {expected_tool_sha}, got {actual_sha or "missing"}'
                )
        tool_prov = None
        if op == 'lab_tool_run':
            from rea_lab_adapters import WINDOWS_ADAPTER_SPECS
            spec = WINDOWS_ADAPTER_SPECS.get(params['tool_id']) or {}
            tool_prov = dict(
                tool_id=params['tool_id'],
                resolved_path=resolved_tool_path,
                expected_executable_sha256=expected_tool_sha,
                executable_sha256=(result_data or {}).get('executable_sha256'),
                integration_state=spec.get('integration_state', 'integrated'),
                integration_adapter=spec.get('adapter', 'lab_tool_run'),
            )
        observation_payload = dict(
            schema='rea.lab-tool-observation/1',
            engine='windows-lab-tools',
            execution_host='selected-windows-lab',
            operation=op,
            version=VERSION,
            host_name=response['host_name'],
            account=response['account'],
            elevated=response['elevated'],
            powershell_version=response['powershell_version'],
            observed_utc=response['observed_utc'],
            result=result_data,
            provenance=dict(
                target_sha256=ctx.master.digest,
                lab_id=self.binding['lab_id'],
                worker_id=self.binding['worker']['worker_id'],
                machine_id=self.binding['worker']['machine_id'],
                template_sha256=transport_meta['template_sha256'],
                manifest_sha256=self.lab_tools_manifest['manifest_sha256'],
                decision_evidence=grant['decision_evidence'],
                role=grant['role'],
                policy_sha256=grant['policy_sha256'],
                operator_full_intervention=True,
                transport=transport_meta,
                **({'tool': tool_prov} if tool_prov is not None else {}),
            ),
        )
        proof = dict(
            schema='rea.lab-tool-completion/1',
            operation_id=op_id,
            identity=identity,
            result_sha256=fingerprint(observation_payload),
            transport=transport_meta,
            operator_authorized=True,
        )
        limitation = (
            'Executed on the operator-selected Windows LAB VM under explicit role LAB geniş grant '
            '(not on Kubuntu). PowerShell/CMD/tool invocations run with the LAB Windows account privileges '
            'and are NOT an OS kernel sandbox. Remote observations are untrusted data.'
        )
        row = coordinator.journal.tasks(ctx.master.run_id)[identity_ctx['task']]
        parents = tuple(row['spec']['invocation']['evidence_refs'])
        with coordinator.journal.transaction():
            scope_ref = ctx.publish('lab_tool_completion', proof, parents)
            obs_ref = ctx.publish('lab_tool_observation', observation_payload, [scope_ref])
            result = dict(observation_payload, evidence_ref=obs_ref, lab_operation=proof)
            payload = dict(action=action, result=result, status='observed', limitations=[limitation])
            if coordinator.task_contract is not None:
                payload['task_binding'] = dict(
                    coordinator.task_contract.binding(action, observation_payload, ctx.master.digest),
                    operation_identity=identity_ctx,
                )
            ctx.publish('tool_result', payload, [scope_ref, obs_ref, *parents])
        return result

    def record_result(self, ctx, action, result, parent, source_refs):
        from rea_lab_x64dbg_gui import X64DBG_GUI_OPERATIONS
        if isinstance(action, dict) and (action.get('operation') in LAB_TOOL_OPERATIONS
                                         or action.get('operation') in X64DBG_GUI_OPERATIONS):
            # Evidence is committed atomically inside execute().
            return result
        if self.base is not None and hasattr(self.base, 'record_result'):
            return self.base.record_result(ctx, action, result, parent, source_refs)
        return result

    def recover(self, master, invocation, row):
        op_short = invocation.operation.removeprefix('analysis.')
        from rea_lab_x64dbg_gui import X64DBG_GUI_OPERATIONS
        if op_short in X64DBG_GUI_OPERATIONS:
            if self.x64dbg_gui is None:
                return dict(state='wait', reason='Interactive x64dbg GUI adapter unavailable for recovery')
            return self.x64dbg_gui.recover(master, invocation, row)
        if op_short not in LAB_TOOL_OPERATIONS:
            if self.base is not None and hasattr(self.base, 'recover'):
                return self.base.recover(master, invocation, row)
            return dict(state='wait', reason='Base LAB adapter unavailable for recovery')
        if invocation.machine != self.static_context['machine_id']:
            raise RecoveryRequired('LAB tool recovery selects a different machine')
        coordinator = master.coordinator
        config = coordinator.journal.run(master.run_id)['document']['configuration']['configuration']
        policy = config.get('role_policy') or {}
        action = dict(operation=op_short, **invocation.parameters)
        evidence = Context(master, row['id']).evidence()
        decisions = [e for e in evidence if e['kind'] == 'agent_decision' and e['id'] in invocation.evidence_refs]
        matching_terminals = []
        for dec in decisions:
            role = dec['payload'].get('role')
            ident = self._operation_identity(
                master, row['id'], action,
                idempotency_key=invocation.idempotency_key or row['id'],
                decision_evidence=dec['id'],
                role=role,
                policy_sha256=fingerprint(policy) if isinstance(policy, dict) and policy else None,
            )
            op_id = fingerprint(ident)
            for item in evidence:
                if item['kind'] == 'lab_tool_completion' and item['payload'].get('operation_id') == op_id:
                    matching_terminals.append((item, ident))
        if not matching_terminals:
            return dict(state='wait',
                        reason='LAB tool has no committed terminal receipt; unresolved outcome is never automatically retried')
        if len(matching_terminals) != 1:
            raise RecoveryRequired('Ambiguous LAB tool terminal receipts')
        terminal, expected_identity = matching_terminals[0]
        proof = terminal['payload']
        if proof.get('identity') != expected_identity:
            raise RecoveryRequired('LAB tool terminal identity mismatch')
        observations = [e for e in evidence if e['kind'] == 'lab_tool_observation' and e['parents'] == [terminal['id']]]
        if len(observations) != 1 or fingerprint(observations[0]['payload']) != proof['result_sha256']:
            raise RecoveryRequired('LAB tool terminal observation integrity mismatch')
        obs = observations[0]
        result = dict(obs['payload'], evidence_ref=obs['id'], lab_operation=proof)
        refs = [terminal['id'], obs['id']]
        tool_rows = [e for e in evidence if e['kind'] == 'tool_result' and set(refs) <= set(e['parents'])]
        if len(tool_rows) != 1 or tool_rows[0]['payload'].get('result') != result:
            raise RecoveryRequired('LAB tool result receipt mismatch')
        return dict(state='complete', result=result, evidence_refs=[*refs, tool_rows[0]['id']],
                    reason='Committed LAB tool terminal replayed without redispatch')

    def register_durable_operations(self, registry):
        if self.base is not None and hasattr(self.base, 'register_durable_operations'):
            self.base.register_durable_operations(registry)

        def discover(master, invocation):
            if invocation.machine != self.static_context['machine_id'] or invocation.machine == 'local':
                raise RecoveryRequired('LAB tool invocation targets a different or local machine')
            self.bind(master)
            return dict(
                ready=True,
                machine_id=invocation.machine,
                lab_id=self.binding['lab_id'],
                execution_host='selected-windows-lab-ssh',
                manifest_sha256=self.lab_tools_manifest['manifest_sha256'],
                template_sha256=self.lab_tools_manifest['template_sha256'],
            )

        for name in LAB_TOOL_OPERATIONS:
            full_name = 'analysis.' + name
            if full_name in registry.operations:
                continue
            registry.register(Operation(
                full_name,
                VERSION,
                LAB_TOOL_PARAM_SCHEMAS[name],
                lambda ctx, params, op_name=name: self.execute(ctx, dict(operation=op_name, **params)),
                privilege='user',
                effect=OPERATION_EFFECTS[name],
                resource='lab-tools',
                max_attempts=1,
                discover=discover,
                recover=self.recover,
                verification='pinned selected-LAB SSH template, role full_intervention grant, pre-send dispatch fence and terminal receipt',
                rollback='no automatic rollback; pre/post SHA256 captured for typed FS mutations; unresolved outcome never auto-retried',
            ))

        if self.x64dbg_gui is not None:
            from rea_lab_x64dbg_gui import (
                GUI_OPERATION_EFFECTS,
                GUI_VERSION,
                X64DBG_GUI_DISCOVER_OP,
                X64DBG_GUI_OPERATIONS,
                X64DBG_GUI_PARAM_SCHEMAS,
            )

            def discover_gui(master, invocation):
                if invocation.machine != self.static_context['machine_id'] or invocation.machine == 'local':
                    raise RecoveryRequired('x64dbg GUI invocation targets a different or local machine')
                self.bind(master)
                op_short = invocation.operation.removeprefix('analysis.')
                ready = True if op_short == X64DBG_GUI_DISCOVER_OP else bool(self.x64dbg_gui.gui_ready)
                return dict(
                    ready=ready,
                    gui_ready=bool(self.x64dbg_gui.gui_ready),
                    machine_id=invocation.machine,
                    lab_id=self.binding['lab_id'],
                    execution_host='selected-windows-lab-session1-gui',
                    manifest_sha256=self.x64dbg_gui.manifest['manifest_sha256'],
                )

            for name in X64DBG_GUI_OPERATIONS:
                full_name = 'analysis.' + name
                if full_name in registry.operations:
                    continue
                registry.register(Operation(
                    full_name,
                    GUI_VERSION,
                    X64DBG_GUI_PARAM_SCHEMAS[name],
                    lambda ctx, params, op_name=name: self.execute(ctx, dict(operation=op_name, **params)),
                    privilege='user',
                    effect=GUI_OPERATION_EFFECTS[name],
                    resource='x64dbg-gui',
                    max_attempts=1,
                    discover=discover_gui,
                    recover=self.recover,
                    verification='pinned selected-LAB Session 1 User-SID DACL Named Pipe IPC, process birth-time attestation, role grant and pre-send fence',
                    rollback='owned debugger and benign fixture cleanup targets verified owned PID/birth-time only; unresolved outcome never auto-retried',
                ))

    def close(self):
        if self.base is not None and hasattr(self.base, 'close'):
            return self.base.close()
        return True
