"""Native Linux POSIX OS-first probe, tool discovery, passive QGA normalizer, and bounded static adapter.

Standing architectural invariants:
- NEVER runs Windows PowerShell paths, drive-literal checks, or Windows debugger adapters on Linux.
- NEVER conflates passive Proxmox QEMU Guest Agent (QGA) or SSH-only reachability with an
  authenticated AnkaRe Linux Worker (`rea.lab/1` HMAC RPC).
- Live target execution or interactive debugging (`gdb`/`lldb`/`strace`/`ltrace`) is NEVER
  performed on user binaries without separate explicit authorization.
- Bounded static analysis executes strictly through an authenticated Linux AnkaRe Worker with
  target SHA-256 verification, trusted-root + pinned executable SHA-256 verification, strict
  timeouts, output byte budgets, and durable receipts.
"""
import base64
import copy
import datetime
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import tempfile
import time

from rea_lab_os_context import (
    build_guest_os_context,
    classify_os_family,
    normalize_architecture,
    require_guest_os_adapter,
)
from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_lab_ssh import ECHO, AccessBlocked, InvalidObservation, bounded_process, decode_output
from rea_model_adapter import object_schema, validate
from rea_operations import Operation, canonical, fingerprint
from rea_task_store import RecoveryRequired

LINUX_OS_PROBE_QUERY_SCHEMA = 'rea.lab-linux-os-probe-query/1'
LINUX_OS_PROBE_RESPONSE_SCHEMA = 'rea.lab-linux-os-probe/1'
LINUX_TOOLS_DISCOVER_QUERY_SCHEMA = 'rea.lab-linux-tools-discover-query/1'
LINUX_TOOLS_DISCOVER_RESPONSE_SCHEMA = 'rea.lab-linux-tools-discover/1'
LINUX_STATIC_MANIFEST_SCHEMA = 'rea.linux-static-manifest/1'
LINUX_STATIC_VERSION = '1'

TEMPLATES_DIR = Path(__file__).parent / 'lab_templates'
LINUX_OS_PROBE_TEMPLATE = TEMPLATES_DIR / 'linux_os_probe_v1.sh'
LINUX_WORKER_DISCOVER_TEMPLATE = TEMPLATES_DIR / 'linux_worker_discover_v1.sh'
LINUX_TOOLS_DISCOVER_TEMPLATE = TEMPLATES_DIR / 'linux_tools_discover_v1.sh'

TRUSTED_POSIX_TOOL_ROOTS = (
    '/usr/bin',
    '/bin',
    '/usr/sbin',
    '/sbin',
    '/usr/local/bin',
    '/usr/lib',
    '/opt',
)
_UNTRUSTED_POSIX_PREFIXES = (
    '/tmp/',
    '/var/tmp/',
    '/dev/shm/',
    '/home/',
    '/root/',
)
_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_SAFE_POSIX_PATH_RE = re.compile(r'^/[A-Za-z0-9._/@+:,=-]+$')

LINUX_TOOL_CATALOG = (
    dict(id='file', category='binary_analysis', runnable_static=True,
         paths=('/usr/bin/file', '/bin/file'), exe_names=('file',)),
    dict(id='readelf', category='binary_analysis', runnable_static=True,
         paths=('/usr/bin/readelf',), exe_names=('readelf',)),
    dict(id='objdump', category='disassembler', runnable_static=True,
         paths=('/usr/bin/objdump',), exe_names=('objdump',)),
    dict(id='strings', category='binary_analysis', runnable_static=True,
         paths=('/usr/bin/strings',), exe_names=('strings',)),
    dict(id='nm', category='binary_analysis', runnable_static=True,
         paths=('/usr/bin/nm',), exe_names=('nm',)),
    dict(id='radare2', category='disassembler', runnable_static=True,
         paths=('/usr/bin/r2', '/usr/bin/radare2', '/usr/local/bin/r2', '/usr/local/bin/radare2'),
         exe_names=('r2', 'radare2')),
    dict(id='rabin2', category='binary_analysis', runnable_static=True,
         paths=('/usr/bin/rabin2', '/usr/local/bin/rabin2'), exe_names=('rabin2',)),
    dict(id='rizin', category='disassembler', runnable_static=True,
         paths=('/usr/bin/rizin', '/usr/local/bin/rizin'), exe_names=('rizin',)),
    dict(id='rz_bin', category='binary_analysis', runnable_static=True,
         paths=('/usr/bin/rz-bin', '/usr/local/bin/rz-bin'), exe_names=('rz-bin',)),
    dict(id='yara', category='signature', runnable_static=True,
         paths=('/usr/bin/yara', '/usr/local/bin/yara'), exe_names=('yara',)),
    dict(id='capa', category='binary_analysis', runnable_static=True,
         paths=('/usr/local/bin/capa', '/usr/bin/capa', '/opt/capa/capa'), exe_names=('capa',)),
    dict(id='ghidra_headless', category='disassembler', runnable_static=True,
         paths=('/opt/ghidra/support/analyzeHeadless', '/usr/share/ghidra/support/analyzeHeadless'),
         exe_names=('analyzeHeadless',)),
    dict(id='retdec', category='disassembler', runnable_static=True,
         paths=('/usr/bin/retdec-decompiler', '/usr/local/bin/retdec-decompiler', '/opt/retdec/bin/retdec-decompiler'),
         exe_names=('retdec-decompiler',)),
    # Installed-not-integrated (GUI, dynamic debuggers/tracers, instrumentation, or unintegrated)
    dict(id='gdb', category='debugger', runnable_static=False,
         paths=('/usr/bin/gdb', '/usr/local/bin/gdb'), exe_names=('gdb',)),
    dict(id='lldb', category='debugger', runnable_static=False,
         paths=('/usr/bin/lldb', '/usr/local/bin/lldb'), exe_names=('lldb',)),
    dict(id='ghidra', category='disassembler', runnable_static=False,
         paths=('/usr/bin/ghidra', '/opt/ghidra/ghidraRun'), exe_names=('ghidra', 'ghidraRun')),
    dict(id='strace', category='tracer', runnable_static=False,
         paths=('/usr/bin/strace',), exe_names=('strace',)),
    dict(id='ltrace', category='tracer', runnable_static=False,
         paths=('/usr/bin/ltrace',), exe_names=('ltrace',)),
    dict(id='frida', category='instrumentation', runnable_static=False,
         paths=('/usr/local/bin/frida', '/usr/bin/frida'), exe_names=('frida',)),
    dict(id='tshark', category='network', runnable_static=False,
         paths=('/usr/bin/tshark',), exe_names=('tshark',)),
    dict(id='floss', category='binary_analysis', runnable_static=False,
         paths=('/usr/local/bin/floss', '/usr/bin/floss'), exe_names=('floss',)),
    dict(id='binwalk', category='binary_analysis', runnable_static=False,
         paths=('/usr/bin/binwalk', '/usr/local/bin/binwalk'), exe_names=('binwalk',)),
    dict(id='python3', category='runtime', runnable_static=False,
         paths=('/usr/bin/python3', '/bin/python3'), exe_names=('python3',)),
)
LINUX_CATALOG_BY_ID = {row['id']: row for row in LINUX_TOOL_CATALOG}
ALL_LINUX_TOOL_IDS = tuple(row['id'] for row in LINUX_TOOL_CATALOG)
LINUX_INTEGRATED_STATIC_TOOL_IDS = tuple(row['id'] for row in LINUX_TOOL_CATALOG if row.get('runnable_static'))

LINUX_STATIC_OPERATIONS = (
    'linux_static_file',
    'linux_static_readelf',
    'linux_static_objdump',
    'linux_static_strings',
    'linux_static_r2_info',
    'linux_static_yara',
)

LINUX_STATIC_PARAM_SCHEMAS = {
    'linux_static_file': object_schema({
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 30},
    }),
    'linux_static_readelf': object_schema({
        'section': {'type': 'string', 'enum': ['headers', 'sections', 'symbols', 'dynamic']},
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 30},
    }),
    'linux_static_objdump': object_schema({
        'mode': {'type': 'string', 'enum': ['headers', 'disassemble_head']},
        'max_lines': {'type': 'integer', 'minimum': 1, 'maximum': 400},
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 30},
    }),
    'linux_static_strings': object_schema({
        'min_length': {'type': 'integer', 'minimum': 4, 'maximum': 32},
        'max_lines': {'type': 'integer', 'minimum': 1, 'maximum': 500},
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 30},
    }),
    'linux_static_r2_info': object_schema({
        'mode': {'type': 'string', 'enum': ['info', 'sections', 'imports', 'strings']},
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 30},
    }),
    'linux_static_yara': object_schema({
        'rules_path': {'type': 'string', 'minLength': 2, 'maxLength': 512},
        'rules_sha256': {'type': 'string', 'minLength': 64, 'maxLength': 64, 'pattern': r'^[a-f0-9]{64}$'},
        'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 30},
    }),
}

MAX_LINUX_STDOUT_BYTES = 65536
MAX_LINUX_STDERR_BYTES = 16384


def validate_posix_literal_path(value):
    """Strict absolute POSIX path validation; refuses Windows paths, traversal, wildcards, control chars."""
    if not isinstance(value, str) or not 2 <= len(value) <= 512:
        raise ValueError('Absolute POSIX path required')
    if '\\' in value or re.match(r'^[A-Za-z]:', value):
        raise ValueError('Windows path syntax refused on Linux POSIX adapter')
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value) or any(ch in value for ch in '*?"<>|;`$()'):
        raise ValueError('Forbidden character in POSIX path')
    if not value.startswith('/') or '//' in value:
        raise ValueError('Canonical absolute POSIX path required')
    segments = [seg for seg in value.split('/')[1:] if seg != '']
    if not segments or any(seg in ('.', '..') for seg in segments):
        raise ValueError('Path traversal segment refused in POSIX path')
    return '/' + '/'.join(segments)


def is_trusted_posix_tool_path(path, *, allowed_names=()):
    """Verify a discovered Linux executable path resides under trusted POSIX system/opt roots."""
    try:
        norm = validate_posix_literal_path(path)
    except ValueError:
        return False
    low = norm.lower()
    if any(low.startswith(bad) for bad in _UNTRUSTED_POSIX_PREFIXES):
        return False
    if not any(norm == r or norm.startswith(r + '/') for r in TRUSTED_POSIX_TOOL_ROOTS):
        return False
    exe_name = Path(norm).name
    if allowed_names and exe_name not in set(allowed_names):
        return False
    return True


def _sanitize_discovered_linux_tools(raw_tools):
    """Filter discovered Linux POSIX tool paths through trusted-root and binary-name allowlist."""
    sanitized = []
    for row in raw_tools if isinstance(raw_tools, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get('id'), str):
            continue
        spec = LINUX_CATALOG_BY_ID.get(row['id'])
        if spec is None:
            continue
        allowed = set(spec.get('exe_names') or ())
        entry = copy.deepcopy(row)
        cands = entry.get('candidates')
        trusted_fallback = None
        any_blocked = False
        if isinstance(cands, list):
            for c in cands:
                if not isinstance(c, dict):
                    continue
                cpath = c.get('resolved_path') or c.get('path')
                cname = Path(c.get('path') or '').name if c.get('path') else ''
                rname = Path(cpath).name if cpath else ''
                name_ok = (not allowed) or (cname in allowed) or (rname in allowed)
                if c.get('state') == 'available':
                    if not cpath or not is_trusted_posix_tool_path(cpath) or not name_ok:
                        c['state'] = 'blocked'
                        c['blocked_reason'] = 'untrusted_posix_root_or_wrong_binary_name'
                        any_blocked = True
                    elif trusted_fallback is None:
                        trusted_fallback = c
                elif c.get('state') == 'blocked':
                    any_blocked = True
        rpath = entry.get('resolved_path')
        spath = entry.get('symlink_path') or rpath
        cname = Path(spath).name if spath else ''
        rname = Path(rpath).name if rpath else ''
        name_ok = (not allowed) or (cname in allowed) or (rname in allowed)
        if entry.get('state') == 'available':
            if not rpath or not is_trusted_posix_tool_path(rpath) or not name_ok:
                if trusted_fallback is not None:
                    entry['resolved_path'] = trusted_fallback.get('resolved_path') or trusted_fallback.get('path')
                    entry['discovery_source'] = trusted_fallback.get('source')
                    entry['sha256'] = trusted_fallback.get('sha256')
                    entry['state'] = 'available'
                else:
                    entry['state'] = 'blocked'
                    entry['resolved_path'] = None
                    entry['discovery_source'] = None
                    entry['sha256'] = None
                    entry['blocked_reason'] = 'untrusted_posix_root_or_wrong_binary_name'
        elif any_blocked and entry.get('state') != 'available':
            entry['state'] = 'blocked'
        if entry.get('state') == 'available' and isinstance(cands, list):
            primary_res = entry.get('resolved_path') or ''
            alternates = []
            seen_alt = {primary_res} if primary_res else set()
            for c in cands:
                if isinstance(c, dict) and c.get('state') == 'available':
                    cp = c.get('resolved_path') or c.get('path') or ''
                    if cp and cp not in seen_alt:
                        seen_alt.add(cp)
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


def _run_pinned_linux_ssh_template(transport, template_path, query, *, timeout=20, check=lambda: None):
    """Execute a fixed, reviewed read-only POSIX shell template over pinned-host-key SSH."""
    from rea_lab_onboarding import lookup_known_host_keys, validate_ssh_target
    validated = validate_ssh_target(
        mode=transport.get('mode', 'endpoint'),
        host=transport.get('host', ''),
        port=transport.get('port', 22),
        user=transport.get('user', ''),
        ssh_alias=transport.get('ssh_alias', ''),
        identity_file=transport.get('identity_file', ''),
        known_hosts_file=transport.get('known_hosts_file', ''),
        host_key_sha256=transport.get('host_key_sha256', ''),
        launcher=transport.get('launcher', '/bin/sh'),
        os_family='linux',
    )
    if 'known_hosts_file' not in validated or 'host_key_sha256' not in validated:
        raise AccessBlocked('Linux SSH requires verified known_hosts_file and host_key_sha256 pin (no silent TOFU)')
    matched_keys = [
        row for row in lookup_known_host_keys(
            mode=validated['mode'],
            host=validated.get('host', ''),
            port=validated.get('port', 22),
            ssh_alias=validated.get('ssh_alias', ''),
            known_hosts_file=validated['known_hosts_file'],
            check=check,
        )
        if row['fingerprint_sha256'] == validated['host_key_sha256']
    ]
    if not matched_keys:
        raise AccessBlocked('Linux SSH host key pin not found or mismatched in known_hosts (zero silent TOFU)')
    keytype = matched_keys[0]['key_type']
    key_b64 = matched_keys[0]['key_base64']
    algorithm = 'rsa-sha2-512,rsa-sha2-256' if keytype == 'ssh-rsa' else keytype

    source = Path(template_path).read_text(encoding='utf-8')
    tpl_sha = hashlib.sha256(source.encode('utf-8')).hexdigest()
    script_b64 = base64.b64encode(source.encode('utf-8')).decode('ascii')
    # Only a fixed base64-decoded reviewed template enters remote argv; all query data travels via stdin JSON.
    remote_cmd = f"python3 -I -S -B -c \"import base64;exec(base64.b64decode('{script_b64}'))\""
    raw_input = canonical(query).encode('utf-8')

    with tempfile.TemporaryDirectory(prefix='rea-linux-ssh-') as directory:
        known = Path(directory) / 'known_hosts'
        fd = get_platform().storage.open_file(known, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, 'w') as stream:
            stream.write('rea-linux-pin ' + keytype + ' ' + key_b64 + '\n')
        command = ['ssh'] + (['-F', '/dev/null'] if validated['mode'] == 'endpoint' else []) + [
            '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UserKnownHostsFile=' + str(known), '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'HostKeyAlias=rea-linux-pin', '-o', 'CheckHostIP=no',
            '-o', 'UpdateHostKeys=no', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
            '-o', 'ForwardX11=no', '-o', 'PermitLocalCommand=no', '-o', 'RemoteCommand=none',
            '-o', 'SessionType=default', '-o', 'ConnectTimeout=5', '-o', 'HostKeyAlgorithms=' + algorithm,
        ]
        if 'identity_file' in validated:
            command += ['-i', validated['identity_file'], '-o', 'IdentitiesOnly=yes']
        if validated['mode'] == 'endpoint':
            command += ['-p', str(validated['port']), '-l', validated['user'], validated['host']]
        else:
            command += [validated['ssh_alias']]
        command += [remote_cmd]
        start = time.monotonic()
        rc, out, err = bounded_process(command, raw_input, 512 * 1024, 65536, timeout, check)

    if rc != 0:
        reason = (
            'SSH authentication denied' if b'Permission denied' in err
            else 'SSH host-key verification failed' if b'Host key verification failed' in err
            else 'Linux SSH read-only probe failed'
        )
        raise AccessBlocked(f'{reason} (exit {rc})')
    reply = decode_output(out)
    meta = {
        'transport': 'pinned_ssh_linux_readonly_template',
        'host_key_sha256': validated['host_key_sha256'],
        'template_sha256': tpl_sha,
        'stdout_sha256': hashlib.sha256(out).hexdigest(),
        'stderr_sha256': hashlib.sha256(err).hexdigest(),
        'elapsed_seconds': round(time.monotonic() - start, 4),
    }
    return reply, meta


def _extract_linux_transport(profile_or_transport):
    if isinstance(profile_or_transport, (str, Path)):
        prof = load_json(profile_or_transport, private=True)
    elif isinstance(profile_or_transport, dict):
        prof = profile_or_transport
    else:
        raise ValueError('Expected Linux SSH transport dict or enrollment/registry profile')
    if prof.get('schema') == 'rea.lab-profile/1':
        return prof['transport']
    if 'registry_profile' in prof:
        return load_json(prof['registry_profile'], private=True)['transport']
    if 'mode' in prof and ('host' in prof or 'ssh_alias' in prof):
        return prof
    return None


def validate_linux_os_probe(value, query):
    """Validate structured response from linux_os_probe_v1.sh."""
    expected_top = {'schema', 'nonce', 'echo', 'observed_utc', 'python_version', 'data', 'coverage'}
    if (not isinstance(value, dict) or set(value) != expected_top
            or value.get('schema') != LINUX_OS_PROBE_RESPONSE_SCHEMA
            or value.get('nonce') != query['nonce']
            or value.get('echo') != query['echo']):
        raise InvalidObservation('Linux OS probe schema/nonce/echo mismatch')
    obs_utc = value.get('observed_utc')
    if not isinstance(obs_utc, str) or not obs_utc.strip():
        raise InvalidObservation('Linux OS probe missing observed_utc')
    try:
        dt = datetime.datetime.fromisoformat(obs_utc.replace('Z', '+00:00'))
        if dt.tzinfo is None:
            raise ValueError('naive timestamp')
    except ValueError:
        raise InvalidObservation('Invalid Linux OS probe timestamp') from None
    cov = value.get('coverage')
    if (not isinstance(cov, dict) or set(cov) != {'complete', 'truncated', 'errors'}
            or type(cov['complete']) is not bool or type(cov['truncated']) is not bool
            or not isinstance(cov['errors'], list) or len(cov['errors']) > 32):
        raise InvalidObservation('Invalid Linux OS probe coverage')
    data = value.get('data')
    if not isinstance(data, dict) or data.get('os') != 'Linux':
        raise InvalidObservation('Linux OS probe data missing Linux identity')
    if type(data.get('elevated')) is not bool:
        raise InvalidObservation('Linux OS probe elevated flag must be boolean')
    arch_raw, arch_canon = normalize_architecture(data.get('architecture'))
    pms_norm = {}
    if isinstance(data.get('package_managers'), dict):
        for name, row in data['package_managers'].items():
            if isinstance(name, str) and isinstance(row, dict) and type(row.get('available')) is bool:
                pms_norm[name[:32]] = {
                    'available': row['available'],
                    'path': str(row['path'])[:256] if isinstance(row.get('path'), str) else None,
                }
    nics_norm = []
    if isinstance(data.get('network_interfaces'), list):
        for nic in data['network_interfaces'][:16]:
            if isinstance(nic, dict) and isinstance(nic.get('name'), str):
                nics_norm.append({
                    'name': nic['name'][:32],
                    'operstate': str(nic.get('operstate') or 'unknown')[:16],
                    'ipv4': [str(ip)[:64] for ip in (nic.get('ipv4') or ())[:4]],
                })
    return {
        'schema': LINUX_OS_PROBE_RESPONSE_SCHEMA,
        'observed_utc': obs_utc,
        'python_version': str(value.get('python_version') or '')[:32],
        'coverage': cov,
        'os': 'Linux',
        'architecture': arch_raw,
        'arch_canonical': arch_canon,
        'kernel': str(data.get('kernel') or 'unknown')[:128],
        'kernel_version': str(data.get('kernel_version') or '')[:160],
        'distro': str(data.get('distro') or 'Linux')[:128],
        'distro_id': str(data.get('distro_id') or 'unknown')[:64],
        'version_id': str(data.get('version_id') or 'unknown')[:64],
        'version_codename': str(data.get('version_codename') or '')[:64],
        'host_name': str(data.get('host_name') or 'unknown')[:128],
        'account': str(data.get('account') or 'unknown')[:128],
        'elevated': data['elevated'],
        'cpu_count': int(data['cpu_count']) if isinstance(data.get('cpu_count'), int) else None,
        'ram_bytes': int(data['ram_bytes']) if isinstance(data.get('ram_bytes'), int) else None,
        'package_managers': pms_norm,
        'network_interfaces': nics_norm,
    }


def probe_linux_guest_os(profile_or_transport, *, worker_identity=None, timeout=15, check=lambda: None):
    """Run strictly read-only, host-key-pinned POSIX Linux OS probe.

    NEVER runs on non-Linux Worker identities (fail-closed before SSH spawn).
    Explicitly labels evidence_source:
    - 'authenticated_worker_and_ssh_probe' when worker_identity is provided,
    - 'ssh_readonly_probe_no_worker' when probing SSH directly without an enrolled Worker.
    """
    if isinstance(worker_identity, dict):
        _, fam = classify_os_family(worker_identity.get('os'))
        if fam != 'linux':
            raise RecoveryRequired(
                f"Linux OS probe refused for non-Linux Worker (os={worker_identity.get('os')!r})"
            )
    transport = _extract_linux_transport(profile_or_transport)
    if transport is None:
        return {'supported': False, 'reason': 'No pinned Linux SSH transport available'}
    nonce = secrets.token_hex(16)
    query = {'schema': LINUX_OS_PROBE_QUERY_SCHEMA, 'nonce': nonce, 'echo': ECHO}
    raw_reply, meta = _run_pinned_linux_ssh_template(
        transport, LINUX_OS_PROBE_TEMPLATE, query, timeout=timeout, check=check,
    )
    parsed = validate_linux_os_probe(raw_reply, query)
    worker_auth = isinstance(worker_identity, dict) and bool(worker_identity.get('worker_id'))
    evidence_source = 'authenticated_worker_and_ssh_probe' if worker_auth else 'ssh_readonly_probe_no_worker'
    receipt_body = {
        'schema': 'rea.lab-linux-os-probe-receipt/1',
        'evidence_source': evidence_source,
        'worker_authenticated': worker_auth,
        'transport': meta['transport'],
        'host_key_sha256': meta['host_key_sha256'],
        'template_sha256': meta['template_sha256'],
        'stdout_sha256': meta['stdout_sha256'],
        'stderr_sha256': meta['stderr_sha256'],
        'observed_utc': parsed['observed_utc'],
        'received_utc': round(time.time(), 3),
        'elapsed_seconds': meta['elapsed_seconds'],
        'worker_id': worker_identity.get('worker_id') if isinstance(worker_identity, dict) else None,
        'machine_id': worker_identity.get('machine_id') if isinstance(worker_identity, dict) else None,
        'distro': parsed['distro'],
        'kernel': parsed['kernel'],
        'architecture': parsed['architecture'],
    }
    receipt_body['receipt_sha256'] = fingerprint(receipt_body)
    return {
        'supported': True,
        'evidence_source': evidence_source,
        'worker_authenticated': worker_auth,
        'probe': parsed,
        'receipt': receipt_body,
    }


def discover_linux_lab_tools(
    profile_or_transport,
    *,
    tool_ids=(),
    worker_identity=None,
    timeout=20,
    check=lambda: None,
):
    """Strictly read-only POSIX catalog discovery on a Linux guest. Never executes discovered binaries."""
    if worker_identity is not None:
        guest_os = build_guest_os_context(worker_identity)
        require_guest_os_adapter(guest_os, 'linux_posix_tools')
    transport = _extract_linux_transport(profile_or_transport)
    if transport is None:
        return dict(
            supported=False,
            discovery_mode='linux_posix_trusted_v1',
            evidence_source='unavailable',
            worker_authenticated=False,
            available=[], unavailable=[], blocked=[], tools=[],
            reason='No pinned Linux SSH transport available',
        )
    selected_ids = list(tool_ids) if tool_ids else list(ALL_LINUX_TOOL_IDS)
    selected = [LINUX_CATALOG_BY_ID[tid] for tid in selected_ids if tid in LINUX_CATALOG_BY_ID]
    nonce = secrets.token_hex(16)
    query = {
        'schema': LINUX_TOOLS_DISCOVER_QUERY_SCHEMA,
        'nonce': nonce,
        'echo': ECHO,
        'catalog': selected,
    }
    raw_reply, meta = _run_pinned_linux_ssh_template(
        transport, LINUX_TOOLS_DISCOVER_TEMPLATE, query, timeout=timeout, check=check,
    )
    expected_top = {'schema', 'nonce', 'echo', 'observed_utc', 'host_name', 'account', 'elevated', 'data'}
    if (not isinstance(raw_reply, dict) or set(raw_reply) != expected_top
            or raw_reply.get('schema') != LINUX_TOOLS_DISCOVER_RESPONSE_SCHEMA
            or raw_reply.get('nonce') != nonce or raw_reply.get('echo') != ECHO
            or not isinstance(raw_reply.get('data'), dict)):
        raise InvalidObservation('Linux tool discovery response schema/nonce mismatch')
    tools = _sanitize_discovered_linux_tools(raw_reply['data'].get('tools', []))
    worker_auth = isinstance(worker_identity, dict) and bool(worker_identity.get('worker_id'))
    return dict(
        supported=True,
        discovery_mode='linux_posix_trusted_v1',
        evidence_source='authenticated_worker_and_ssh_probe' if worker_auth else 'ssh_readonly_probe_no_worker',
        worker_authenticated=worker_auth,
        host_name=str(raw_reply.get('host_name') or 'unknown'),
        account=str(raw_reply.get('account') or 'unknown'),
        elevated=bool(raw_reply.get('elevated')),
        observed_utc=str(raw_reply.get('observed_utc') or ''),
        template_sha256=meta['template_sha256'],
        host_key_sha256=meta['host_key_sha256'],
        tools=tools,
        available=[t['id'] for t in tools if t.get('state') == 'available'],
        unavailable=[t['id'] for t in tools if t.get('state') == 'unavailable'],
        blocked=[t['id'] for t in tools if t.get('state') == 'blocked'],
    )


def parse_passive_qga_inventory(qga_osinfo, qga_interfaces=None, *, vm_meta=None, observed_utc=None):
    """Normalize passive Proxmox QEMU Guest Agent (QGA) read-only inventory with honest untrusted labels.

    CRITICAL: QGA is NEVER an authenticated AnkaRe Worker. Always sets trusted=False,
    worker_authenticated=False, execution_allowed=False.
    """
    info = qga_osinfo if isinstance(qga_osinfo, dict) else {}
    if isinstance(info.get('result'), dict):
        info = info['result']
    ifaces = qga_interfaces if isinstance(qga_interfaces, list) else (
        qga_interfaces.get('result', []) if isinstance(qga_interfaces, dict) else []
    )
    active_ipv4 = []
    for row in ifaces:
        if not isinstance(row, dict) or row.get('name') == 'lo':
            continue
        for addr in row.get('ip-addresses') or ():
            if isinstance(addr, dict) and addr.get('ip-address-type') == 'ipv4':
                ip = str(addr.get('ip-address') or '')
                if ip and not ip.startswith('127.'):
                    active_ipv4.append({'interface': str(row.get('name', '')), 'ip': ip})
    kernel = str(info.get('kernel-release') or 'unknown')
    pretty = str(info.get('pretty-name') or info.get('name') or 'Linux')
    arch_raw, arch_canon = normalize_architecture(info.get('machine') or 'unknown')
    return {
        'schema': 'rea.lab-passive-qga-inventory/1',
        'evidence_source': 'proxmox_qga_passive_readonly',
        'trusted': False,
        'worker_authenticated': False,
        'execution_allowed': False,
        'must_block_execution': True,
        'observed_utc': observed_utc or datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z'),
        'vm': copy.deepcopy(vm_meta) if isinstance(vm_meta, dict) else None,
        'os_observation': {
            'os': 'Linux' if 'linux' in str(info.get('id', '')).lower() or 'ubuntu' in pretty.lower() or kernel != 'unknown' else 'unknown',
            'pretty_name': pretty,
            'distro_id': str(info.get('id') or 'unknown'),
            'version_id': str(info.get('version-id') or info.get('version') or 'unknown'),
            'kernel_release': kernel,
            'architecture': arch_raw,
            'arch_canonical': arch_canon,
        },
        'active_non_loopback_ipv4': active_ipv4,
        'network_isolated_hint': len(active_ipv4) == 0,
        'warning': (
            'Pasif Proxmox QGA salt-okunur envanteri: Kimliği doğrulanmış AnkaRe Worker DEĞİLDİR; '
            'yürütme kapalıdır (fail-closed).'
        ),
    }


def validate_linux_static_action(action):
    """Strict schema & argument validation for bounded Linux static analysis operations."""
    if not isinstance(action, dict):
        raise ValueError('Linux static action must be an object')
    op = action.get('operation')
    if op not in LINUX_STATIC_OPERATIONS:
        raise ValueError('Unknown or disallowed Linux static operation: ' + str(op))
    params = {k: v for k, v in action.items() if k != 'operation'}
    validate(params, LINUX_STATIC_PARAM_SCHEMAS[op])
    if op == 'linux_static_yara':
        validate_posix_literal_path(params['rules_path'])


def _resolve_local_posix_tool(tool_id, *, pinned_sha256=None, catalog_override=None):
    """Resolve and verify a trusted local POSIX binary on the Linux Worker host before spawn."""
    spec = (catalog_override or LINUX_CATALOG_BY_ID).get(tool_id)
    if spec is None or not spec.get('runnable_static'):
        raise PermissionError(f'Linux tool {tool_id!r} is not integrated for bounded static analysis')
    allowed_names = tuple(spec.get('exe_names') or ())
    for cand in spec.get('paths') or ():
        p = Path(cand)
        if not p.exists():
            continue
        resolved = str(p.resolve(strict=True))
        st = os.stat(resolved)
        if not stat.S_ISREG(st.st_mode) or not os.access(resolved, os.X_OK):
            continue
        if st.st_mode & 0o002:
            raise PermissionError(f'Refusing world-writable Linux tool binary: {resolved}')
        if not is_trusted_posix_tool_path(resolved):
            raise PermissionError(f'Refusing untrusted POSIX root for {tool_id}: {resolved}')
        if allowed_names and p.name not in allowed_names and Path(resolved).name not in allowed_names:
            raise PermissionError(f'Binary name mismatch for {tool_id}: {resolved}')
        actual_sha = hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
        if pinned_sha256 is not None and actual_sha != pinned_sha256:
            raise PermissionError(
                f'Linux tool SHA-256 mismatch for {tool_id} ({resolved}): '
                f'expected {pinned_sha256}, got {actual_sha}'
            )
        return resolved, actual_sha
    raise FileNotFoundError(f'Linux static tool {tool_id!r} is not installed under trusted POSIX roots')


def _run_bounded_posix_static(argv, *, timeout_seconds=15, max_stdout=MAX_LINUX_STDOUT_BYTES,
                              max_stderr=MAX_LINUX_STDERR_BYTES, check=lambda: None):
    """Execute a read-only POSIX static tool with strict wall timeout, output cap, and process-group kill."""
    if not isinstance(argv, list) or not argv:
        raise ValueError('Non-empty argv list required')
    t_sec = max(1, min(30, int(timeout_seconds)))
    started_utc = datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='rea-linux-static-') as work:
        env = {
            'PATH': '/usr/local/bin:/usr/bin:/bin',
            'LC_ALL': 'C',
            'LANG': 'C',
            'HOME': work,
            'TMPDIR': work,
        }
        proc = subprocess.Popen(
            argv,
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        timed_out = False
        try:
            deadline = t0 + t_sec
            while proc.poll() is None:
                check()
                if time.monotonic() >= deadline:
                    timed_out = True
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    break
                time.sleep(0.02)
            out_raw, err_raw = proc.communicate(timeout=3)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
            raise
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    ended_utc = datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
    out_sha = hashlib.sha256(out_raw).hexdigest()
    err_sha = hashlib.sha256(err_raw).hexdigest()
    out_trunc = len(out_raw) > max_stdout
    err_trunc = len(err_raw) > max_stderr
    return {
        'executable': argv[0],
        'exit_code': None if timed_out else int(proc.returncode),
        'timed_out': timed_out,
        'started_utc': started_utc,
        'ended_utc': ended_utc,
        'elapsed_ms': elapsed_ms,
        'stdout': out_raw[:max_stdout].decode('utf-8', 'replace'),
        'stdout_bytes': len(out_raw),
        'stdout_truncated': out_trunc,
        'stdout_sha256': out_sha,
        'stderr': err_raw[:max_stderr].decode('utf-8', 'replace'),
        'stderr_bytes': len(err_raw),
        'stderr_truncated': err_trunc,
        'stderr_sha256': err_sha,
    }


def _execute_linux_static_on_worker(ctx, operation, params, *, pinned_tool_hashes=None):
    """Worker-side handler executing one allowlisted read-only Linux static tool on ctx.path."""
    from rea_analysis import digest_file
    if get_platform().name != 'linux-posix':
        raise PermissionError('Linux POSIX static adapter refused on non-Linux platform')
    action = dict(operation=operation, **(params or {}))
    validate_linux_static_action(action)
    target = Path(ctx.path).resolve(strict=True)
    if not target.is_file():
        raise PermissionError('Approved static analysis target must be a regular file')
    target_sha_before = digest_file(target, ctx.check)
    if target_sha_before != ctx.master.digest:
        raise RecoveryRequired('Target SHA-256 mismatch before Linux static analysis')

    pinned = pinned_tool_hashes or {}
    timeout_s = int(params.get('timeout_seconds', 15))
    if operation == 'linux_static_file':
        tool_id = 'file'
        exe, exe_sha = _resolve_local_posix_tool(tool_id, pinned_sha256=pinned.get(tool_id))
        argv = [exe, '-b', '--', str(target)]
    elif operation == 'linux_static_readelf':
        tool_id = 'readelf'
        exe, exe_sha = _resolve_local_posix_tool(tool_id, pinned_sha256=pinned.get(tool_id))
        flag_map = {'headers': '-h', 'sections': '-S', 'symbols': '-s', 'dynamic': '-d'}
        argv = [exe, '-W', flag_map[params['section']], '--', str(target)]
    elif operation == 'linux_static_objdump':
        tool_id = 'objdump'
        exe, exe_sha = _resolve_local_posix_tool(tool_id, pinned_sha256=pinned.get(tool_id))
        if params['mode'] == 'headers':
            argv = [exe, '-f', '-h', '--', str(target)]
        else:
            argv = [exe, '-d', '--no-show-raw-insn', '--', str(target)]
    elif operation == 'linux_static_strings':
        tool_id = 'strings'
        exe, exe_sha = _resolve_local_posix_tool(tool_id, pinned_sha256=pinned.get(tool_id))
        argv = [exe, '-n', str(int(params['min_length'])), '-t', 'x', '--', str(target)]
    elif operation == 'linux_static_r2_info':
        # Prefer rabin2, fall back to rz-bin if installed.
        try:
            tool_id = 'rabin2'
            exe, exe_sha = _resolve_local_posix_tool(tool_id, pinned_sha256=pinned.get(tool_id))
        except FileNotFoundError:
            tool_id = 'rz_bin'
            exe, exe_sha = _resolve_local_posix_tool(tool_id, pinned_sha256=pinned.get(tool_id))
        flag_map = {'info': '-I', 'sections': '-S', 'imports': '-i', 'strings': '-z'}
        argv = [exe, flag_map[params['mode']], str(target)]
    elif operation == 'linux_static_yara':
        tool_id = 'yara'
        exe, exe_sha = _resolve_local_posix_tool(tool_id, pinned_sha256=pinned.get(tool_id))
        rules_p = Path(validate_posix_literal_path(params['rules_path'])).resolve(strict=True)
        if not rules_p.is_file() or rules_p.stat().st_size > 1024 * 1024:
            raise PermissionError('YARA rules file missing or exceeds 1 MiB budget')
        actual_rules_sha = hashlib.sha256(rules_p.read_bytes()).hexdigest()
        if actual_rules_sha != params['rules_sha256']:
            raise PermissionError('YARA rules file SHA-256 mismatch')
        argv = [exe, '-s', str(rules_p), str(target)]
    else:
        raise PermissionError('Unsupported Linux static operation: ' + str(operation))

    run_res = _run_bounded_posix_static(argv, timeout_seconds=timeout_s, check=ctx.check)
    if operation in ('linux_static_objdump', 'linux_static_strings'):
        max_lines = int(params.get('max_lines', 200))
        lines = run_res['stdout'].splitlines()
        if len(lines) > max_lines:
            run_res['stdout'] = '\n'.join(lines[:max_lines])
            run_res['stdout_truncated'] = True

    target_sha_after = digest_file(target, ctx.check)
    if target_sha_after != target_sha_before:
        raise RecoveryRequired('Target SHA-256 mutated during Linux static analysis')

    payload = {
        'schema': 'rea.linux-static-observation/1',
        'engine': 'linux-posix-static',
        'execution_host': 'authenticated-linux-lab-worker',
        'operation': operation,
        'version': LINUX_STATIC_VERSION,
        'tool_id': tool_id,
        'executable': exe,
        'executable_sha256': exe_sha,
        'target_executed': False,
        'result': run_res,
        'provenance': {
            'target_sha256': target_sha_before,
            'target_unchanged': True,
            'operation_identity': copy.deepcopy(getattr(ctx, 'operation_identity', {})),
            'tool_id': tool_id,
            'executable_path': exe,
            'executable_sha256': exe_sha,
            'os_family': 'linux',
        },
    }
    ev_ref = ctx.publish('static_provider_observation', payload)
    return dict(payload, evidence_ref=ev_ref)


def register_linux_static_operations(registry, *, pinned_tool_hashes=None):
    """Register bounded read-only Linux static analysis operations on a Linux LabService registry."""
    def discover(master, invocation):
        if get_platform().name != 'linux-posix':
            return dict(ready=False, reason='Non-Linux host')
        return dict(
            ready=master.path.is_file() and master.path.stat().st_size <= 64 * 1024 ** 2,
            os_family='linux',
            scope='bounded read-only POSIX static analysis; target never executed',
        )

    for op_name in LINUX_STATIC_OPERATIONS:
        full = 'analysis.' + op_name
        if full in registry.operations:
            continue
        registry.register(Operation(
            full,
            LINUX_STATIC_VERSION,
            LINUX_STATIC_PARAM_SCHEMAS[op_name],
            lambda ctx, params, _op=op_name: _execute_linux_static_on_worker(
                ctx, _op, params, pinned_tool_hashes=pinned_tool_hashes
            ),
            privilege='user',
            effect='read',
            resource='linux-static-tools',
            max_attempts=1,
            discover=discover,
            verification='Authenticated Linux Worker, trusted POSIX binary + SHA-256 pin, target SHA-256 before/after, bounded timeout/output',
            rollback='read-only static inspection; target never executed or modified',
        ))
    return registry
