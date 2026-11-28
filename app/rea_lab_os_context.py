"""Authoritative OS-FIRST guest context, Windows 10/11/Server version identity, and runtime gating.

Standing architectural invariants:
- Guest OS + exact version/build/edition/architecture is established FIRST strictly from
  authenticated Worker capabilities and/or pinned read-only guest probes — NEVER from
  local Kubuntu host, Proxmox Linux host, or untrusted Proxmox QEMU/guest-agent hints.
- Windows 10 vs Windows 11 vs Windows Server are distinguished authoritatively using
  Win32 ProductType (1=Workstation, 2=DomainController, 3=Server) + NT version + numeric
  build (>= 22000 for Windows 11 on NT 10.0), NOT simplistic caption substring heuristics.
- Unknown builds never fabricate Windows 10/11; unsupported or drifted guest OS fails
  closed BEFORE any remote operation channel or tool adapter executes.
"""
import copy
from datetime import datetime
import hashlib
import os
from pathlib import Path
import platform
import re
import secrets
import sys
import tempfile
import time

from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_lab_ssh import (
    ECHO,
    AccessBlocked,
    InvalidObservation,
    SSHObserver,
    bounded_process,
    decode_output,
    encode_fixed_template,
)
from rea_operations import canonical, fingerprint
from rea_task_store import RecoveryRequired

GUEST_OS_CONTEXT_SCHEMA = 'rea.lab-guest-os-context/2'
LEGACY_GUEST_OS_CONTEXT_SCHEMA = 'rea.lab-guest-os-context/1'
OS_PROBE_QUERY_SCHEMA = 'rea.lab-os-probe-query/1'
OS_PROBE_RESPONSE_SCHEMA = 'rea.lab-os-probe/1'
OS_PROBE_TEMPLATE = Path(__file__).parent / 'lab_templates/windows_os_probe_v1.ps1'

_SAFE_TEXT_RE = re.compile(r'^[^\x00-\x1f\x7f]{0,160}$')


def _clean_text(value, *, max_len=128):
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > max_len or any(ord(c) < 32 or ord(c) == 127 for c in text):
        return None
    return text


def _parse_int(value, *, low=0, high=10_000_000):
    if type(value) is bool or value is None:
        return None
    if isinstance(value, int):
        return value if low <= value <= high else None
    if isinstance(value, str) and value.strip().isdigit():
        num = int(value.strip())
        return num if low <= num <= high else None
    return None


def normalize_architecture(raw):
    """Map raw OS architecture strings to canonical buckets while rejecting garbage."""
    text = _clean_text(raw, max_len=64)
    if not text:
        return 'unknown', 'unknown'
    low = text.lower()
    if low in ('arm64', 'aarch64') or 'aarch64' in low or ('arm' in low and '64' in low):
        return text, 'arm64'
    if low.startswith('arm') or ' arm' in low or 'arm ' in low or low.endswith('arm'):
        return text, 'arm'
    if any(tok in low for tok in ('riscv', 'mips', 'ppc', 'powerpc', 'sparc', 's390', 'loongarch')):
        return text, 'unsupported'
    if (low in ('amd64', 'x86_64', 'x64', '64-bit', '64-bit operating system', 'em64t')
            or ('64-bit' in low and any(k in low for k in ('x64', 'amd64', 'x86', 'intel')))):
        return text, 'x64'
    if (low in ('x86', 'i386', 'i486', 'i586', 'i686', '32-bit', '32-bit operating system', 'ia32')
            or ('32-bit' in low and any(k in low for k in ('x86', 'i386', 'i686', 'ia32', 'intel')))):
        return text, 'x86'
    return text, 'unsupported'


def classify_os_family(raw_os):
    """Strictly classify OS family without substring bugs (e.g. 'win' in 'darwin')."""
    text = _clean_text(raw_os, max_len=64)
    if not text:
        return 'unknown', 'unknown'
    low = text.lower()
    if low == 'darwin' or low.startswith('darwin') or low.startswith('mac') or low in ('osx', 'os x'):
        return text, 'macos'
    if low == 'linux' or low.startswith('linux'):
        return text, 'linux'
    if low == 'windows' or low.startswith('windows') or low in ('win32', 'win64', 'mswin'):
        return text, 'windows'
    return text, 'unsupported'


def classify_windows_version(
    *,
    version=None,
    build=None,
    ubr=None,
    product_type=None,
    caption=None,
    edition_id=None,
    display_version=None,
    release_id=None,
    product_name=None,
):
    """Authoritatively distinguish Windows 10, Windows 11, and Windows Server without unsafe guesses.

    Rules:
    - ProductType (Win32_OperatingSystem): 1=Workstation, 2=DomainController, 3=Server.
    - Windows Server is separated via ProductType in (2, 3), or (when ProductType absent)
      explicit Server caption/edition_id.
    - Windows 11 shares NT version 10.0 with Windows 10 (and sometimes legacy ProductName
      'Windows 10 ...'); numeric build >= 22000 authoritatively identifies Windows 11 on
      Workstation NT 10.0, while 10240 <= build < 22000 identifies Windows 10.
    - Missing or unrecognized build returns 'Windows (build unknown)' rather than guessing.
    """
    ver_str = _clean_text(version, max_len=64)
    cap_str = _clean_text(caption, max_len=160)
    ed_str = _clean_text(edition_id, max_len=64)
    disp_str = _clean_text(display_version, max_len=32) or _clean_text(release_id, max_len=32)
    pname_str = _clean_text(product_name, max_len=160)

    build_num = _parse_int(build, low=1, high=1_000_000)
    major = None
    minor = None
    if ver_str:
        m = re.match(r'^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?$', ver_str)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            if build_num is None and m.group(3):
                build_num = _parse_int(m.group(3), low=1, high=1_000_000)
    ubr_num = _parse_int(ubr, low=0, high=1_000_000)
    pt_num = _parse_int(product_type, low=1, high=3)

    cap_low = (cap_str or '').lower()
    ed_low = (ed_str or '').lower()
    pname_low = (pname_str or '').lower()

    is_server = False
    conflict = False
    if pt_num in (2, 3):
        is_server = True
    elif pt_num == 1:
        is_server = False
        if 'server' in cap_low or ed_low.startswith('server'):
            conflict = True
    else:
        if 'server' in cap_low or ed_low.startswith('server') or 'server' in pname_low:
            is_server = True

    if conflict:
        product_family = 'Windows (conflicting ProductType/Caption)'
    elif is_server:
        if build_num is None:
            product_family = 'Windows Server (build unknown)'
        elif build_num >= 26100:
            product_family = 'Windows Server 2025'
        elif build_num >= 20348:
            product_family = 'Windows Server 2022'
        elif build_num >= 17763:
            product_family = 'Windows Server 2019'
        elif build_num >= 14393:
            product_family = 'Windows Server 2016'
        else:
            product_family = f'Windows Server (build {build_num})'
    else:
        if build_num is None:
            product_family = 'Windows (build unknown)'
        elif (major is None or major == 10) and build_num >= 22000:
            product_family = 'Windows 11'
        elif (major is None or major == 10) and 10240 <= build_num < 22000:
            product_family = 'Windows 10'
        elif major == 6 and minor == 3:
            product_family = 'Windows 8.1'
        elif major == 6 and minor == 2:
            product_family = 'Windows 8'
        elif major == 6 and minor == 1:
            product_family = 'Windows 7'
        else:
            product_family = f'Windows (NT {major}.{minor} build {build_num})' if major is not None else f'Windows (build {build_num})'

    # Edition extraction
    edition = 'unknown'
    if ed_str:
        edition = ed_str
    elif cap_str:
        # Strip leading "Microsoft Windows [Server] [10|11|2019|2022|2025]" prefix cleanly.
        cleaned = re.sub(
            r'^(?:Microsoft\s+)?Windows(?:\s+Server)?(?:\s+(?:10|11|2016|2019|2022|2025|8\.1|8|7))?\s*',
            '',
            cap_str,
            flags=re.IGNORECASE,
        ).strip()
        if cleaned:
            edition = cleaned

    full_build = None
    if build_num is not None:
        full_build = f'{build_num}.{ubr_num}' if ubr_num is not None else str(build_num)
    if ver_str and build_num is not None and ver_str.count('.') < 2:
        version_display = f'{ver_str}.{full_build}'
    elif ver_str and ubr_num is not None and ver_str.count('.') == 2:
        version_display = f'{ver_str}.{ubr_num}'
    elif ver_str:
        version_display = ver_str
    elif full_build:
        version_display = f'build {full_build}'
    else:
        version_display = 'unknown'

    return {
        'product_family': product_family,
        'edition': edition,
        'version': ver_str or 'unknown',
        'build': build_num,
        'ubr': ubr_num,
        'full_build': full_build or 'unknown',
        'version_display': version_display,
        'display_version': disp_str or '',
        'product_type': pt_num,
        'is_server': is_server,
        'caption': cap_str or '',
        'classification_conflict': conflict,
    }


def collect_local_os_details():
    """Read-only, zero-subprocess OS metadata collector for LabService.identity['inventory']."""
    system = platform.system() or 'unknown'
    arch = platform.machine() or 'unknown'
    details = {
        'os': system,
        'architecture': arch,
        'kernel': platform.release() or 'unknown',
    }
    if system == 'Windows':
        try:
            ver = sys.getwindowsversion()
            details['version'] = f'{ver.major}.{ver.minor}.{ver.build}'
            details['build'] = int(ver.build)
            if hasattr(ver, 'product_type') and ver.product_type in (1, 2, 3):
                details['product_type'] = int(ver.product_type)
        except Exception:
            pass
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows NT\CurrentVersion') as key:
                for reg_name, field in (
                    ('EditionID', 'edition_id'),
                    ('DisplayVersion', 'display_version'),
                    ('ReleaseId', 'release_id'),
                    ('ProductName', 'product_name'),
                    ('UBR', 'ubr'),
                ):
                    try:
                        val, _ = winreg.QueryValueEx(key, reg_name)
                        if field == 'ubr' and isinstance(val, int):
                            details[field] = val
                        elif isinstance(val, str) and val.strip():
                            details[field] = val.strip()[:128]
                    except OSError:
                        pass
        except Exception:
            pass
    elif system == 'Linux':
        os_rel = Path('/etc/os-release')
        if os_rel.is_file():
            try:
                parsed = {}
                for line in os_rel.read_text(encoding='utf-8', errors='replace').splitlines()[:64]:
                    if '=' not in line or line.lstrip().startswith('#'):
                        continue
                    k, v = line.split('=', 1)
                    parsed[k.strip()] = v.strip().strip('"').strip("'")[:128]
                if parsed.get('PRETTY_NAME'):
                    details['distro'] = parsed['PRETTY_NAME']
                elif parsed.get('NAME'):
                    details['distro'] = parsed['NAME']
                if parsed.get('ID'):
                    details['distro_id'] = parsed['ID']
                if parsed.get('VERSION_ID'):
                    details['version'] = parsed['VERSION_ID']
            except OSError:
                pass
    elif system == 'Darwin':
        try:
            mac_ver = platform.mac_ver()[0]
            if mac_ver:
                details['version'] = mac_ver
        except Exception:
            pass
    return details


def normalize_worker_os_details(raw):
    """Sanitize optional os_details advertised in Worker capabilities['inventory']."""
    if not isinstance(raw, dict):
        return None
    allowed_str = (
        'os', 'architecture', 'kernel', 'version', 'caption', 'edition', 'edition_id',
        'display_version', 'release_id', 'product_name', 'distro', 'distro_id',
    )
    out = {}
    for k in allowed_str:
        val = _clean_text(raw.get(k), max_len=160)
        if val is not None:
            out[k] = val
    for k, low, high in (('build', 1, 1_000_000), ('ubr', 0, 1_000_000), ('product_type', 1, 3)):
        num = _parse_int(raw.get(k), low=low, high=high)
        if num is not None:
            out[k] = num
    return out or None


def os_probe_template_source():
    return OS_PROBE_TEMPLATE.read_text(encoding='utf-8')


def os_probe_template_sha256():
    return hashlib.sha256(os_probe_template_source().encode('utf-8')).hexdigest()


def validate_windows_os_probe(value, query):
    """Validate structured response from windows_os_probe_v1.ps1."""
    expected_top = {
        'schema', 'nonce', 'echo', 'observed_utc',
        'powershell_version', 'powershell_edition', 'data', 'coverage',
    }
    if (not isinstance(value, dict) or set(value) != expected_top
            or value.get('schema') != OS_PROBE_RESPONSE_SCHEMA
            or value.get('nonce') != query['nonce']
            or value.get('echo') != query['echo']):
        raise InvalidObservation('OS probe schema/nonce/echo mismatch')
    for k in ('powershell_version', 'powershell_edition', 'observed_utc'):
        if not _clean_text(value.get(k), max_len=64):
            raise InvalidObservation(f'Invalid OS probe metadata field: {k}')
    try:
        dt = datetime.fromisoformat(value['observed_utc'].replace('Z', '+00:00'))
        if dt.tzinfo is None:
            raise ValueError('naive timestamp')
    except ValueError:
        raise InvalidObservation('Invalid OS probe timestamp') from None
    cov = value.get('coverage')
    if (not isinstance(cov, dict) or set(cov) != {'complete', 'truncated', 'errors'}
            or type(cov['complete']) is not bool or type(cov['truncated']) is not bool
            or not isinstance(cov['errors'], list) or len(cov['errors']) > 32
            or any(not isinstance(e, str) or len(e) > 512 for e in cov['errors'])):
        raise InvalidObservation('Invalid OS probe coverage')
    data = value.get('data')
    if not isinstance(data, dict) or data.get('os') != 'Windows':
        raise InvalidObservation('OS probe data is missing Windows identity')
    if type(data.get('elevated')) is not bool:
        raise InvalidObservation('OS probe elevated flag must be boolean')
    pms_raw = data.get('package_managers')
    pms_norm = {}
    if isinstance(pms_raw, dict):
        for name in ('choco', 'winget', 'scoop'):
            row = pms_raw.get(name)
            if isinstance(row, dict) and type(row.get('available')) is bool:
                path_val = _clean_text(row.get('path'), max_len=512) if row.get('path') is not None else None
                pms_norm[name] = {'available': row['available'], 'path': path_val}
    classified = classify_windows_version(
        version=data.get('version'),
        build=data.get('build'),
        ubr=data.get('ubr'),
        product_type=data.get('product_type'),
        caption=data.get('caption'),
        edition_id=data.get('edition_id'),
        display_version=data.get('display_version'),
        release_id=data.get('release_id'),
        product_name=data.get('product_name'),
    )
    arch_raw, arch_canon = normalize_architecture(data.get('architecture') or data.get('os_architecture'))
    return {
        'schema': OS_PROBE_RESPONSE_SCHEMA,
        'observed_utc': value['observed_utc'],
        'powershell_version': value['powershell_version'],
        'powershell_edition': value['powershell_edition'],
        'coverage': cov,
        'os': 'Windows',
        'architecture': arch_raw,
        'arch_canonical': arch_canon,
        'host_name': _clean_text(data.get('host_name'), max_len=128) or 'unknown',
        'account': _clean_text(data.get('account'), max_len=128) or 'unknown',
        'elevated': data['elevated'],
        'cpu_count': _parse_int(data.get('cpu_count'), low=0, high=4096),
        'ram_bytes': _parse_int(data.get('ram_bytes'), low=0, high=2**60),
        'package_managers': pms_norm,
        'classification': classified,
    }


def probe_windows_guest_os(profile_or_registry, *, worker_identity=None, timeout=15, check=lambda: None):
    """Run strictly read-only, pinned-SSH Windows OS edition/version/build probe with evidence receipt.

    NEVER runs on non-Windows Worker identities (fail-closed before SSH spawn).
    """
    if isinstance(worker_identity, dict):
        _, fam = classify_os_family(worker_identity.get('os'))
        if fam != 'windows':
            raise RecoveryRequired(
                f"Windows OS probe refused for non-Windows Worker (os={worker_identity.get('os')!r})"
            )
    if isinstance(profile_or_registry, (str, Path)):
        prof = load_json(profile_or_registry, private=True)
    elif isinstance(profile_or_registry, dict):
        prof = profile_or_registry
    else:
        raise ValueError('Expected LAB enrollment path, client dict, or registry dict')

    if prof.get('schema') == 'rea.lab-profile/1':
        registry = prof
    elif 'registry_profile' in prof:
        registry = load_json(prof['registry_profile'], private=True)
    else:
        return {
            'supported': False,
            'reason': 'LAB enrollment does not use a pinned SSH registry profile',
        }

    observer = SSHObserver(registry)
    t = registry['transport']
    keytype, key = observer._pin(check)
    if keytype not in ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
        raise AccessBlocked('Unsupported enrolled host key algorithm')
    source = os_probe_template_source()
    tpl_sha = hashlib.sha256(source.encode('utf-8')).hexdigest()
    encoded = encode_fixed_template(source)
    nonce = secrets.token_hex(16)
    query = {'schema': OS_PROBE_QUERY_SCHEMA, 'nonce': nonce, 'echo': ECHO}
    raw_input = canonical(query).encode('utf-8')
    algorithm = 'rsa-sha2-512,rsa-sha2-256' if keytype == 'ssh-rsa' else keytype
    with tempfile.TemporaryDirectory(prefix='rea-os-probe-ssh-') as directory:
        known = Path(directory) / 'known_hosts'
        fd = get_platform().storage.open_file(known, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, 'w') as stream:
            stream.write('rea-os-probe-pin ' + keytype + ' ' + key + '\n')
        command = ['ssh'] + (['-F', '/dev/null'] if t['mode'] == 'endpoint' else []) + [
            '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UserKnownHostsFile=' + str(known), '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'HostKeyAlias=rea-os-probe-pin', '-o', 'CheckHostIP=no',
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
        rc, out, err = bounded_process(command, raw_input, 131072, 65536, timeout, check)
    if rc != 0:
        reason = (
            'authentication denied' if b'Permission denied' in err
            else 'host-key verification failed' if b'Host key verification failed' in err
            else 'Windows OS probe failed'
        )
        raise AccessBlocked(f'{reason} (exit {rc})')
    parsed = validate_windows_os_probe(decode_output(out), query)
    receipt_body = {
        'schema': 'rea.lab-os-probe-receipt/1',
        'transport': 'pinned_ssh_fixed_readonly_template',
        'host_key_sha256': t['host_key_sha256'],
        'template_sha256': tpl_sha,
        'stdout_sha256': hashlib.sha256(out).hexdigest(),
        'stderr_sha256': hashlib.sha256(err).hexdigest(),
        'observed_utc': parsed['observed_utc'],
        'received_utc': round(time.time(), 3),
        'elapsed_seconds': round(time.monotonic() - start, 4),
        'worker_id': worker_identity.get('worker_id') if isinstance(worker_identity, dict) else None,
        'machine_id': worker_identity.get('machine_id') if isinstance(worker_identity, dict) else None,
        'classification': parsed['classification'],
        'architecture': parsed['architecture'],
    }
    receipt_body['receipt_sha256'] = fingerprint(receipt_body)
    return {
        'supported': True,
        'probe': parsed,
        'receipt': receipt_body,
    }


def build_guest_os_context(
    worker_identity,
    *,
    os_probe=None,
    lab_tools_report=None,
    x64dbg_gui_report=None,
    hypervisor_hint=None,
):
    """Build the authoritative OS-first execution context for the selected LAB guest.

    Architectural rule:
    - Guest OS + environment is established FIRST from authenticated Worker capabilities
      and optional verified read-only guest probe (NEVER from local Kubuntu host, Proxmox
      Linux host, or untrusted Proxmox QEMU/guest-agent hints).
    - Drives ALL downstream capability boundaries: workflow/toolchain, shell syntax,
      filesystem path rules, process/service APIs, debugger adapters, discovery adapter,
      installer policy, evidence/cleanup/recovery, and UI status.
    - Unsupported or unverified guest OS fails closed (must_block_execution=True) with
      zero silent Windows assumptions.
    """
    worker = worker_identity if isinstance(worker_identity, dict) else {}
    report = lab_tools_report if isinstance(lab_tools_report, dict) else {}
    probe_wrap = os_probe if isinstance(os_probe, dict) and os_probe.get('supported') is True else None
    probe_data = probe_wrap.get('probe') if probe_wrap and isinstance(probe_wrap.get('probe'), dict) else None
    probe_receipt = probe_wrap.get('receipt') if probe_wrap and isinstance(probe_wrap.get('receipt'), dict) else None

    os_str, os_family = classify_os_family(worker.get('os'))
    arch_str, arch_canon = normalize_architecture(worker.get('architecture'))

    # Cross-check: never accept a probe that disagrees with the authenticated Worker OS.
    if probe_data is not None:
        _, probe_family = classify_os_family(probe_data.get('os'))
        if probe_family != os_family:
            raise RecoveryRequired(
                f"Guest OS probe ({probe_data.get('os')}) conflicts with authenticated Worker OS ({os_str})"
            )

    w_details = worker.get('os_details') if isinstance(worker.get('os_details'), dict) else {}
    trusted = bool(worker) and os_family in ('windows', 'linux', 'macos') and arch_canon not in ('unknown', 'unsupported')

    product_family = os_str
    edition = 'unknown'
    version_str = 'unknown'
    build_num = None
    ubr_num = None
    display_version = ''
    product_type = None
    kernel = _clean_text(w_details.get('kernel') or worker.get('kernel'), max_len=128) or 'unknown'
    package_managers = {}
    host_name = _clean_text(report.get('host_name'), max_len=128) or 'unknown'
    account = _clean_text(report.get('account'), max_len=128) or 'unknown'
    elevated = report.get('elevated') if isinstance(report.get('elevated'), bool) else None
    ps_version = _clean_text(report.get('powershell_version'), max_len=64) or ''
    identity_source = 'authenticated_worker' if worker else 'unverified'
    os_detail_source = 'worker_capabilities_only' if worker else 'unverified'

    if os_family == 'windows' and trusted:
        if probe_data is not None:
            cls = probe_data['classification']
            identity_source = 'authenticated_worker_and_ssh_probe'
            os_detail_source = 'pinned_ssh_readonly_probe'
            product_family = cls['product_family']
            edition = cls['edition']
            version_str = cls['version_display']
            build_num = cls['build']
            ubr_num = cls['ubr']
            display_version = cls['display_version']
            product_type = cls['product_type']
            if probe_data.get('host_name') and probe_data['host_name'] != 'unknown':
                host_name = probe_data['host_name']
            if probe_data.get('account') and probe_data['account'] != 'unknown':
                account = probe_data['account']
            if isinstance(probe_data.get('elevated'), bool):
                elevated = probe_data['elevated']
            if probe_data.get('powershell_version'):
                ps_version = probe_data['powershell_version']
            if isinstance(probe_data.get('package_managers'), dict):
                package_managers = copy.deepcopy(probe_data['package_managers'])
            if kernel == 'unknown' and cls['version'] != 'unknown':
                kernel = 'NT ' + cls['version']
        elif any(k in w_details or k in worker for k in ('version', 'build', 'caption', 'edition', 'edition_id', 'product_type')):
            cls = classify_windows_version(
                version=w_details.get('version') or worker.get('version'),
                build=w_details.get('build') if 'build' in w_details else worker.get('build'),
                ubr=w_details.get('ubr') if 'ubr' in w_details else worker.get('ubr'),
                product_type=w_details.get('product_type') if 'product_type' in w_details else worker.get('product_type'),
                caption=w_details.get('caption') or worker.get('caption'),
                edition_id=w_details.get('edition_id') or w_details.get('edition') or worker.get('edition'),
                display_version=w_details.get('display_version') or worker.get('display_version'),
                release_id=w_details.get('release_id'),
                product_name=w_details.get('product_name'),
            )
            os_detail_source = 'worker_capabilities_os_details'
            product_family = cls['product_family']
            edition = cls['edition']
            version_str = cls['version_display']
            build_num = cls['build']
            ubr_num = cls['ubr']
            display_version = cls['display_version']
            product_type = cls['product_type']
            if kernel == 'unknown' and cls['version'] != 'unknown':
                kernel = 'NT ' + cls['version']
        else:
            product_family = 'Windows (build unknown)'
            edition = 'unknown'
            version_str = 'unknown'
    elif os_family == 'linux' and trusted:
        if probe_data is not None and probe_data.get('schema') == 'rea.lab-linux-os-probe/1':
            identity_source = 'authenticated_worker_and_ssh_probe'
            os_detail_source = 'pinned_ssh_readonly_probe'
            distro = _clean_text(probe_data.get('distro'), max_len=128)
            ver = _clean_text(probe_data.get('version_id'), max_len=64)
            k_val = _clean_text(probe_data.get('kernel'), max_len=128)
            if k_val:
                kernel = k_val
            product_family = distro or 'Linux'
            edition = distro or 'unknown'
            version_str = ver or (kernel if kernel != 'unknown' else 'unknown')
            if probe_data.get('host_name') and probe_data['host_name'] != 'unknown':
                host_name = probe_data['host_name']
            if probe_data.get('account') and probe_data['account'] != 'unknown':
                account = probe_data['account']
            if isinstance(probe_data.get('elevated'), bool):
                elevated = probe_data['elevated']
            if isinstance(probe_data.get('package_managers'), dict):
                package_managers = copy.deepcopy(probe_data['package_managers'])
        else:
            distro = _clean_text(w_details.get('distro') or worker.get('distro') or worker.get('edition'), max_len=128)
            ver = _clean_text(w_details.get('version') or worker.get('version'), max_len=64)
            product_family = distro or 'Linux'
            edition = distro or 'unknown'
            version_str = ver or (kernel if kernel != 'unknown' else 'unknown')
            if distro or ver or kernel != 'unknown':
                os_detail_source = 'worker_capabilities_os_details'
    elif os_family == 'macos' and trusted:
        ver = _clean_text(w_details.get('version') or worker.get('version'), max_len=64)
        product_family = f'macOS {ver}' if ver else 'macOS'
        edition = 'macOS'
        version_str = ver or 'unknown'
        if ver:
            os_detail_source = 'worker_capabilities_os_details'

    if os_family == 'windows' and trusted:
        x64dbg_status = 'implemented_session_gated' if arch_canon in ('x64', 'x86') else 'unsupported_arch'
        x64dbg_ids = ['x64dbg_gui_session1', 'x64dbg_headless'] if arch_canon in ('x64', 'x86') else []
        adapters = {
            'worker_static_rpc': {'id': 'rea-lab-rpc-v1', 'status': 'implemented'},
            'tool_discovery': {'id': 'windows-ssh-catalog-v1', 'status': 'implemented'},
            'shell_syntax': {'id': 'windows_powershell_cmd', 'status': 'implemented'},
            'filesystem_rules': {'id': 'windows_drive_literal', 'status': 'implemented'},
            'process_service_api': {'id': 'windows_scm_win32', 'status': 'implemented'},
            'debugger_adapters': {'ids': x64dbg_ids, 'status': x64dbg_status},
            'installer_manager': {'id': 'windows-curated-installer-planned', 'status': 'unimplemented'},
            'cleanup_recovery': {'id': 'windows_owned_pid_birthtime_and_lease', 'status': 'implemented'},
        }
        must_block = False
    elif os_family == 'linux' and trusted:
        adapters = {
            'worker_static_rpc': {'id': 'rea-lab-rpc-v1', 'status': 'implemented'},
            'tool_discovery': {'id': 'linux-posix-catalog-v1', 'status': 'implemented'},
            'static_analysis': {'id': 'linux-posix-static-v1', 'status': 'implemented'},
            'shell_syntax': {'id': 'posix_sh_readonly_template', 'status': 'implemented'},
            'filesystem_rules': {'id': 'posix_literal_path', 'status': 'implemented'},
            'process_service_api': {'id': 'linux_proc_posix', 'status': 'implemented'},
            'debugger_adapters': {'ids': [], 'status': 'unimplemented'},
            'installer_manager': {'id': 'linux-curated-installer-planned', 'status': 'unimplemented'},
            'cleanup_recovery': {'id': 'linux_owned_pid_start_ticks', 'status': 'implemented'},
        }
        must_block = False
    else:
        adapters = {
            'worker_static_rpc': {'id': 'none', 'status': 'blocked'},
            'tool_discovery': {'id': 'none', 'status': 'blocked'},
            'shell_syntax': {'id': 'none', 'status': 'blocked'},
            'filesystem_rules': {'id': 'none', 'status': 'blocked'},
            'process_service_api': {'id': 'none', 'status': 'blocked'},
            'debugger_adapters': {'ids': [], 'status': 'blocked'},
            'installer_manager': {'id': 'none', 'status': 'blocked'},
            'cleanup_recovery': {'id': 'none', 'status': 'blocked'},
        }
        must_block = True

    if not package_managers:
        pm_summary = 'unknown'
    else:
        avail_pms = sorted(k for k, v in package_managers.items() if isinstance(v, dict) and v.get('available'))
        pm_summary = ', '.join(avail_pms) if avail_pms else 'none_detected'

    ctx = {
        'schema': GUEST_OS_CONTEXT_SCHEMA,
        'trusted': trusted,
        'source': identity_source,
        'os_detail_source': os_detail_source,
        'family': os_family,
        'product_family': product_family,
        'os': os_str,
        'architecture': arch_str,
        'arch_canonical': arch_canon,
        'distro_or_edition': edition,
        'version_or_build': version_str,
        'build': build_num,
        'ubr': ubr_num,
        'display_version': display_version,
        'product_type': product_type,
        'kernel': kernel,
        'host_name': host_name,
        'account': account,
        'elevated': elevated,
        'powershell_version': ps_version if os_family == 'windows' else '',
        'package_managers': pm_summary,
        'package_manager_details': package_managers,
        'session_capabilities': (
            'console_session_1_ready'
            if isinstance(x64dbg_gui_report, dict) and x64dbg_gui_report.get('gui_ready')
            else ('console_session_blocked' if isinstance(x64dbg_gui_report, dict) and x64dbg_gui_report.get('supported') else 'unknown')
        ),
        'probe_receipt_sha256': probe_receipt.get('receipt_sha256') if probe_receipt else None,
        'hypervisor_hint_untrusted': copy.deepcopy(hypervisor_hint) if isinstance(hypervisor_hint, dict) else None,
        'adapters': adapters,
        'must_block_execution': must_block,
        'reverify_at_run_start': True,
    }
    ctx['os_identity_sha256'] = fingerprint(canonical_guest_os_identity(ctx))
    return ctx


def canonical_guest_os_identity(guest_os_context):
    """Return the deterministic, timestamp-free OS identity sealed into RunCoordinator config."""
    ctx = guest_os_context if isinstance(guest_os_context, dict) else {}
    return {
        'schema': ctx.get('schema', GUEST_OS_CONTEXT_SCHEMA),
        'trusted': bool(ctx.get('trusted')),
        'family': ctx.get('family', 'unknown'),
        'product_family': ctx.get('product_family', 'unknown'),
        'os': ctx.get('os', 'unknown'),
        'architecture': ctx.get('architecture', 'unknown'),
        'arch_canonical': ctx.get('arch_canonical', 'unknown'),
        'distro_or_edition': ctx.get('distro_or_edition', 'unknown'),
        'version_or_build': ctx.get('version_or_build', 'unknown'),
        'build': ctx.get('build'),
        'ubr': ctx.get('ubr'),
        'display_version': ctx.get('display_version', ''),
        'product_type': ctx.get('product_type'),
        'kernel': ctx.get('kernel', 'unknown'),
        'adapters': ctx.get('adapters', {}),
        'must_block_execution': bool(ctx.get('must_block_execution', True)),
    }


def require_guest_os_adapter(guest_os_context, adapter_kind, *, allow_legacy_missing_arch=False):
    """Fail closed if the authenticated guest OS does not support the requested execution adapter.

    adapter_kind values:
    - 'worker_static_rpc': Worker-native rea.lab/1 RPC only (Windows or Linux, trusted arch)
    - 'windows_lab_tools': Windows PowerShell/CMD/FS/tool-run/catalog discovery over SSH
    - 'windows_x64dbg_gui': Windows x86/x64 Session 1 interactive x64dbg GUI
    - 'windows_ida_mcp': Windows IDA MCP tunneled sidecar
    - 'linux_posix_tools' / 'linux_debugger': Unimplemented — always fail closed
    """
    if not isinstance(guest_os_context, dict):
        raise RecoveryRequired(
            'Authenticated LAB guest OS identity is missing or untrusted (UNKNOWN); execution refused.'
        )
    family = guest_os_context.get('family', 'unknown')
    arch_canon = guest_os_context.get('arch_canonical', 'unknown')
    os_disp = format_guest_os_summary(guest_os_context)

    legacy_arch_ok = (
        allow_legacy_missing_arch
        and adapter_kind == 'windows_ida_mcp'
        and family == 'windows'
        and arch_canon == 'unknown'
        and guest_os_context.get('architecture') in (None, '', 'unknown')
    )
    if guest_os_context.get('trusted') is not True and not legacy_arch_ok:
        raise RecoveryRequired(
            'Authenticated LAB guest OS identity is missing or untrusted (UNKNOWN); execution refused.'
        )
    if arch_canon in ('unknown', 'unsupported') and not legacy_arch_ok:
        raise RecoveryRequired(
            f'Selected LAB guest architecture ({guest_os_context.get("architecture")!r}) is unsupported; execution refused.'
        )

    if adapter_kind == 'worker_static_rpc':
        if family not in ('windows', 'linux'):
            raise RecoveryRequired(
                f'Selected LAB guest OS ({os_disp}) is unsupported for LAB execution; execution refused.'
            )
        return True

    if adapter_kind == 'windows_lab_tools':
        if family != 'windows':
            raise RecoveryRequired(
                f'Windows LAB tools / PowerShell adapter refused on non-Windows guest ({os_disp}); '
                'no cross-OS fallback permitted.'
            )
        return True

    if adapter_kind == 'windows_x64dbg_gui':
        if family != 'windows':
            raise RecoveryRequired(
                f'Windows x64dbg GUI debugger refused on non-Windows guest ({os_disp}); '
                'Linux/macOS debugger adapters are not implemented.'
            )
        if arch_canon not in ('x64', 'x86'):
            raise RecoveryRequired(
                f'x64dbg GUI debugger requires Windows x86/x64 guest; refusing unsupported architecture ({arch_canon}).'
            )
        return True

    if adapter_kind == 'windows_ida_mcp':
        if family != 'windows':
            raise RecoveryRequired(
                f'Windows IDA MCP adapter refused on non-Windows guest ({os_disp}).'
            )
        if not legacy_arch_ok and arch_canon not in ('x64', 'x86'):
            raise RecoveryRequired(
                f'Windows IDA MCP adapter requires x86/x64 guest; refusing unsupported architecture ({arch_canon}).'
            )
        return True

    if adapter_kind == 'linux_posix_tools':
        if family != 'linux':
            raise RecoveryRequired(
                f'Linux POSIX static/discovery adapter refused on non-Linux guest ({os_disp}); '
                'no cross-OS fallback permitted.'
            )
        if arch_canon not in ('x64', 'arm64', 'x86'):
            raise RecoveryRequired(
                f'Linux POSIX adapter requires x64/arm64/x86 guest; refusing unsupported architecture ({arch_canon}).'
            )
        return True

    if adapter_kind == 'linux_debugger':
        raise RecoveryRequired(
            f'Linux interactive debugger adapter is authorization-gated and not enabled for guest ({os_disp}); '
            'never executes debuggers on user programs without separate explicit authorization.'
        )

    raise RecoveryRequired(
        f'Requested execution adapter {adapter_kind!r} is not implemented for guest OS ({os_disp}); execution refused.'
    )


def adapter_kind_for_operation(operation_name, *, has_ida_sidecar=False):
    """Map a durable operation ID to the guest OS adapter boundary it requires."""
    op = str(operation_name or '')
    short = op.removeprefix('analysis.')
    if short.startswith('x64dbg_gui_') or short in ('x64dbg_owned_debug', 'x64dbg_behavior_trace'):
        return 'windows_x64dbg_gui'
    if short.startswith('linux_static_'):
        return 'linux_posix_tools'
    if short.startswith('linux_debug_') or short in ('gdb_attach', 'lldb_attach'):
        return 'linux_debugger'
    if short.startswith('lab_') and op.startswith('analysis.'):
        return 'windows_lab_tools'
    if has_ida_sidecar and short.startswith('ida_'):
        return 'windows_ida_mcp'
    if op.startswith('analysis.'):
        return 'worker_static_rpc'
    return None


def build_unauthenticated_guest_observation(
    *,
    evidence_source,
    os_name='Linux',
    architecture='unknown',
    distro='unknown',
    version='unknown',
    kernel='unknown',
    host_name='unknown',
    account='unknown',
    elevated=None,
    package_managers=None,
    observed_utc=None,
    probe_receipt_sha256=None,
    network_isolated_hint=False,
):
    """Build an explicitly UNTRUSTED guest OS observation (e.g. QGA-only or SSH-without-Worker).

    Invariant: NEVER sets trusted=True and ALWAYS sets must_block_execution=True so unauthenticated
    observations can be shown transparently in UI/logs without ever authorizing execution.
    """
    if evidence_source not in ('proxmox_qga_passive_readonly', 'ssh_readonly_probe_no_worker'):
        raise ValueError(f'Unsupported unauthenticated evidence_source: {evidence_source!r}')
    os_str, family = classify_os_family(os_name)
    arch_str, arch_canon = normalize_architecture(architecture)
    pms = copy.deepcopy(package_managers) if isinstance(package_managers, dict) else {}
    avail_pms = sorted(k for k, v in pms.items() if isinstance(v, dict) and v.get('available'))
    pm_summary = ', '.join(avail_pms) if avail_pms else ('unknown' if not pms else 'none_detected')
    ctx = {
        'schema': GUEST_OS_CONTEXT_SCHEMA,
        'trusted': False,
        'worker_authenticated': False,
        'source': evidence_source,
        'os_detail_source': evidence_source,
        'family': family,
        'product_family': _clean_text(distro, max_len=128) or os_str,
        'os': os_str,
        'architecture': arch_str,
        'arch_canonical': arch_canon,
        'distro_or_edition': _clean_text(distro, max_len=128) or 'unknown',
        'version_or_build': _clean_text(version, max_len=64) or 'unknown',
        'build': None,
        'ubr': None,
        'display_version': '',
        'product_type': None,
        'kernel': _clean_text(kernel, max_len=128) or 'unknown',
        'host_name': _clean_text(host_name, max_len=128) or 'unknown',
        'account': _clean_text(account, max_len=128) or 'unknown',
        'elevated': elevated if isinstance(elevated, bool) else None,
        'powershell_version': '',
        'package_managers': pm_summary,
        'package_manager_details': pms,
        'session_capabilities': 'unauthenticated_no_worker',
        'probe_receipt_sha256': probe_receipt_sha256,
        'observed_utc': observed_utc,
        'network_isolated_hint': bool(network_isolated_hint),
        'hypervisor_hint_untrusted': None,
        'adapters': {
            'worker_static_rpc': {'id': 'none', 'status': 'blocked'},
            'tool_discovery': {'id': 'linux-posix-catalog-v1' if family == 'linux' else 'none', 'status': 'readonly_unauthenticated'},
            'shell_syntax': {'id': 'none', 'status': 'blocked'},
            'filesystem_rules': {'id': 'none', 'status': 'blocked'},
            'process_service_api': {'id': 'none', 'status': 'blocked'},
            'debugger_adapters': {'ids': [], 'status': 'blocked'},
            'installer_manager': {'id': 'none', 'status': 'blocked'},
            'cleanup_recovery': {'id': 'none', 'status': 'blocked'},
        },
        'must_block_execution': True,
        'reverify_at_run_start': True,
    }
    ctx['os_identity_sha256'] = fingerprint(canonical_guest_os_identity(ctx))
    return ctx


def check_guest_os_drift(pinned_guest_os, live_guest_os, *, allow_unprobed_live_build=False):
    """Verify live guest OS identity has not drifted from a pinned run/association OS identity."""
    if not isinstance(pinned_guest_os, dict):
        return True
    if not isinstance(live_guest_os, dict) or live_guest_os.get('trusted') is not True:
        raise RecoveryRequired('Live LAB guest OS could not be verified during drift check')
    for field, label in (
        ('family', 'OS ailesi'),
        ('os', 'işletim sistemi'),
        ('arch_canonical', 'mimari'),
    ):
        if pinned_guest_os.get(field) and live_guest_os.get(field) != pinned_guest_os.get(field):
            raise RecoveryRequired(
                f"Selected LAB guest {label} drifted (pinned={pinned_guest_os.get(field)!r}, "
                f"live={live_guest_os.get(field)!r}); execution refused."
            )
    pinned_build = pinned_guest_os.get('build')
    live_build = live_guest_os.get('build')
    if pinned_build is not None:
        if live_build is None:
            if not allow_unprobed_live_build:
                raise RecoveryRequired(
                    f'Selected LAB guest OS build could not be re-verified (pinned build={pinned_build}); '
                    'refusing unsafe assumption.'
                )
        elif live_build != pinned_build:
            raise RecoveryRequired(
                f'Selected LAB guest OS build changed (pinned={pinned_build}, live={live_build}); '
                'start a fresh run or re-verify LAB enrollment.'
            )
    pinned_pt = pinned_guest_os.get('product_type')
    live_pt = live_guest_os.get('product_type')
    if pinned_pt is not None and live_pt is not None and live_pt != pinned_pt:
        raise RecoveryRequired(
            f'Selected LAB guest Windows ProductType changed (pinned={pinned_pt}, live={live_pt}).'
        )
    pinned_ed = pinned_guest_os.get('distro_or_edition')
    live_ed = live_guest_os.get('distro_or_edition')
    if pinned_ed and pinned_ed != 'unknown' and live_ed and live_ed != 'unknown' and live_ed != pinned_ed:
        raise RecoveryRequired(
            f'Selected LAB guest OS edition/distro changed (pinned={pinned_ed!r}, live={live_ed!r}).'
        )
    return True


def format_guest_os_summary(guest_os_context):
    """Concise operator-readable OS summary line (e.g. 'Windows 10 Pro · 10.0.19045.5011 (22H2) · AMD64')."""
    if not isinstance(guest_os_context, dict):
        return 'unknown'
    pf = guest_os_context.get('product_family') or guest_os_context.get('os') or 'unknown'
    ed = guest_os_context.get('distro_or_edition') or ''
    ver = guest_os_context.get('version_or_build') or ''
    disp = guest_os_context.get('display_version') or ''
    arch = guest_os_context.get('architecture') or 'unknown'
    parts = [pf]
    if ed and ed != 'unknown' and ed.lower() not in pf.lower():
        parts[0] = f'{pf} {ed}'
    if ver and ver != 'unknown':
        vtext = f'{ver} ({disp})' if disp and disp not in ver else ver
        parts.append(vtext)
    elif disp:
        parts.append(disp)
    parts.append(arch)
    return ' · '.join(parts)


def guest_os_verification_warnings(
    guest_os_context,
    *,
    os_probe=None,
    association=None,
    max_age_seconds=900,
    now_utc=None,
):
    """Return non-secret operator-visible warnings for stale, partial, or untrusted OS verification."""
    warnings = []
    if not isinstance(guest_os_context, dict) or guest_os_context.get('trusted') is not True:
        warnings.append(
            'UYARI: Konuk işletim sistemi kimliği doğrulanamadı (untrusted/UNKNOWN); yürütme kapalıdır.'
        )
        return warnings

    family = guest_os_context.get('family', 'unknown')
    detail_src = guest_os_context.get('os_detail_source', 'unknown')
    if family == 'windows':
        if guest_os_context.get('build') is None or detail_src == 'worker_capabilities_only':
            warnings.append(
                'UYARI: Windows sürüm/derleme ayrıntısı canlı OS probuyla doğrulanamadı '
                '(yalnız temel Worker yetenekleri görüldü; eski sürüm varsayımı yapılmaz).'
            )
    if isinstance(os_probe, dict):
        if os_probe.get('supported') is False:
            err = _clean_text(os_probe.get('error') or os_probe.get('reason'), max_len=200) or 'bilinmeyen hata'
            warnings.append(f'UYARI: Salt-okunur konuk OS probu tamamlanamadı ({err}).')
        elif os_probe.get('supported') is True and isinstance(os_probe.get('probe'), dict):
            pr = os_probe['probe']
            cov = pr.get('coverage') if isinstance(pr.get('coverage'), dict) else {}
            if cov.get('complete') is False:
                errs = ', '.join(str(e) for e in (cov.get('errors') or ())[:3]) or 'eksik veri'
                warnings.append(f'UYARI: Konuk OS probu kısmi veri döndürdü ({errs}).')
            obs_str = pr.get('observed_utc')
            if isinstance(obs_str, str) and obs_str.strip():
                try:
                    obs_dt = datetime.fromisoformat(obs_str.replace('Z', '+00:00'))
                    now_ts = time.time() if now_utc is None else float(now_utc)
                    age = now_ts - obs_dt.timestamp()
                    if age > max_age_seconds:
                        warnings.append(
                            f'UYARI: Konuk OS doğrulaması bayat görünüyor ({int(age)} sn önce: {obs_str}); '
                            'yeniden doğrulama önerilir.'
                        )
                    elif age < -300:
                        warnings.append(
                            f'UYARI: Konuk saat sapması tespit edildi (observed_utc={obs_str}).'
                        )
                except ValueError:
                    warnings.append('UYARI: Konuk OS prob zaman damgası doğrulanamadı.')
            else:
                warnings.append('UYARI: Konuk OS prob zaman damgası eksik.')

    hint = guest_os_context.get('hypervisor_hint_untrusted')
    if isinstance(hint, dict):
        hint_raw = str(hint.get('ostype') or hint.get('os') or '').strip()
        if hint_raw:
            low = hint_raw.lower()
            hint_fam = (
                'windows' if (low.startswith('win') or low in ('w2k8', 'wvista', 'wxp', 'w2k'))
                else ('linux' if low.startswith('l2') or 'linux' in low else 'other')
            )
            if hint_fam in ('windows', 'linux') and hint_fam != family:
                warnings.append(
                    f"UYARI: Güvenilmez Proxmox ipucu ('{hint_raw}') doğrulanmış Worker OS ('{family}') ile "
                    'çelişiyor; ipucu yoksayıldı.'
                )

    if isinstance(association, dict):
        warnings.append(
            'Proxmox API durumu: DOĞRULANMADI (salt-okunur VM.Audit token oturumda saklanmaz; '
            'konuk durumu yalnızca doğrulanmış Worker üzerinden okundu).'
        )
        wpin = association.get('worker') if isinstance(association.get('worker'), dict) else None
        if wpin is not None:
            pinned_build = wpin.get('verified_build')
            live_build = guest_os_context.get('build')
            if pinned_build is None and live_build is not None:
                warnings.append(
                    f'Not: Kayıtlı Proxmox eşlemesinde OS derleme pini yok; canlı doğrulanan derleme {live_build} '
                    '("Proxmox düzenle / yenile…" ile kaydedilebilir).'
                )
    return warnings
