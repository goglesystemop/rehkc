"""Guided, OS-aware Worker connection & sealed enrollment onboarding (zero manual JSON).

Security invariants:
- Preserves strict SshLabTransport pin/registry semantics (rea.lab-profile/1 +
  rea.lab-ssh-client/1 or rea.lab-ssh-client/2); ZERO bypass.
- NEVER performs silent TOFU: host keys must either already exist in operator's
  known_hosts OR be explicitly inspected & confirmed by SHA-256 fingerprint before pinning.
- NEVER persists private key bytes, passwords, or API token secrets in any generated JSON.
- Generated files live under config_dir() / 'lab-enrollments' (0o700 dir, 0o600 files),
  validated through SshLabTransport, rea_lab_selection.inspect(), and ProfileCatalog.add().
- NEVER conflates Proxmox hypervisor API auth with in-guest OS SSH auth.
- NEVER performs silent background admin installs when Worker software is absent;
  reports honest capabilities and operator-controlled setup steps.
"""
import base64
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
import uuid

from rea_lab_associations import assert_no_secrets
from rea_lab_os_context import (
    build_guest_os_context,
    classify_windows_version,
    normalize_architecture,
    probe_windows_guest_os,
)
from rea_lab_platform import get_platform
from rea_lab_registry import load_json, validate_profile
from rea_lab_relay_policy import HASH_BOOTSTRAP, PERMANENT_SCHEMA
from rea_lab_selection import ProfileCatalog, inspect as inspect_enrollment
from rea_lab_ssh import ECHO, AccessBlocked, InvalidObservation, bounded_process, decode_output
from rea_lab_ssh_transport import SshLabTransport
from rea_lab_tools import _encode_lab_template
from rea_operations import canonical
from rehkc_paths import config_dir

WORKER_DISCOVER_TEMPLATE = Path(__file__).parent / 'lab_templates/windows_worker_discover_v1.ps1'
WORKER_DISCOVER_QUERY_SCHEMA = 'rea.lab-worker-discover-query/1'
WORKER_DISCOVER_RESPONSE_SCHEMA = 'rea.lab-worker-discover/1'

_HOST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$')
_ALIAS_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
_USER_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.@\\-]{0,127}$')
_SSH_FP_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]{43}$')
_ALLOWED_KEY_TYPES = ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')
_HEX32 = re.compile(r'^[a-f0-9]{32}$')
_HEX64 = re.compile(r'^[a-f0-9]{64}$')


def enrollments_dir(base_config_dir=None):
    root = Path(base_config_dir) if base_config_dir is not None else config_dir()
    return root / 'lab-enrollments'


def ssh_key_fingerprint(key_base64):
    """Compute OpenSSH SHA256:<base64-no-pad> fingerprint from a public key blob."""
    if not isinstance(key_base64, str) or not key_base64.strip():
        raise ValueError('Geçersiz SSH açık anahtar verisi')
    try:
        raw = base64.b64decode(key_base64.strip().encode('ascii'), validate=True)
    except Exception as exc:
        raise ValueError('SSH açık anahtarı geçerli base64 değil') from exc
    if not raw or len(raw) > 16384:
        raise ValueError('SSH açık anahtar boyutu geçersiz')
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode('ascii').rstrip('=')
    return 'SHA256:' + digest


def validate_ssh_target(
    *,
    mode,
    host='',
    port=22,
    user='',
    ssh_alias='',
    identity_file='',
    known_hosts_file='',
    host_key_sha256='',
    launcher='powershell.exe',
    os_family='windows',
):
    """Validate operator-supplied SSH transport inputs strictly before any network or disk use."""
    if mode not in ('endpoint', 'alias'):
        raise ValueError('SSH bağlantı modu "endpoint" veya "alias" olmalı')
    if os_family == 'linux':
        if launcher not in ('/bin/sh', 'sh', '/usr/bin/python3', 'python3'):
            raise ValueError('Linux POSIX başlatıcı "/bin/sh" veya "/usr/bin/python3" olmalı (PowerShell yasak)')
    else:
        if launcher not in ('powershell.exe', 'pwsh.exe'):
            raise ValueError('PowerShell başlatıcı "powershell.exe" veya "pwsh.exe" olmalı')
    if mode == 'endpoint':
        host_clean = (host or '').strip()
        if not host_clean or any(ord(c) <= 32 or ord(c) >= 127 for c in host_clean):
            raise ValueError('Geçerli bir konuk IP veya sunucu adı girin')
        try:
            addr = ipaddress.ip_address(host_clean)
            target = getattr(addr, 'ipv4_mapped', None) or addr
            if target.is_unspecified or target.is_multicast or target.is_link_local:
                raise ValueError('Güvensiz veya desteklenmeyen hedef IP reddedildi')
            host_clean = str(addr)
        except ValueError as exc:
            if 'reddedildi' in str(exc):
                raise
            if not _HOST_RE.fullmatch(host_clean):
                raise ValueError('Geçersiz konuk sunucu adı veya IP adresi')
        if type(port) is bool or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError('SSH portu 1-65535 aralığında olmalı')
        user_clean = (user or '').strip()
        if not _USER_RE.fullmatch(user_clean):
            raise ValueError('Geçerli bir SSH kullanıcı adı girin')
        out = {'mode': 'endpoint', 'host': host_clean, 'port': port, 'user': user_clean, 'launcher': launcher}
    else:
        alias_clean = (ssh_alias or '').strip()
        if not _ALIAS_RE.fullmatch(alias_clean):
            raise ValueError('Geçerli bir SSH alias adı girin (~/.ssh/config)')
        out = {'mode': 'alias', 'ssh_alias': alias_clean, 'launcher': launcher}

    id_clean = (identity_file or '').strip()
    if id_clean:
        id_path = Path(id_clean).expanduser()
        if not id_path.is_absolute() or any(ord(c) < 32 for c in str(id_path)):
            raise ValueError('SSH anahtar dosyası mutlak yol olmalı')
        out['identity_file'] = str(id_path)

    kh_clean = (known_hosts_file or '').strip()
    if kh_clean:
        kh_path = Path(kh_clean).expanduser()
        if not kh_path.is_absolute() or any(ord(c) < 32 for c in str(kh_path)):
            raise ValueError('known_hosts dosyası mutlak yol olmalı')
        out['known_hosts_file'] = str(kh_path)

    fp_clean = (host_key_sha256 or '').strip()
    if fp_clean:
        if not _SSH_FP_RE.fullmatch(fp_clean):
            raise ValueError('SSH host key parmak izi "SHA256:..." biçiminde (43 karakter) olmalı')
        out['host_key_sha256'] = fp_clean

    return out


_HOST_LOOKUP_RE = re.compile(r'^(?:[A-Za-z0-9][A-Za-z0-9.:-]{0,252}|\[[A-Za-z0-9][A-Za-z0-9.:-]{0,252}\]:[1-9][0-9]{0,4})$')


def _validate_host_lookup(host_lookup):
    """Strictly reject OpenSSH known_hosts wildcards/markers/option prefixes."""
    if not isinstance(host_lookup, str) or not _HOST_LOOKUP_RE.fullmatch(host_lookup):
        raise ValueError('Geçersiz SSH host kaydı (joker karakter, virgül veya özel belirteç yasak)')
    return host_lookup


def _validate_host_or_ip(host):
    host_clean = (host or '').strip()
    if not host_clean or host_clean.startswith('-') or any(ord(c) <= 32 or ord(c) >= 127 for c in host_clean):
        raise ValueError('Geçerli bir konuk IP veya sunucu adı girin')
    try:
        addr = ipaddress.ip_address(host_clean)
        target = getattr(addr, 'ipv4_mapped', None) or addr
        if target.is_unspecified or target.is_multicast or target.is_link_local:
            raise ValueError('Güvensiz veya desteklenmeyen hedef IP reddedildi')
        return str(addr)
    except ValueError as exc:
        if 'reddedildi' in str(exc):
            raise
        if not _HOST_RE.fullmatch(host_clean):
            raise ValueError('Geçersiz konuk sunucu adı veya IP adresi')
        return host_clean


def _ssh_lookup_token(mode, *, host='', port=22, ssh_alias='', check=lambda: None):
    if mode not in ('endpoint', 'alias'):
        raise ValueError('SSH bağlantı modu "endpoint" veya "alias" olmalı')
    if mode == 'alias':
        alias_clean = (ssh_alias or '').strip()
        if not _ALIAS_RE.fullmatch(alias_clean) or alias_clean.startswith('-'):
            raise ValueError('Geçerli bir SSH alias adı girin (~/.ssh/config)')
        rc, raw, _ = bounded_process(['ssh', '-G', '--', alias_clean], b'', 65536, 65536, 5, check)
        if rc != 0:
            raise AccessBlocked('Belirtilen SSH alias çözümlenemedi')
        resolved = dict(line.split(' ', 1) for line in raw.decode('utf-8', 'replace').splitlines() if ' ' in line)
        eff_host = _validate_host_or_ip(resolved.get('hostkeyalias') or resolved.get('hostname', ''))
        eff_port = int(resolved.get('port', '22'))
    else:
        eff_host = _validate_host_or_ip(host)
        if type(port) is bool or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError('SSH portu 1-65535 aralığında olmalı')
        eff_port = port
    if not 1 <= eff_port <= 65535:
        raise ValueError('SSH portu 1-65535 aralığında olmalı')
    lookup = eff_host if eff_port == 22 else f'[{eff_host}]:{eff_port}'
    _validate_host_lookup(lookup)
    return eff_host, eff_port, lookup


def lookup_known_host_keys(*, mode='endpoint', host='', port=22, ssh_alias='', known_hosts_file, check=lambda: None):
    """Read existing verified SSH host keys from known_hosts (zero network traffic)."""
    kh = Path(known_hosts_file).expanduser()
    if not kh.is_file():
        return []
    _, _, lookup = _ssh_lookup_token(mode, host=host, port=port, ssh_alias=ssh_alias, check=check)
    rc, raw, _ = bounded_process(['ssh-keygen', '-F', lookup, '-f', str(kh)], b'', 65536, 65536, 5, check)
    if rc != 0:
        return []
    found = []
    seen = set()
    for line in raw.decode('utf-8', 'replace').splitlines():
        if not line or line.startswith('#'):
            continue
        fields = line.split()
        # Match SSHObserver._pin() strict 3-field format (no trailing comments).
        if len(fields) != 3:
            continue
        key_type, key_b64 = fields[1], fields[2]
        if key_type not in _ALLOWED_KEY_TYPES:
            continue
        try:
            fp = ssh_key_fingerprint(key_b64)
        except ValueError:
            continue
        if fp in seen:
            continue
        seen.add(fp)
        found.append({
            'host_lookup': lookup,
            'key_type': key_type,
            'key_base64': key_b64,
            'fingerprint_sha256': fp,
            'source': 'known_hosts',
        })
    return found


def scan_ssh_host_keys(*, mode='endpoint', host='', port=22, ssh_alias='', timeout=6, check=lambda: None):
    """Fetch peer SSH public host keys for EXPLICIT operator fingerprint confirmation (never auto-pins)."""
    eff_host, eff_port, lookup = _ssh_lookup_token(mode, host=host, port=port, ssh_alias=ssh_alias, check=check)
    if mode == 'alias':
        alias_clean = (ssh_alias or '').strip()
        rc, raw, _ = bounded_process(['ssh', '-G', '--', alias_clean], b'', 65536, 65536, 5, check)
        if rc != 0:
            raise AccessBlocked('Belirtilen SSH alias çözümlenemedi')
        resolved = dict(line.split(' ', 1) for line in raw.decode('utf-8', 'replace').splitlines() if ' ' in line)
        scan_host = _validate_host_or_ip(resolved.get('hostname', eff_host))
    else:
        scan_host = eff_host
    t_int = max(2, min(15, int(timeout)))
    cmd = ['ssh-keyscan', '-T', str(t_int), '-p', str(eff_port), '-t', 'ed25519,ecdsa,rsa', '--', scan_host]
    rc, raw, err = bounded_process(cmd, b'', 65536, 65536, t_int + 3, check)
    if rc != 0 and not raw.strip():
        raise AccessBlocked('SSH host key taraması başarısız (sunucuya erişilemedi veya port kapalı)')
    results = []
    seen = set()
    for line in raw.decode('utf-8', 'replace').splitlines():
        if not line or line.startswith('#'):
            continue
        fields = line.split()
        if len(fields) < 3:
            continue
        key_type, key_b64 = fields[1], fields[2]
        if key_type not in _ALLOWED_KEY_TYPES:
            continue
        try:
            fp = ssh_key_fingerprint(key_b64)
        except ValueError:
            continue
        if fp in seen:
            continue
        seen.add(fp)
        results.append({
            'host_lookup': lookup,
            'key_type': key_type,
            'key_base64': key_b64,
            'fingerprint_sha256': fp,
            'source': 'live_ssh_keyscan_unverified',
        })
    if not results:
        raise AccessBlocked('Sunucudan desteklenen bir SSH host anahtarı (ed25519/ecdsa/rsa) alınamadı')
    return results


def record_verified_host_key(
    known_hosts_path,
    *,
    host_lookup,
    key_type,
    key_base64,
    expected_fingerprint,
):
    """Persist an explicitly operator-verified SSH host key into a private 0o600 known_hosts file."""
    if key_type not in _ALLOWED_KEY_TYPES:
        raise ValueError('Desteklenmeyen SSH host anahtar algoritması')
    _validate_host_lookup(host_lookup)
    actual_fp = ssh_key_fingerprint(key_base64)
    if actual_fp != expected_fingerprint:
        raise ValueError('SSH host key parmak izi doğrulaması uyuşmuyor; anahtar kaydedilmedi')
    kh_path = Path(known_hosts_path).expanduser().absolute()
    storage = get_platform().storage
    storage.private_directory(kh_path.parent)
    existing_lines = []
    if kh_path.exists():
        existing_lines = kh_path.read_text(encoding='utf-8', errors='replace').splitlines()
    new_line = f'{host_lookup} {key_type} {key_base64}'
    filtered = [
        ln for ln in existing_lines
        if ln.strip() and not (
            ln.split()[:2] == [host_lookup, key_type]
        )
    ]
    filtered.append(new_line)
    temp, stream = storage.temporary_file(kh_path.parent, 'kh-')
    try:
        with stream:
            stream.write(('\n'.join(filtered) + '\n').encode('utf-8'))
            storage.flush_file(stream)
        temp.chmod(0o600)
        storage.atomic_replace(temp, kh_path)
        storage.flush_directory(kh_path.parent)
    finally:
        temp.unlink(missing_ok=True)
    return {'known_hosts_file': str(kh_path), 'fingerprint_sha256': actual_fp}


def worker_setup_guidance(*, target_os_family='windows', worker_found=False, ready=False):
    """Honest, operator-readable capability disclosure for Worker setup/onboarding."""
    if target_os_family == 'linux':
        if worker_found and ready:
            return (
                'Mevcut AnkaRe Linux Worker bulundu ve kimliği doğrulandı. Pinli HTTPS veya yerel Unix/SSH '
                'kapsülleme ile 0600 mühürlü enrollment oluşturulabilir. Sınırlı POSIX statik analiz adaptörleri '
                '(file/readelf/objdump/strings/rabin2/yara) etkindir; canlı debugger (gdb/lldb) ayrı açık yetki olmadan kapalıdır.'
            )
        if worker_found and not ready:
            return (
                'Konuk Linux VM üzerinde bir AnkaRe Linux Worker dizini bulundu ancak Worker soketi/servisi yanıt vermiyor.\n'
                'AnkaRe bu sihirbazdan gizli servis başlatma veya arka plan kurulumu YAPMAZ; Linux konuğunda Worker '
                'servisini açıkça başlatıp yeniden keşfedin.'
            )
        return (
            'Bu Linux konuğunda kurulu AnkaRe Linux Worker bulunamadı (SSH veya pasif QGA erişimi AnkaRe Worker '
            'yerine GEÇMEZ; analiz çalıştırması fail-closed olarak engellenir).\n\n'
            'Sihirbazın yapabildikleri:\n'
            '  • Pinli SSH host-key üzerinden salt-okunur Linux OS (/etc/os-release, çekirdek, paket yöneticileri) ve POSIX araç keşfi,\n'
            '  • Kurulu bir AnkaRe Linux Worker tespit edilirse mühürlü 0600 enrollment kaydı oluşturmak.\n\n'
            'Sihirbazın YAPAMADIKLARI (güvenlik sınırı):\n'
            '  • Arka planda onaysız Linux Worker kurulumu, paket yüklemesi, ağ/NIC değişikliği veya sshd ayarı YAPMAZ,\n'
            '  • Windows PowerShell yollarını veya adaptörlerini Linux konuğa ASLA uygulamaz.\n\n'
            'Sonraki adım: Konuk Linux VM içinde açık yönetici onayıyla AnkaRe Linux Worker (rea_lab_worker.py) '
            'kurup HTTPS/Unix kimliğini etkinleştirin, ardından yeniden keşfedin veya Doğrudan HTTPS Worker sekmesini kullanın.'
        )
    if target_os_family != 'windows':
        return (
            'Konuk OS uyarısı: macOS veya bilinmeyen işletim sistemleri için AnkaRe Worker kurulum ve uzaktan analiz adaptörleri henüz '
            'uygulanmadı. Windows varsayımı YAPILMAZ ve analiz çalıştırması fail-closed olarak engellenir.'
        )
    if worker_found and ready:
        return (
            'Mevcut AnkaRe Windows Worker bulundu ve kimliği doğrulandı. Rehberli sihirbaz sizin için '
            '0600 izinli, host-key ve Worker kimlik pinli mühürlü enrollment JSON dosyalarını otomatik oluşturup '
            'ProfileCatalog’a kaydedecek; elle JSON yazmanız gerekmez.'
        )
    if worker_found and not ready:
        return (
            'Konuk Windows VM üzerinde kurulu bir AnkaRe Worker klasörü bulundu ancak Control/Executor '
            'servisi veya named pipe şu an yanıt vermiyor.\n'
            'Ne yapılabilir: Windows konuğu içinde yönetici olarak REA-Lab-Control ve REA-Lab-Executor '
            'servislerinin çalıştığını doğrulayın, ardından yeniden keşfedin.\n'
            'Ne YAPILMAZ: AnkaRe bu sihirbazdan gizli veya otomatik uzaktan yönetici servis müdahalesi yapmaz.'
        )
    return (
        'Bu Windows konuğunda kurulu AnkaRe Worker bulunamadı (C:\\ProgramData\\REA-Lab-* yok).\n\n'
        'Sihirbazın yapabildikleri:\n'
        '  • Önceden kurulmuş bir AnkaRe Windows Worker’ı doğrulanmış SSH üzerinden salt-okunur keşfetmek,\n'
        '  • Host-key + Worker kimlik pinli 0600 mühürlü enrollment JSON dosyalarını otomatik üretmek,\n'
        '  • ProfileCatalog + Proxmox VM eşlemesine güvenli biçimde kaydetmek.\n\n'
        'Sihirbazın YAPAMADIKLARI (güvenlik sınırı):\n'
        '  • Proxmox API kimliği ile konuk Windows içine giriş yapmaz (Proxmox API ≠ konuk OS SSH),\n'
        '  • Arka planda onaysız yönetici kurulumu, yazılım indirmesi veya SCM servis kurulumu YAPMAZ.\n\n'
        'Sonraki adım: Konuk Windows VM içinde açık yönetici onayıyla AnkaRe Windows Worker kurulumunu '
        'tamamlayın (rea_lab_windows_service_install.py), ardından bu ekrandan "Worker’ı keşfet" düğmesine basın.'
    )


def _validate_discover_response(reply, query):
    expected_keys = {'schema', 'nonce', 'echo', 'observed_utc', 'powershell_version', 'host_os', 'candidates'}
    if (not isinstance(reply, dict) or set(reply) != expected_keys
            or reply.get('schema') != WORKER_DISCOVER_RESPONSE_SCHEMA
            or reply.get('nonce') != query['nonce']
            or reply.get('echo') != query['echo']
            or not isinstance(reply.get('candidates'), list)):
        raise InvalidObservation('Worker keşif yanıtı şema/nonce doğrulamasından geçemedi')
    return reply


def probe_existing_worker_over_ssh(
    *,
    mode='endpoint',
    host='',
    port=22,
    user='',
    ssh_alias='',
    identity_file='',
    known_hosts_file,
    host_key_sha256,
    launcher='powershell.exe',
    timeout=20,
    check=lambda: None,
):
    """Strictly read-only pinned-SSH discovery of preinstalled Windows Workers and guest OS version.

    Enforces exact SSH host-key pin match BEFORE connecting; zero silent TOFU, zero writes.
    """
    transport = validate_ssh_target(
        mode=mode,
        host=host,
        port=port,
        user=user,
        ssh_alias=ssh_alias,
        identity_file=identity_file,
        known_hosts_file=known_hosts_file,
        host_key_sha256=host_key_sha256,
        launcher=launcher,
    )
    if 'known_hosts_file' not in transport or 'host_key_sha256' not in transport:
        raise ValueError('Doğrulanmış known_hosts dosyası ve SSH host key SHA-256 pini zorunludur')

    matched_keys = [
        row for row in lookup_known_host_keys(
            mode=transport['mode'],
            host=transport.get('host', ''),
            port=transport.get('port', 22),
            ssh_alias=transport.get('ssh_alias', ''),
            known_hosts_file=transport['known_hosts_file'],
            check=check,
        )
        if row['fingerprint_sha256'] == transport['host_key_sha256']
    ]
    if not matched_keys:
        raise AccessBlocked(
            'Belirtilen SSH host key pini known_hosts dosyasında bulunamadı veya uyuşmuyor '
            '(sessiz TOFU kapalı; önce host anahtarını inceleyip onaylayın).'
        )
    keytype = matched_keys[0]['key_type']
    key_b64 = matched_keys[0]['key_base64']
    algorithm = 'rsa-sha2-512,rsa-sha2-256' if keytype == 'ssh-rsa' else keytype

    source = WORKER_DISCOVER_TEMPLATE.read_text(encoding='utf-8')
    encoded = _encode_lab_template(source)
    nonce = secrets.token_hex(16)
    query = {'schema': WORKER_DISCOVER_QUERY_SCHEMA, 'nonce': nonce, 'echo': ECHO}
    raw_input = canonical(query).encode('utf-8')

    with tempfile.TemporaryDirectory(prefix='rea-worker-onboard-') as directory:
        known = Path(directory) / 'known_hosts'
        fd = get_platform().storage.open_file(known, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, 'w') as stream:
            stream.write('rea-onboard-pin ' + keytype + ' ' + key_b64 + '\n')
        command = ['ssh'] + (['-F', '/dev/null'] if transport['mode'] == 'endpoint' else []) + [
            '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UserKnownHostsFile=' + str(known), '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'HostKeyAlias=rea-onboard-pin', '-o', 'CheckHostIP=no',
            '-o', 'UpdateHostKeys=no', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
            '-o', 'ForwardX11=no', '-o', 'PermitLocalCommand=no', '-o', 'RemoteCommand=none',
            '-o', 'SessionType=default', '-o', 'ConnectTimeout=5', '-o', 'HostKeyAlgorithms=' + algorithm,
        ]
        if 'identity_file' in transport:
            command += ['-i', transport['identity_file'], '-o', 'IdentitiesOnly=yes']
        if transport['mode'] == 'endpoint':
            command += ['-p', str(transport['port']), '-l', transport['user'], transport['host']]
        else:
            command += [transport['ssh_alias']]
        command += [transport['launcher'] + ' -NoLogo -NoProfile -NonInteractive -EncodedCommand ' + encoded]
        rc, out, err = bounded_process(command, raw_input, 512 * 1024, 65536, timeout, check)

    if rc != 0:
        reason = (
            'SSH kimlik doğrulaması reddedildi (anahtar veya kullanıcı adını kontrol edin)'
            if b'Permission denied' in err
            else 'SSH host key doğrulaması başarısız'
            if b'Host key verification failed' in err
            else f'SSH Worker keşfi başarısız (exit {rc})'
        )
        raise AccessBlocked(reason)

    reply = _validate_discover_response(decode_output(out), query)
    host_os_raw = reply.get('host_os') if isinstance(reply.get('host_os'), dict) else {}
    # Enrich with full read-only OS edition/version/build/ProductType/package-manager probe.
    try:
        temp_reg = build_default_windows_registry_profile(
            lab_id='0' * 32, machine_id='0' * 32, transport=transport,
        )
        os_probe = probe_windows_guest_os(temp_reg, timeout=min(15, timeout), check=check)
        if isinstance(os_probe, dict) and os_probe.get('supported') and isinstance(os_probe.get('probe'), dict):
            pr = os_probe['probe']
            host_os_raw = {
                **host_os_raw,
                'os': pr.get('os', 'Windows'),
                'architecture': pr.get('architecture', host_os_raw.get('architecture')),
                'host_name': pr.get('host_name', host_os_raw.get('host_name')),
                'account': pr.get('account', host_os_raw.get('account')),
                'elevated': pr.get('elevated'),
                'package_managers': pr.get('package_managers'),
                'classification': pr.get('classification'),
            }
    except Exception:
        pass
    classified_os = (
        host_os_raw['classification']
        if isinstance(host_os_raw.get('classification'), dict)
        else classify_windows_version(
            version=host_os_raw.get('version'),
            build=host_os_raw.get('build'),
            ubr=host_os_raw.get('ubr'),
            product_type=host_os_raw.get('product_type'),
            caption=host_os_raw.get('caption'),
            edition_id=host_os_raw.get('edition_id'),
            display_version=host_os_raw.get('display_version'),
        )
    )
    arch_raw, arch_canon = normalize_architecture(host_os_raw.get('architecture'))

    normalized_candidates = []
    for cand in reply['candidates']:
        if not isinstance(cand, dict):
            continue
        is_permanent = (
            cand.get('pair') == 'REA-Lab'
            and cand.get('test_profile') is False
            and not cand.get('analysis_profile')
            and bool(cand.get('source_input_sha256'))
            and bool(cand.get('hash_helper_sha256'))
        )
        if is_permanent:
            schema = PERMANENT_SCHEMA
            relay_sha = hashlib.sha256(HASH_BOOTSTRAP.encode()).hexdigest()
        elif cand.get('relay_present') and cand.get('relay_sha256'):
            schema = 'rea.lab-ssh-client/1'
            relay_sha = cand['relay_sha256']
        else:
            schema = None
            relay_sha = None
        can_enroll = bool(
            schema is not None
            and cand.get('ready') is True
            and isinstance(cand.get('manifest_sha256'), str) and _HEX64.fullmatch(cand['manifest_sha256'])
            and isinstance(cand.get('client_profile_sha256'), str) and _HEX64.fullmatch(cand['client_profile_sha256'])
            and isinstance(cand.get('expected_worker_id'), str) and _HEX32.fullmatch(cand['expected_worker_id'])
            and isinstance(cand.get('expected_machine_id'), str) and _HEX32.fullmatch(cand['expected_machine_id'])
            and isinstance(cand.get('expected_worker_manifest'), str) and _HEX64.fullmatch(cand['expected_worker_manifest'])
        )
        normalized_candidates.append({
            'root': cand.get('root'),
            'schema': schema,
            'pair': cand.get('pair'),
            'analysis_profile': cand.get('analysis_profile'),
            'manifest_sha256': cand.get('manifest_sha256'),
            'relay_sha256': relay_sha,
            'client_profile_sha256': cand.get('client_profile_sha256'),
            'expected_worker_id': cand.get('expected_worker_id'),
            'expected_machine_id': cand.get('expected_machine_id'),
            'expected_worker_manifest': cand.get('expected_worker_manifest'),
            'target_sha256': cand.get('source_input_sha256'),
            'hash_helper_sha256': cand.get('hash_helper_sha256'),
            'ready': bool(cand.get('ready')),
            'scm_verified': bool(cand.get('scm_verified')),
            'can_enroll': can_enroll,
            'services': cand.get('services') or {},
            'error': cand.get('error'),
        })

    ready_candidates = [c for c in normalized_candidates if c['can_enroll']]
    if ready_candidates:
        status = 'worker_found_ready'
    elif normalized_candidates:
        status = 'worker_found_not_ready'
    else:
        status = 'worker_absent'

    return {
        'status': status,
        'transport': transport,
        'host_os': {
            **host_os_raw,
            'architecture': arch_raw,
            'arch_canonical': arch_canon,
            'classification': classified_os,
        },
        'candidates': normalized_candidates,
        'guidance': worker_setup_guidance(
            target_os_family='windows',
            worker_found=bool(normalized_candidates),
            ready=bool(ready_candidates),
        ),
    }


def probe_existing_linux_worker_over_ssh(
    *,
    mode='endpoint',
    host='',
    port=22,
    user='',
    ssh_alias='',
    identity_file='',
    known_hosts_file,
    host_key_sha256,
    launcher='/bin/sh',
    include_tools=True,
    timeout=20,
    check=lambda: None,
):
    """Strictly read-only host-key-pinned Linux OS, Worker-presence, and POSIX RE tool discovery.

    CRITICAL: SSH reachability alone NEVER proves AnkaRe Worker authentication. When no Linux
    Worker is installed/listening, returns status='worker_absent', worker_authenticated=False,
    evidence_source='ssh_readonly_probe_no_worker', and never mutates the guest.
    """
    from rea_lab_linux_tools import (
        LINUX_WORKER_DISCOVER_TEMPLATE,
        _run_pinned_linux_ssh_template,
        discover_linux_lab_tools,
        probe_linux_guest_os,
    )
    transport = validate_ssh_target(
        mode=mode,
        host=host,
        port=port,
        user=user,
        ssh_alias=ssh_alias,
        identity_file=identity_file,
        known_hosts_file=known_hosts_file,
        host_key_sha256=host_key_sha256,
        launcher=launcher,
        os_family='linux',
    )
    if 'known_hosts_file' not in transport or 'host_key_sha256' not in transport:
        raise ValueError('Doğrulanmış known_hosts dosyası ve SSH host key SHA-256 pini zorunludur')

    os_probe = probe_linux_guest_os(transport, worker_identity=None, timeout=min(15, timeout), check=check)
    nonce = secrets.token_hex(16)
    query = {'schema': 'rea.lab-linux-worker-discover-query/1', 'nonce': nonce, 'echo': ECHO}
    raw_reply, meta = _run_pinned_linux_ssh_template(
        transport, LINUX_WORKER_DISCOVER_TEMPLATE, query, timeout=min(15, timeout), check=check,
    )
    expected_keys = {'schema', 'nonce', 'echo', 'observed_utc', 'host_os', 'candidates'}
    if (not isinstance(raw_reply, dict) or set(raw_reply) != expected_keys
            or raw_reply.get('schema') != 'rea.lab-linux-worker-discover/1'
            or raw_reply.get('nonce') != nonce or raw_reply.get('echo') != ECHO
            or not isinstance(raw_reply.get('candidates'), list)):
        raise InvalidObservation('Linux Worker keşif yanıtı şema/nonce doğrulamasından geçemedi')

    normalized_candidates = []
    for cand in raw_reply['candidates']:
        if not isinstance(cand, dict):
            continue
        can_enroll = bool(
            cand.get('ready') is True
            and cand.get('manifest_present') is True
            and cand.get('client_profile_present') is True
            and isinstance(cand.get('manifest_sha256'), str) and _HEX64.fullmatch(cand['manifest_sha256'])
            and isinstance(cand.get('client_profile_sha256'), str) and _HEX64.fullmatch(cand['client_profile_sha256'])
            and isinstance(cand.get('expected_worker_id'), str) and _HEX32.fullmatch(cand['expected_worker_id'])
            and isinstance(cand.get('expected_machine_id'), str) and _HEX32.fullmatch(cand['expected_machine_id'])
            and isinstance(cand.get('expected_worker_manifest'), str) and _HEX64.fullmatch(cand['expected_worker_manifest'])
        )
        normalized_candidates.append({
            'root': cand.get('root'),
            'schema': 'rea.lab-linux-worker/1',
            'manifest_sha256': cand.get('manifest_sha256'),
            'client_profile_sha256': cand.get('client_profile_sha256'),
            'expected_worker_id': cand.get('expected_worker_id'),
            'expected_machine_id': cand.get('expected_machine_id'),
            'expected_worker_manifest': cand.get('expected_worker_manifest'),
            'ready': bool(cand.get('ready')),
            'can_enroll': can_enroll,
            'error': cand.get('error'),
        })

    ready_candidates = [c for c in normalized_candidates if c['can_enroll']]
    if ready_candidates:
        status = 'worker_found_ready'
    elif normalized_candidates:
        status = 'worker_found_not_ready'
    else:
        status = 'worker_absent'

    lab_tools = None
    if include_tools:
        try:
            lab_tools = discover_linux_lab_tools(transport, worker_identity=None, timeout=timeout, check=check)
        except Exception as exc:
            lab_tools = {
                'supported': False,
                'discovery_mode': 'linux_posix_trusted_v1',
                'evidence_source': 'ssh_readonly_probe_no_worker',
                'worker_authenticated': False,
                'available': [], 'unavailable': [], 'blocked': [], 'tools': [],
                'error': type(exc).__name__ + ': ' + str(exc)[:200],
            }

    probe_data = os_probe.get('probe') or {}
    return {
        'status': status,
        'os_family': 'linux',
        'evidence_source': 'ssh_readonly_probe_no_worker',
        'worker_authenticated': False,
        'execution_allowed': False,
        'transport': transport,
        'host_os': probe_data,
        'guest_os_probe': os_probe,
        'lab_tools': lab_tools,
        'candidates': normalized_candidates,
        'discover_meta': meta,
        'guidance': worker_setup_guidance(
            target_os_family='linux',
            worker_found=bool(normalized_candidates),
            ready=bool(ready_candidates),
        ),
    }


def _atomic_write_private_json(path, document):
    assert_no_secrets(document)
    path = Path(path).absolute()
    storage = get_platform().storage
    storage.private_directory(path.parent)
    temp, stream = storage.temporary_file(path.parent, 'enr-')
    try:
        with stream:
            stream.write(canonical(document).encode('utf-8'))
            storage.flush_file(stream)
        temp.chmod(0o600)
        storage.atomic_replace(temp, path)
        storage.flush_directory(path.parent)
    finally:
        temp.unlink(missing_ok=True)
    return path


def build_default_windows_registry_profile(
    *,
    lab_id,
    machine_id,
    transport,
    provider_reference=None,
):
    """Build a strictly schema-valid W1 rea.lab-profile/1 document for pinned SSH transport."""
    profile = {
        'schema': 'rea.lab-profile/1',
        'lab_id': lab_id,
        'machine_id': machine_id,
        'transport': dict(transport),
        'catalog': {
            'roots': ['C:\\'],
            'tools': [
                {'id': 'powershell', 'paths': [r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe']},
            ],
            'services': ['sshd'],
            'processes': ['powershell'],
        },
        'authority': {
            'principal': 'operator',
            'operations': [
                'lab.host.inspect',
                'lab.tools.discover',
                'lab.services.inspect',
                'lab.processes.inspect',
                'lab.requirements.evaluate',
            ],
            'privileges': ['user'],
        },
        'budgets': {
            'timeout_seconds': 30,
            'ttl_seconds': 300,
            'attempts': 2,
            'stdout_bytes': 2 * 1024 ** 2,
            'stderr_bytes': 65536,
            'hash_file_bytes': 64 * 1024 ** 2,
            'hash_total_bytes': 256 * 1024 ** 2,
        },
        'isolation_class': 'research_lab',
        'disposable': False,
        'unknown_executable_execution': False,
    }
    if provider_reference:
        profile['provider'] = {'kind': 'proxmox', 'reference': str(provider_reference)[:128]}
    return validate_profile(profile)


def create_sealed_ssh_enrollment(
    *,
    label,
    transport,
    candidate,
    catalog=None,
    storage_dir=None,
    provider_reference=None,
    verify_live=True,
    inspector=None,
):
    """Generate 0o600 pinned registry + sealed SSH Worker enrollment JSON, verify live, and register.

    Preserves SshLabTransport strict pin/registry semantics with zero bypass.
    Cleans up generated files on any validation or live handshake failure.
    """
    label_clean = (label or '').strip()
    if not 1 <= len(label_clean) <= 100 or any(ord(c) < 32 for c in label_clean):
        raise ValueError('Geçerli bir LAB görünen adı girin (1-100 karakter)')
    if not isinstance(candidate, dict) or candidate.get('schema') not in ('rea.lab-ssh-client/1', PERMANENT_SCHEMA):
        raise ValueError('Geçerli ve doğrulanmış bir Worker adayı gerekli')

    validated_transport = validate_ssh_target(
        mode=transport.get('mode'),
        host=transport.get('host', ''),
        port=transport.get('port', 22),
        user=transport.get('user', ''),
        ssh_alias=transport.get('ssh_alias', ''),
        identity_file=transport.get('identity_file', ''),
        known_hosts_file=transport.get('known_hosts_file', ''),
        host_key_sha256=transport.get('host_key_sha256', ''),
        launcher=transport.get('launcher', 'powershell.exe'),
    )
    if 'known_hosts_file' not in validated_transport or 'host_key_sha256' not in validated_transport:
        raise ValueError('known_hosts ve SSH host key SHA-256 pini zorunludur')

    cat = ProfileCatalog() if catalog is None else catalog
    out_dir = Path(storage_dir) if storage_dir is not None else (cat.directory.parent / 'lab-enrollments')
    lab_id = uuid.uuid4().hex
    machine_id = candidate['expected_machine_id']
    reg_doc = build_default_windows_registry_profile(
        lab_id=lab_id,
        machine_id=machine_id,
        transport=validated_transport,
        provider_reference=provider_reference,
    )
    reg_path = out_dir / f'{lab_id}-registry.json'
    client_path = out_dir / f'{lab_id}-client.json'

    client_doc = {
        'schema': candidate['schema'],
        'registry_profile': str(reg_path.absolute()),
        'root': candidate['root'],
        'manifest_sha256': candidate['manifest_sha256'],
        'relay_sha256': candidate['relay_sha256'],
        'client_profile_sha256': candidate['client_profile_sha256'],
        'expected_worker_id': candidate['expected_worker_id'],
        'expected_machine_id': candidate['expected_machine_id'],
        'expected_worker_manifest': candidate['expected_worker_manifest'],
    }
    if candidate['schema'] == PERMANENT_SCHEMA:
        client_doc['target_sha256'] = candidate['target_sha256']
        client_doc['hash_helper_sha256'] = candidate['hash_helper_sha256']

    created_files = []
    try:
        _atomic_write_private_json(reg_path, reg_doc)
        created_files.append(reg_path)
        # Validate strictly through SshLabTransport constructor BEFORE saving client JSON.
        SshLabTransport(client_doc)
        _atomic_write_private_json(client_path, client_doc)
        created_files.append(client_path)

        inspect_reply = None
        if verify_live:
            probe_fn = inspect_enrollment if inspector is None else inspector
            inspect_reply = probe_fn(client_path)
            if inspect_reply.get('ready') is not True:
                raise ValueError('Worker kimliği doğrulandı ancak hazır (ready=True) değil')

        guest_os = (
            build_guest_os_context(inspect_reply['worker'])
            if isinstance(inspect_reply, dict) and isinstance(inspect_reply.get('worker'), dict)
            else None
        )
        # Also enrich with live OS probe details if available on Windows SSH
        if (guest_os is not None and guest_os.get('family') == 'windows'
                and guest_os.get('build') is None and verify_live and inspector is None):
            try:
                os_probe = probe_windows_guest_os(client_path, worker_identity=inspect_reply['worker'])
                guest_os = build_guest_os_context(inspect_reply['worker'], os_probe=os_probe)
            except Exception:
                pass
        catalog_entry = cat.add(client_path, label_clean)
        return {
            'registry_path': str(reg_path.absolute()),
            'client_path': str(client_path.absolute()),
            'catalog_entry': catalog_entry,
            'inspect_reply': inspect_reply,
            'guest_os_context': guest_os,
        }
    except BaseException:
        for fp in reversed(created_files):
            fp.unlink(missing_ok=True)
        raise


def create_sealed_https_enrollment(
    *,
    label,
    endpoint,
    client_id,
    token_file,
    expected_worker_id,
    ca_file=None,
    catalog=None,
    storage_dir=None,
    verify_live=True,
    inspector=None,
):
    """Create a 0o600 authenticated HTTPS Worker enrollment JSON (path reference only; never embeds token)."""
    from urllib.parse import urlsplit
    label_clean = (label or '').strip()
    if not 1 <= len(label_clean) <= 100 or any(ord(c) < 32 for c in label_clean):
        raise ValueError('Geçerli bir LAB görünen adı girin')
    ep = (endpoint or '').strip()
    parsed = urlsplit(ep)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('HTTPS Worker uç noktası https://sunucu[:port]/rpc biçiminde olmalı')
    cid = (client_id or '').strip()
    if not _ALIAS_RE.fullmatch(cid):
        raise ValueError('Geçerli bir client_id girin')
    if not isinstance(expected_worker_id, str) or not _HEX32.fullmatch(expected_worker_id.strip()):
        raise ValueError('Geçerli 32 karakterlik hex expected_worker_id gerekli')
    tf = Path((token_file or '').strip()).expanduser()
    if not tf.is_absolute() or not tf.is_file():
        raise ValueError('Token dosyası mevcut mutlak dosya yolu olmalı (token metni gömülmez)')
    doc = {
        'endpoint': ep,
        'client_id': cid,
        'token_file': str(tf.absolute()),
        'expected_worker_id': expected_worker_id.strip(),
    }
    if ca_file:
        cf = Path(ca_file.strip()).expanduser()
        if not cf.is_absolute() or not cf.is_file():
            raise ValueError('CA dosyası mevcut mutlak dosya yolu olmalı')
        doc['ca_file'] = str(cf.absolute())

    cat = ProfileCatalog() if catalog is None else catalog
    out_dir = Path(storage_dir) if storage_dir is not None else (cat.directory.parent / 'lab-enrollments')
    client_path = out_dir / f'https-{uuid.uuid4().hex}-client.json'
    try:
        _atomic_write_private_json(client_path, doc)
        inspect_reply = None
        if verify_live:
            probe_fn = inspect_enrollment if inspector is None else inspector
            inspect_reply = probe_fn(client_path)
        catalog_entry = cat.add(client_path, label_clean)
        return {
            'client_path': str(client_path.absolute()),
            'catalog_entry': catalog_entry,
            'inspect_reply': inspect_reply,
        }
    except BaseException:
        client_path.unlink(missing_ok=True)
        raise
