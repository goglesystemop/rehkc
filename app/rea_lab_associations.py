"""Secret-free persistent hypervisor VM <-> Worker associations & on-LAB tool reuse policy.

Storage invariants:
- Persisted under config_dir() / 'lab-associations' (0o700 dir, 0o600 files).
- NEVER stores API token secrets, passwords, Authorization headers, or private keys.
- Identifies VMs strictly by (provider, endpoint, node, vmid); never silently remaps
  by VM display name on rename or renumbering.
- Independently verifies that a live Worker inspect reply matches the association's
  pinned enrollment SHA-256, lab_id, worker_id, and machine_id.
"""
import copy
from pathlib import Path
import re
import time
import uuid

from rea_lab_hypervisor import (
    SUPPORTED_PROVIDERS,
    TlsTrustConfig,
    normalize_proxmox_endpoint,
    normalize_sha256_fingerprint,
    validate_node_name,
    validate_proxmox_token_id,
    validate_vmid,
)
from rea_lab_os_context import (
    GUEST_OS_CONTEXT_SCHEMA,
    build_guest_os_context,
    format_guest_os_summary,
    guest_os_verification_warnings,
)
from rea_lab_platform import get_platform
from rea_lab_registry import load_json
from rea_operations import canonical
from rehkc_paths import config_dir

ASSOCIATION_SCHEMA = 'rea.lab-hypervisor-association/1'
TOOL_REUSE_POLICY_SCHEMA = 'rea.lab-tool-reuse-policy/1'

_HEX32 = re.compile(r'^[a-f0-9]{32}$')
_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_FORBIDDEN_SECRET_KEYS = frozenset({
    'token_secret',
    'secret',
    'api_secret',
    'password',
    'passwd',
    'authorization',
    'private_key',
    'ssh_private_key',
})
_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r'PVEAPIToken=', re.IGNORECASE),
    re.compile(r'Authorization\s*:', re.IGNORECASE),
    re.compile(r'Bearer\s+\S+', re.IGNORECASE),
    re.compile(r'BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY'),
)


def assert_no_secrets(obj, *, _path='root'):
    """Recursively verify that an association record contains zero secret material."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise ValueError(f'Geçersiz anahtar türü: {_path}')
            if key.lower() in _FORBIDDEN_SECRET_KEYS:
                raise ValueError(f'Gizli anahtar alanı kalıcı kayda yazılamaz: {key}')
            assert_no_secrets(value, _path=f'{_path}.{key}')
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            assert_no_secrets(item, _path=f'{_path}[{idx}]')
    elif isinstance(obj, str):
        for pat in _FORBIDDEN_SECRET_PATTERNS:
            if pat.search(obj):
                raise ValueError(f'Gizli kimlik bilgisi kalıcı kayda yazılamaz ({_path})')


def validate_association(record):
    """Validate and return a normalized secret-free association dict."""
    if not isinstance(record, dict):
        raise ValueError('Geçersiz Proxmox LAB eşleme kaydı')
    assert_no_secrets(record)
    expected_keys = {
        'schema',
        'id',
        'label',
        'provider',
        'endpoint',
        'tls',
        'token_id',
        'vm',
        'worker',
        'created_utc',
        'updated_utc',
    }
    if set(record) != expected_keys or record.get('schema') != ASSOCIATION_SCHEMA:
        raise ValueError('Geçersiz LAB hypervisor eşleme şeması')
    assoc_id = record['id']
    if not isinstance(assoc_id, str) or not _HEX32.fullmatch(assoc_id):
        raise ValueError('Geçersiz eşleme kimliği')
    label = record['label']
    if not isinstance(label, str) or not 1 <= len(label.strip()) <= 100 or any(ord(c) < 32 for c in label):
        raise ValueError('Geçersiz görünen ad')
    provider = record['provider']
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f'Desteklenmeyen hypervisor sağlayıcısı: {provider}')
    canonical_ep, _, _ = normalize_proxmox_endpoint(record['endpoint'])
    token_id = validate_proxmox_token_id(record['token_id'])

    tls_raw = record['tls']
    if not isinstance(tls_raw, dict) or set(tls_raw) != {'mode', 'ca_file', 'fingerprint_sha256'}:
        raise ValueError('Geçersiz TLS güven yapılandırması')
    tls_cfg = TlsTrustConfig(
        mode=tls_raw['mode'],
        ca_file=tls_raw['ca_file'],
        fingerprint_sha256=tls_raw['fingerprint_sha256'],
    )
    if tls_cfg.ca_file is not None and not Path(tls_cfg.ca_file).is_absolute():
        raise ValueError('CA sertifika dosyası mutlak yol olmalı')

    vm_raw = record['vm']
    if not isinstance(vm_raw, dict) or set(vm_raw) != {'node', 'vmid', 'vm_type', 'last_observed_name'}:
        raise ValueError('Geçersiz Proxmox VM kimliği')
    node = validate_node_name(vm_raw['node'])
    vmid = validate_vmid(vm_raw['vmid'])
    if vm_raw['vm_type'] != 'qemu':
        raise ValueError('Yalnızca QEMU VM eşlemeleri desteklenir')
    last_name = vm_raw['last_observed_name']
    if not isinstance(last_name, str) or len(last_name) > 128 or any(ord(c) < 32 for c in last_name):
        raise ValueError('Geçersiz VM adı')

    worker_raw = record['worker']
    worker_norm = None
    if worker_raw is not None:
        wkeys = {
            'enrollment_profile',
            'enrollment_sha256',
            'lab_id',
            'expected_worker_id',
            'expected_machine_id',
            'catalog_sha256',
            'verified_os',
            'verified_architecture',
        }
        optional_wkeys = {
            'verified_product_family',
            'verified_edition',
            'verified_version',
            'verified_build',
            'verified_os_fingerprint',
        }
        if (not isinstance(worker_raw, dict)
                or not wkeys <= set(worker_raw)
                or not set(worker_raw) <= (wkeys | optional_wkeys)):
            raise ValueError('Geçersiz Worker eşleme bilgisi')
        prof = worker_raw['enrollment_profile']
        if not isinstance(prof, str) or not Path(prof).is_absolute() or any(ord(c) < 32 for c in prof):
            raise ValueError('Worker enrollment mutlak dosya yolu gerekli')
        for key in ('enrollment_sha256', 'catalog_sha256'):
            val = worker_raw[key]
            if key == 'catalog_sha256' and val is None:
                continue
            if not isinstance(val, str) or not _HEX64.fullmatch(val):
                raise ValueError(f'Geçersiz Worker SHA-256 pini: {key}')
        for key in ('lab_id', 'expected_worker_id', 'expected_machine_id'):
            val = worker_raw[key]
            if key in ('expected_worker_id', 'expected_machine_id') and val is None:
                continue
            if not isinstance(val, str) or not _HEX32.fullmatch(val):
                raise ValueError(f'Geçersiz Worker kimlik pini: {key}')
        for key in ('verified_os', 'verified_architecture'):
            val = worker_raw[key]
            if val is not None and (not isinstance(val, str) or len(val) > 64 or any(ord(c) < 32 for c in val)):
                raise ValueError(f'Geçersiz Worker platform metadatası: {key}')
        worker_norm = {
            'enrollment_profile': str(Path(prof).absolute()),
            'enrollment_sha256': worker_raw['enrollment_sha256'],
            'lab_id': worker_raw['lab_id'],
            'expected_worker_id': worker_raw['expected_worker_id'],
            'expected_machine_id': worker_raw['expected_machine_id'],
            'catalog_sha256': worker_raw['catalog_sha256'],
            'verified_os': worker_raw['verified_os'],
            'verified_architecture': worker_raw['verified_architecture'],
        }
        for key in ('verified_product_family', 'verified_edition', 'verified_version'):
            if key in worker_raw:
                val = worker_raw[key]
                if val is not None and (not isinstance(val, str) or len(val) > 128 or any(ord(c) < 32 for c in val)):
                    raise ValueError(f'Geçersiz Worker OS sürüm metadatası: {key}')
                worker_norm[key] = val
        if 'verified_build' in worker_raw:
            val = worker_raw['verified_build']
            if val is not None and (type(val) is bool or not isinstance(val, int) or not 1 <= val <= 1_000_000):
                raise ValueError('Geçersiz Worker OS derleme numarası: verified_build')
            worker_norm['verified_build'] = val
        if 'verified_os_fingerprint' in worker_raw:
            val = worker_raw['verified_os_fingerprint']
            if val is not None and (not isinstance(val, str) or not _HEX64.fullmatch(val)):
                raise ValueError('Geçersiz Worker OS parmak izi: verified_os_fingerprint')
            worker_norm['verified_os_fingerprint'] = val

    for ts_key in ('created_utc', 'updated_utc'):
        val = record[ts_key]
        if type(val) is bool or not isinstance(val, (int, float)) or val < 0:
            raise ValueError(f'Geçersiz zaman damgası: {ts_key}')

    return {
        'schema': ASSOCIATION_SCHEMA,
        'id': assoc_id,
        'label': label.strip(),
        'provider': provider,
        'endpoint': canonical_ep,
        'tls': {
            'mode': tls_cfg.mode,
            'ca_file': tls_cfg.ca_file,
            'fingerprint_sha256': (
                normalize_sha256_fingerprint(tls_cfg.fingerprint_sha256)
                if tls_cfg.fingerprint_sha256 is not None
                else None
            ),
        },
        'token_id': token_id,
        'vm': {
            'node': node,
            'vmid': vmid,
            'vm_type': 'qemu',
            'last_observed_name': last_name.strip(),
        },
        'worker': worker_norm,
        'created_utc': int(record['created_utc']),
        'updated_utc': int(record['updated_utc']),
    }


def build_association_record(
    *,
    label,
    endpoint,
    tls,
    token_id,
    node,
    vmid,
    vm_name='',
    worker=None,
    association_id=None,
    created_utc=None,
    now=None,
):
    """Build and validate a secret-free Proxmox VM association record."""
    ts = int(time.time() if now is None else now)
    tls_dict = (
        {'mode': tls.mode, 'ca_file': tls.ca_file, 'fingerprint_sha256': tls.fingerprint_sha256}
        if isinstance(tls, TlsTrustConfig)
        else copy.deepcopy(tls)
    )
    record = {
        'schema': ASSOCIATION_SCHEMA,
        'id': association_id or uuid.uuid4().hex,
        'label': label,
        'provider': 'proxmox',
        'endpoint': endpoint,
        'tls': tls_dict,
        'token_id': token_id,
        'vm': {
            'node': node,
            'vmid': vmid,
            'vm_type': 'qemu',
            'last_observed_name': (vm_name or f'vm-{vmid}').strip(),
        },
        'worker': copy.deepcopy(worker) if worker is not None else None,
        'created_utc': ts if created_utc is None else int(created_utc),
        'updated_utc': ts,
    }
    return validate_association(record)


class HypervisorAssociationStore:
    """Private 0o700/0o600 local store of secret-free Proxmox VM <-> Worker associations."""

    def __init__(self, directory=None):
        self.directory = Path(directory) if directory is not None else config_dir() / 'lab-associations'

    def entries(self):
        if not self.directory.exists():
            return []
        get_platform().storage.private_directory(self.directory)
        out = []
        for path in sorted(self.directory.glob('*.json')):
            record = validate_association(load_json(path, private=True))
            if record['id'] != path.stem:
                raise ValueError('LAB eşleme dosya kimliği uyuşmuyor')
            out.append(record)
        return sorted(out, key=lambda item: (item['label'].casefold(), item['vm']['node'], item['vm']['vmid'], item['id']))

    def get(self, association_id):
        if not isinstance(association_id, str) or not _HEX32.fullmatch(association_id):
            return None
        path = self.directory / (association_id + '.json')
        if not path.exists():
            return None
        get_platform().storage.private_directory(self.directory)
        record = validate_association(load_json(path, private=True))
        if record['id'] != association_id:
            raise ValueError('LAB eşleme kimliği uyuşmuyor')
        return record

    def find_by_enrollment_sha256(self, sha256):
        return [
            entry for entry in self.entries()
            if entry['worker'] is not None and entry['worker']['enrollment_sha256'] == sha256
        ]

    def find_by_vm(self, provider, endpoint, node, vmid):
        canonical_ep, _, _ = normalize_proxmox_endpoint(endpoint)
        for entry in self.entries():
            if (entry['provider'] == provider and entry['endpoint'] == canonical_ep
                    and entry['vm']['node'] == node and entry['vm']['vmid'] == vmid):
                return entry
        return None

    def save(self, record):
        validated = validate_association(record)
        storage = get_platform().storage
        storage.private_directory(self.directory)
        target = self.directory / (validated['id'] + '.json')
        with storage.lock(self.directory / 'associations.lock'):
            for existing in self.entries():
                if existing['id'] == validated['id']:
                    continue
                if (existing['provider'] == validated['provider']
                        and existing['endpoint'] == validated['endpoint']
                        and existing['vm']['node'] == validated['vm']['node']
                        and existing['vm']['vmid'] == validated['vm']['vmid']):
                    raise ValueError(
                        f"Bu Proxmox VM ({validated['vm']['node']}/{validated['vm']['vmid']}) zaten "
                        f"'{existing['label']}' adıyla kayıtlı; mevcut kaydı düzenleyin."
                    )
            temp, stream = storage.temporary_file(self.directory, 'assoc-')
            try:
                with stream:
                    stream.write(canonical(validated).encode('utf-8'))
                    storage.flush_file(stream)
                temp.chmod(0o600)
                storage.atomic_replace(temp, target)
                storage.flush_directory(self.directory)
            finally:
                temp.unlink(missing_ok=True)
        return validated

    def delete(self, association_id):
        if not isinstance(association_id, str) or not _HEX32.fullmatch(association_id):
            raise ValueError('Geçersiz eşleme kimliği')
        if not self.directory.exists():
            return False
        storage = get_platform().storage
        storage.private_directory(self.directory)
        target = self.directory / (association_id + '.json')
        with storage.lock(self.directory / 'associations.lock'):
            if not target.exists():
                return False
            target.unlink()
            storage.flush_directory(self.directory)
        return True


def reconcile_vm_observation(association, inventory):
    """Compare a saved Proxmox association against live read-only inventory without silent remapping."""
    assoc = validate_association(association)
    node = assoc['vm']['node']
    vmid = assoc['vm']['vmid']
    saved_name = assoc['vm']['last_observed_name']
    warnings = []

    if inventory.endpoint != assoc['endpoint']:
        raise ValueError('Proxmox envanter uç noktası kayıtlı eşlemeyle uyuşmuyor')

    matched = next((vm for vm in inventory.vms if vm.node == node and vm.vmid == vmid), None)
    if matched is not None:
        renamed = bool(saved_name and matched.name != saved_name)
        if renamed:
            warnings.append(
                f"UYARI: {node}/{vmid} VM adı değişmiş (kayıtlı: '{saved_name}' → canlı: '{matched.name}'). "
                'VM yeniden oluşturulmuş veya farklı bir makineye atanmış olabilir; Worker kimliğini doğrulayın.'
            )
        if matched.status != 'running':
            warnings.append(
                f"VM {node}/{vmid} şu an '{matched.status}' durumunda. "
                'AnkaRe VM’leri otomatik başlatmaz; analiz için VM’yi Proxmox üzerinden kendiniz başlatın.'
            )
        return {
            'state': 'found',
            'vm': matched,
            'vm_status': matched.status,
            'vm_renamed': renamed,
            'same_name_elsewhere': [],
            'warnings': warnings,
        }

    same_name = [
        f'{vm.node}/{vm.vmid}' for vm in inventory.vms
        if saved_name and vm.name.casefold() == saved_name.casefold()
    ]
    if same_name:
        warnings.append(
            f"Kayıtlı {node}/{vmid} bulunamadı; aynı ada ('{saved_name}') sahip farklı VM(ler) görüldü: "
            + ', '.join(same_name)
            + '. Sessiz yeniden eşleme YAPILMADI.'
        )
    if inventory.partial_inventory or inventory.permission_warning:
        warnings.append(
            f'Kayıtlı {node}/{vmid} bu token’ın görünür envanterinde yer almıyor '
            '(VM silinmiş, taşınmış veya VM.Audit yetkisi dışında kalmış olabilir).'
        )
        state = 'permission_filtered_or_missing'
    else:
        warnings.append(f'Kayıtlı {node}/{vmid} canlı Proxmox envanterinde bulunamadı.')
        state = 'missing'

    return {
        'state': state,
        'vm': None,
        'vm_status': 'missing',
        'vm_renamed': False,
        'same_name_elsewhere': same_name,
        'warnings': warnings,
    }


def verify_worker_matches_association(association, inspect_reply, *, guest_os_context=None):
    """Ensure live authenticated Worker inspect output matches pinned association identity."""
    assoc = validate_association(association)
    worker_pin = assoc['worker']
    if worker_pin is None:
        raise ValueError('Bu Proxmox VM kaydında bağlı Worker enrollment yok')
    if not isinstance(inspect_reply, dict) or not isinstance(inspect_reply.get('worker'), dict):
        raise ValueError('Geçersiz Worker doğrulama yanıtı')
    if inspect_reply.get('enrollment_sha256') != worker_pin['enrollment_sha256']:
        raise ValueError('Worker enrollment SHA-256 pini kayıtlı Proxmox eşlemesiyle uyuşmuyor')
    if inspect_reply.get('lab_id') != worker_pin['lab_id']:
        raise ValueError('Worker LAB kimliği kayıtlı Proxmox eşlemesiyle uyuşmuyor')
    live_worker = inspect_reply['worker']
    if (worker_pin['expected_worker_id'] is not None
            and live_worker.get('worker_id') != worker_pin['expected_worker_id']):
        raise ValueError(
            'Kimlik uyuşmazlığı: Canlı Worker ID kayıtlı Proxmox VM eşlemesinden farklı '
            '(yanlış VM veya değiştirilmiş Worker).'
        )
    if (worker_pin['expected_machine_id'] is not None
            and live_worker.get('machine_id') != worker_pin['expected_machine_id']):
        raise ValueError(
            'Kimlik uyuşmazlığı: Canlı Makine ID kayıtlı Proxmox VM eşlemesinden farklı '
            '(yanlış VM veya yeniden kurulum).'
        )
    if (worker_pin.get('verified_os') is not None
            and live_worker.get('os') != worker_pin['verified_os']):
        raise ValueError(
            'Kimlik uyuşmazlığı: Canlı konuk işletim sistemi kayıtlı Proxmox VM eşlemesinden farklı '
            '(sessiz geri dönüş yapılmaz).'
        )
    if (worker_pin.get('verified_architecture') is not None
            and live_worker.get('architecture') != worker_pin['verified_architecture']):
        raise ValueError(
            'Kimlik uyuşmazlığı: Canlı konuk mimarisi kayıtlı Proxmox VM eşlemesinden farklı '
            '(sessiz geri dönüş yapılmaz).'
        )
    live_ctx = guest_os_context or inspect_reply.get('guest_os_context')
    if live_ctx is None and any(
        worker_pin.get(k) is not None
        for k in ('verified_build', 'verified_product_family', 'verified_edition', 'verified_os_fingerprint')
    ):
        live_ctx = build_guest_os_context(live_worker, os_probe=inspect_reply.get('guest_os_probe'))
    if isinstance(live_ctx, dict):
        pinned_build = worker_pin.get('verified_build')
        live_build = live_ctx.get('build')
        if pinned_build is not None:
            if live_build is None:
                raise ValueError(
                    f'Kimlik uyuşmazlığı: Kayıtlı Proxmox VM eşlemesi derleme {pinned_build} bekliyor '
                    'ancak canlı konuk OS derlemesi doğrulanamadı (sessiz geri dönüş yapılmaz).'
                )
            if live_build != pinned_build:
                raise ValueError(
                    f'Kimlik uyuşmazlığı: Canlı konuk OS derlemesi ({live_build}) kayıtlı Proxmox VM '
                    f'eşlemesinden ({pinned_build}) farklı (sessiz geri dönüş yapılmaz).'
                )
        pinned_pf = worker_pin.get('verified_product_family')
        live_pf = live_ctx.get('product_family')
        if pinned_pf and 'unknown' not in pinned_pf.lower():
            if not live_pf or 'unknown' in live_pf.lower():
                raise ValueError(
                    f"Kimlik uyuşmazlığı: Kayıtlı Proxmox VM eşlemesi '{pinned_pf}' bekliyor "
                    'ancak canlı konuk OS sürümü doğrulanamadı.'
                )
            if live_pf != pinned_pf:
                raise ValueError(
                    f"Kimlik uyuşmazlığı: Canlı konuk OS sürümü ('{live_pf}') kayıtlı Proxmox VM "
                    f"eşlemesinden ('{pinned_pf}') farklı."
                )
        pinned_ed = worker_pin.get('verified_edition')
        live_ed = live_ctx.get('distro_or_edition')
        if pinned_ed and pinned_ed != 'unknown':
            if not live_ed or live_ed == 'unknown':
                raise ValueError(
                    f"Kimlik uyuşmazlığı: Kayıtlı Proxmox VM eşlemesi '{pinned_ed}' edisyonu bekliyor "
                    'ancak canlı konuk OS edisyonu doğrulanamadı.'
                )
            if live_ed != pinned_ed:
                raise ValueError(
                    f"Kimlik uyuşmazlığı: Canlı konuk OS edisyonu ('{live_ed}') kayıtlı Proxmox VM "
                    f"eşlemesinden ('{pinned_ed}') farklı."
                )
        pinned_fp = worker_pin.get('verified_os_fingerprint')
        live_fp = live_ctx.get('os_identity_sha256')
        if pinned_fp and live_fp and live_fp != pinned_fp:
            raise ValueError(
                'Kimlik uyuşmazlığı: Canlı konuk OS parmak izi kayıtlı Proxmox VM eşlemesinden farklı '
                '(sessiz geri dönüş yapılmaz).'
            )
    return True


def _adapter_spec_for(os_family, tool_id):
    from rea_lab_adapters import LINUX_ADAPTER_SPECS, WINDOWS_ADAPTER_SPECS
    table = LINUX_ADAPTER_SPECS if os_family == 'linux' else WINDOWS_ADAPTER_SPECS
    spec = table.get(tool_id)
    if spec is None:
        return ('installed_not_integrated', 'keşif-only (özel adaptör yok)')
    return (spec['integration_state'], spec['adapter'])


_WINDOWS_ONLY_TOOL_IDS = frozenset({
    'powershell', 'cmd', 'x64dbg', 'x64dbg_headless', 'x32dbg', 'sigcheck', 'procmon', 'certutil', 'windbg',
})


def _is_windows_report_payload(report):
    if not isinstance(report, dict):
        return False
    mode = str(report.get('discovery_mode') or '').lower()
    if mode.startswith('windows'):
        return True
    if report.get('powershell_version'):
        return True
    for tid in (*(report.get('available') or ()), *(report.get('unavailable') or ()), *(report.get('blocked') or ())):
        if str(tid) in _WINDOWS_ONLY_TOOL_IDS:
            return True
    for row in report.get('tools') or ():
        if isinstance(row, dict):
            if str(row.get('id') or '') in _WINDOWS_ONLY_TOOL_IDS:
                return True
            p = str(row.get('path') or row.get('resolved_path') or '')
            if re.match(r'^[A-Za-z]:\\', p):
                return True
    if report.get('supported') is True and mode and mode != 'linux_posix_trusted_v1':
        return True
    return False


def evaluate_lab_tool_reuse(
    lab_tools_report,
    *,
    worker_identity=None,
    os_probe=None,
    guest_os_context=None,
    required_tools=(),
    lab_id=None,
    machine_id=None,
    allow_missing_install=False,
    x64dbg_gui_report=None,
    ida_report=None,
    association=None,
):
    """Evaluate standing OS-FIRST tool management policy for the selected LAB guest.

    Mandatory sequence:
    1. Identify the authenticated selected LAB guest's OS, edition/build, architecture,
       privileges, package managers, transport, and session capabilities from verified
       Worker identity + optional pinned read-only guest OS probe (never from local
       Kubuntu host, Proxmox host, or untrusted Proxmox QEMU/guest-agent hints).
       If trusted guest OS identity cannot be established or is unsupported, STOP/UNKNOWN
       and never assume Windows or attempt installation.
    2. Select the OS-appropriate discovery adapter for THAT guest OS (never apply the
       Windows catalog to Linux or unknown guests).
    3. Reuse compatible preinstalled binaries/bridges on the selected LAB guest first
       (download_required=False when available and compatible), explicitly differentiating
       integrated, installed-but-not-integrated, unavailable, blocked, and health-unknown.
    4. Mark absent/incompatible tools as 'Kurulum gerekiyor' (general OS/arch-aware
       auto-installer is not implemented in this sprint and remains policy-gated).
    """
    report = lab_tools_report if isinstance(lab_tools_report, dict) else {}
    worker = worker_identity if isinstance(worker_identity, dict) else {}
    effective_machine_id = machine_id or worker.get('machine_id') or report.get('machine_id')
    report_machine = report.get('machine_id')
    if effective_machine_id and report_machine and report_machine != effective_machine_id:
        raise ValueError('Farklı bir VM/makineye ait araç envanteri bu LAB için kullanılamaz')

    # Step 1: OS-FIRST — establish trusted guest OS execution context strictly from verified Worker.
    guest_os = guest_os_context if isinstance(guest_os_context, dict) else build_guest_os_context(
        worker,
        os_probe=os_probe,
        lab_tools_report=report,
        x64dbg_gui_report=x64dbg_gui_report,
    )
    os_family = guest_os['family']
    verification_warnings = guest_os_verification_warnings(
        guest_os,
        os_probe=os_probe,
        association=association,
    )

    # Step 2: Select platform-aware discovery adapter strictly from verified guest OS.
    cross_os_rejected = False
    if os_family == 'windows' and guest_os['trusted']:
        adapter_id = guest_os['adapters']['tool_discovery']['id']
        adapter_status = 'implemented'
        if str(report.get('discovery_mode') or '').startswith('linux'):
            adapter_status = 'cross_os_report_rejected'
            cross_os_rejected = True
    elif os_family == 'linux' and guest_os['trusted']:
        adapter_id = guest_os['adapters']['tool_discovery']['id']
        if _is_windows_report_payload(report):
            adapter_status = 'cross_os_report_rejected'
            cross_os_rejected = True
        else:
            adapter_status = 'implemented'
    elif os_family == 'unknown' or not guest_os['trusted']:
        adapter_id = 'none'
        adapter_status = 'stopped_unknown_os'
    else:
        adapter_id = 'none'
        adapter_status = 'stopped_unsupported_os'

    requested = tuple(dict.fromkeys(str(t) for t in required_tools if str(t).strip()))
    entries = []
    counts = {'available_compatible': 0, 'incompatible': 0, 'not_found': 0, 'blocked': 0, 'unknown': 0}
    integration_counts = {
        'integrated': 0,
        'installed_not_integrated': 0,
        'unavailable': 0,
        'blocked': 0,
        'health_unknown': 0,
    }

    # Fail-closed stop when guest OS is unknown, unsupported, or cross-OS report detected.
    if adapter_status != 'implemented':
        if cross_os_rejected:
            stop_reason = (
                f"Çapraz-OS araç envanteri reddedildi: Konuk işletim sistemi ({format_guest_os_summary(guest_os)}) için "
                'Windows sabit yol kataloğu uygulanmadı ve kurulum durduruldu.'
            )
        elif adapter_status == 'stopped_unknown_os':
            stop_reason = (
                'Doğrulanmış konuk işletim sistemi kimliği belirlenemedi (UNKNOWN); '
                'Windows varsayımı yapılmadı, araç taraması ve kurulum durduruldu.'
            )
        else:
            stop_reason = (
                f"Konuk işletim sistemi ({format_guest_os_summary(guest_os)}) için platforma özgü araç keşif adaptörü henüz uygulanmadı; "
                'Windows sabit yol kataloğu uygulanmadı ve kurulum durduruldu.'
            )
        summary_lines = [
            '--- 1. Konuk İşletim Sistemi Kimliği (Önce OS Kuralı) ---',
            f"Konuk OS: {format_guest_os_summary(guest_os)} ({guest_os['family']}) "
            f"· Kaynak: {guest_os['source']} ({guest_os.get('os_detail_source', 'unknown')}) · Çekirdek: {guest_os['kernel']}",
            f'Adaptör: {adapter_id} ({adapter_status})',
            *verification_warnings,
            '--- 2. OS-Uyumlu Araç Keşfi ve Yeniden Kullanım ---',
            'DURDURULDU: ' + stop_reason,
        ]
        return {
            'schema': TOOL_REUSE_POLICY_SCHEMA,
            'ordering': 'os_first_then_discover_then_reuse_then_install',
            'lab_id': lab_id,
            'machine_id': effective_machine_id,
            'host_name': guest_os['host_name'],
            'guest_os': guest_os,
            'verification_warnings': verification_warnings,
            'discovery_adapter': {'id': adapter_id, 'status': adapter_status},
            'supported': False,
            'stopped_reason': stop_reason,
            'reuse_first': True,
            'allow_missing_install': bool(allow_missing_install),
            'general_auto_installer_implemented': False,
            'counts': counts,
            'integration_counts': integration_counts,
            'selected_debugger': None,
            'tools': entries,
            'summary_lines': summary_lines,
        }

    # Step 3: Verified guest (Windows or Linux) -> evaluate OS-appropriate discovery report only.
    supported = bool(report.get('supported'))
    raw_tools = report.get('tools') if isinstance(report.get('tools'), list) else []
    by_id = {}
    for row in raw_tools:
        if isinstance(row, dict) and isinstance(row.get('id'), str):
            by_id[row['id']] = row
    if not by_id and supported:
        for tid in report.get('available') or ():
            by_id[str(tid)] = {'id': str(tid), 'status': 'available', 'path': None}
        for tid in report.get('unavailable') or ():
            by_id.setdefault(str(tid), {'id': str(tid), 'status': 'unavailable', 'path': None})
        for tid in report.get('blocked') or ():
            by_id.setdefault(str(tid), {'id': str(tid), 'status': 'blocked', 'path': None})

    xg_rep = x64dbg_gui_report if isinstance(x64dbg_gui_report, dict) and os_family == 'windows' else {}
    ida_rep = ida_report if isinstance(ida_report, dict) and os_family == 'windows' else {}

    all_ids = list(dict.fromkeys([*by_id.keys(), *requested]))
    for tid in all_ids:
        row = by_id.get(tid) or {}
        raw_status = str(row.get('status') or row.get('state') or ('unavailable' if supported else 'unknown')).lower()
        path = row.get('path') or row.get('resolved_path') or ''
        version = row.get('version') or ''
        sha256 = row.get('sha256') or ''
        discovery_source = row.get('discovery_source') or ''
        alternates = list(row.get('alternate_installs') or ())
        if not alternates and isinstance(row.get('candidates'), list):
            prim_key = str(path).lower() if os_family == 'windows' else str(path)
            seen_alt = {prim_key} if prim_key else set()
            for cand in row.get('candidates') or ():
                if isinstance(cand, dict) and cand.get('state') == 'available':
                    cpath = cand.get('resolved_path') or cand.get('path') or ''
                    ckey = cpath.lower() if os_family == 'windows' else cpath
                    if cpath and ckey not in seen_alt:
                        seen_alt.add(ckey)
                        alternates.append({
                            'path': cpath,
                            'source': cand.get('source') or '',
                            'sha256': cand.get('sha256') or '',
                            'version': cand.get('version') or '',
                        })
        if not version or not sha256 or not discovery_source:
            for cand in row.get('candidates') or ():
                if isinstance(cand, dict) and cand.get('state') == 'available':
                    version = version or cand.get('version') or ''
                    sha256 = sha256 or cand.get('sha256') or ''
                    discovery_source = discovery_source or cand.get('source') or 'catalog_literal'
                    break
        compatible = row.get('compatible', True)

        base_int_state, int_adapter = _adapter_spec_for(os_family, tid)

        if raw_status == 'available' and compatible is not False:
            classification = 'available_compatible'
            decision = 'reuse_installed'
            download_required = False
            if base_int_state == 'integrated':
                if tid == 'x64dbg':
                    if xg_rep.get('supported') is True:
                        if xg_rep.get('gui_ready') is True:
                            integration_state = 'integrated'
                            health_state = 'ready'
                            label_tr = 'Entegre ve hazır (mevcut x64dbg kullanılır; indirme yapılmaz)'
                        else:
                            integration_state = 'integrated'
                            health_state = 'blocked'
                            reasons = ', '.join(xg_rep.get('blocked_reasons') or ('Session 1 hazır değil',))
                            label_tr = f'Entegre ancak Session 1 engelli ({reasons}; mevcut kurulum korunur)'
                    elif xg_rep and xg_rep.get('supported') is False:
                        integration_state = 'health_unknown'
                        health_state = 'unknown'
                        label_tr = 'Kurulu (mevcut kullanılır) · GUI sağlık/oturum durumu bilinmiyor'
                    else:
                        integration_state = 'health_unknown'
                        health_state = 'unknown'
                        label_tr = 'Kurulu (mevcut kullanılır) · GUI oturum sağlığı henüz sınanmadı'
                elif tid == 'ida':
                    integration_state = 'integrated'
                    if ida_rep.get('state') == 'ready':
                        health_state = 'ready'
                        label_tr = 'Entegre (IDA MCP + idat hazır; mevcut kurulum kullanılır)'
                    else:
                        health_state = 'ready' if str(path).lower().endswith(('idat.exe', 'idat64.exe')) else 'unknown'
                        label_tr = 'Entegre (mevcut IDA kullanılır; IDA MCP ayrı profille doğrulanır)'
                else:
                    integration_state = 'integrated'
                    health_state = 'ready'
                    label_tr = 'Entegre ve kullanılabilir (mevcut olan kullanılır; indirme yapılmaz)'
            else:
                integration_state = 'installed_not_integrated'
                health_state = 'not_integrated'
                label_tr = f'Kurulu ancak entegre değil ({int_adapter}; tekrar indirilmez)'
        elif raw_status == 'available' and compatible is False:
            classification = 'incompatible'
            decision = 'install_approved_pending_installer' if allow_missing_install else 'install_required'
            download_required = True
            integration_state = 'unavailable'
            health_state = 'unavailable'
            label_tr = 'Uyumsuz/eski sürüm (Kurulum gerekiyor · OS-uyumlu)'
        elif raw_status == 'blocked':
            classification = 'blocked'
            decision = 'blocked'
            download_required = False
            integration_state = 'blocked'
            health_state = 'blocked'
            label_tr = 'Erişim engelli / doğrulanamadı (tekrar indirilmez)'
        elif raw_status == 'unknown' or not supported:
            classification = 'unknown'
            decision = 'discovery_unavailable'
            download_required = False
            integration_state = 'health_unknown'
            health_state = 'unknown'
            label_tr = 'Keşif alınamadı / sağlık bilinmiyor (indirme/kurulum yapılmaz)'
        else:
            classification = 'not_found'
            decision = 'install_approved_pending_installer' if allow_missing_install else 'install_required'
            download_required = True
            integration_state = 'unavailable'
            health_state = 'unavailable'
            label_tr = 'Bulunamadı (Kurulum gerekiyor · OS-uyumlu)'

        counts[classification] += 1
        integration_counts[integration_state] += 1
        isolation_note = ''
        if tid == 'x64dbg':
            isolation_note = (
                'Not: İnteraktif x64dbg GUI testlerinde kullanılan sahipli zararsız fixture ve '
                'Session 1 köprü eklentisi kanıt izolasyonu içindir; mevcut x64dbg kurulumunun tekrarı değildir.'
            )
        entries.append({
            'id': tid,
            'category': str(row.get('category') or ''),
            'classification': classification,
            'integration_state': integration_state,
            'integration_adapter': int_adapter,
            'health_state': health_state,
            'decision': decision,
            'download_required': download_required,
            'path': str(path),
            'version': str(version),
            'sha256': str(sha256),
            'discovery_source': str(discovery_source),
            'duplicate_detected': bool(alternates),
            'alternate_installs': alternates,
            'status_label': label_tr,
            'isolation_note': isolation_note,
        })

    # Build authoritative selected-debugger summary (Windows x64dbg vs Linux authorization-gated note).
    entries_by_id = {e['id']: e for e in entries}
    gui_path = gui_sha = hl_path = hl_sha = ''
    if os_family == 'windows':
        xg_gui_meta = xg_rep.get('x64dbg_gui') if isinstance(xg_rep.get('x64dbg_gui'), dict) else {}
        xg_hl_meta = xg_rep.get('x64dbg_headless') if isinstance(xg_rep.get('x64dbg_headless'), dict) else {}
        x64_entry = entries_by_id.get('x64dbg') or {}
        hl_entry = entries_by_id.get('x64dbg_headless') or {}
        gui_path = str(xg_gui_meta.get('path') or x64_entry.get('path') or '')
        gui_sha = str(xg_gui_meta.get('sha256') or x64_entry.get('sha256') or '')
        hl_path = str(xg_hl_meta.get('path') or hl_entry.get('path') or '')
        hl_sha = str(xg_hl_meta.get('sha256') or hl_entry.get('sha256') or '')
        selected_debugger = {
            'reuse_installed': True,
            'no_duplicate_install': True,
            'x64dbg_gui': {
                'available': bool(xg_gui_meta.get('available') or (x64_entry.get('classification') == 'available_compatible')),
                'path': gui_path,
                'sha256': gui_sha,
                'gui_ready': xg_rep.get('gui_ready') if xg_rep.get('supported') is True else None,
                'blocked_reasons': list(xg_rep.get('blocked_reasons') or ()),
                'duplicate_detected': bool(x64_entry.get('duplicate_detected')),
                'alternate_installs': list(x64_entry.get('alternate_installs') or ()),
            },
            'x64dbg_headless': {
                'available': bool(xg_hl_meta.get('available') or (hl_entry.get('classification') == 'available_compatible')),
                'path': hl_path,
                'sha256': hl_sha,
            },
        }
    else:
        gdb_e = entries_by_id.get('gdb') or {}
        lldb_e = entries_by_id.get('lldb') or {}
        selected_debugger = {
            'reuse_installed': True,
            'no_duplicate_install': True,
            'authorization_gated': True,
            'gdb': {
                'available': gdb_e.get('classification') == 'available_compatible',
                'path': gdb_e.get('path', ''),
                'sha256': gdb_e.get('sha256', ''),
                'integration_state': gdb_e.get('integration_state', 'unavailable'),
            },
            'lldb': {
                'available': lldb_e.get('classification') == 'available_compatible',
                'path': lldb_e.get('path', ''),
                'sha256': lldb_e.get('sha256', ''),
                'integration_state': lldb_e.get('integration_state', 'unavailable'),
            },
        }

    elev_desc = 'yükseltilmiş' if guest_os['elevated'] is True else ('standart kullanıcı' if guest_os['elevated'] is False else 'unknown')
    ps_desc = f" · PowerShell {guest_os['powershell_version']}" if guest_os['powershell_version'] else ''
    pm_desc = f" · Paket yöneticileri: {guest_os['package_managers']}"
    adapter_desc = (
        f"Seçilen keşif adaptörü: {adapter_id} (Windows’a özgü: katalog + güvenilir Uninstall kayıt defteri + güvenilir Machine PATH; Proxmox/Kubuntu host ile karıştırılmaz)"
        if os_family == 'windows'
        else f"Seçilen keşif adaptörü: {adapter_id} (Linux POSIX’e özgü: /usr/bin, /usr/local/bin, /opt güvenilir kökler; Windows PowerShell kataloğu uygulanmaz)"
    )
    summary_lines = [
        '--- 1. Konuk İşletim Sistemi Kimliği (Önce OS Kuralı) ---',
        f"Doğrulanmış Konuk OS: {format_guest_os_summary(guest_os)} "
        f"(kaynak: {guest_os['source']} / {guest_os.get('os_detail_source', 'unknown')} · "
        f"Konak: {guest_os['host_name']} · Hesap: {guest_os['account']} · Yetki: {elev_desc}{ps_desc}{pm_desc})",
        adapter_desc,
        *verification_warnings,
        '--- 2. OS-Uyumlu Kurulu Araç Envanteri (Önce Kurulu Olanı Kullan) ---',
        'Kural: Önce konuk OS + sürüm/derleme doğrulanır → o OS’a uygun keşif yapılır → uyumlu kurulu araçlar doğrudan kullanılır (indirme yok) → '
        'yalnız eksik araçlar "Kurulum gerekiyor" olarak işaretlenir (genel otomatik kurucu bu aşamada kapalı).',
    ]
    if not supported:
        reason = str(report.get('error') or report.get('reason') or 'LAB araç keşfi henüz yapılmadı')
        summary_lines.append(f'Keşif durumu: desteklenmiyor / alınamadı ({reason})')
    else:
        summary_lines.append(
            f"Kurulu/uyumlu: {counts['available_compatible']} "
            f"(Entegre: {integration_counts['integrated']} · Kurulu/entegre değil: {integration_counts['installed_not_integrated']} · "
            f"Sağlık bilinmiyor: {integration_counts['health_unknown']}) · "
            f"Kurulum gerekiyor: {counts['not_found'] + counts['incompatible']} · "
            f"Engelli: {counts['blocked']}"
        )
        def _fmt_installed(e):
            bits = []
            if e['path']:
                bits.append(e['path'])
            if e['version']:
                bits.append('v' + e['version'])
            if e['sha256']:
                bits.append('sha256:' + e['sha256'][:12])
            if e['discovery_source']:
                bits.append(e['discovery_source'])
            return f"{e['id']} ({', '.join(bits)})" if bits else e['id']
        integrated_desc = [_fmt_installed(e) for e in entries if e['integration_state'] == 'integrated']
        not_int_desc = [_fmt_installed(e) for e in entries if e['integration_state'] == 'installed_not_integrated']
        health_unk_desc = [_fmt_installed(e) for e in entries if e['integration_state'] == 'health_unknown']
        missing_desc = [e['id'] for e in entries if e['classification'] in ('not_found', 'incompatible')]
        blocked_desc = [e['id'] for e in entries if e['classification'] == 'blocked']
        summary_lines.append('Entegre ve mevcut (yeniden kullanılacak): ' + (', '.join(integrated_desc) or 'yok'))
        if not_int_desc:
            summary_lines.append('Kurulu (henüz entegre değil — keşif-only): ' + ', '.join(not_int_desc))
        if health_unk_desc:
            summary_lines.append('Kurulu / sağlık durumu bilinmiyor: ' + ', '.join(health_unk_desc))
        summary_lines.append('Eksik — Kurulum gerekiyor: ' + (', '.join(missing_desc) or 'yok'))
        if blocked_desc:
            summary_lines.append('Erişim engelli: ' + ', '.join(blocked_desc))
        dup_notes = [
            f"{e['id']}: tercih edilen {e['path']} (ek kurulumlar: {', '.join(a['path'] for a in e['alternate_installs'])})"
            for e in entries if e.get('duplicate_detected')
        ]
        if dup_notes:
            summary_lines.append('Yinelenen/alternatif kurulumlar (yenisi kurulmaz): ' + ' | '.join(dup_notes))
        if gui_path or hl_path:
            dbg_bits = []
            if gui_path:
                dbg_bits.append(f"x64dbg GUI={gui_path}" + (f" [SHA256={gui_sha}]" if gui_sha else ''))
            if hl_path:
                dbg_bits.append(f"x64dbg Headless={hl_path}" + (f" [SHA256={hl_sha}]" if hl_sha else ''))
            summary_lines.append('Seçili hata ayıklayıcı (mevcut kurulum kullanılır): ' + ' · '.join(dbg_bits))
        if isinstance(x64dbg_gui_report, dict) and x64dbg_gui_report.get('supported'):
            summary_lines.append(
                'x64dbg izolasyon notu: Sahipli zararsız fixture ve Session 1 köprü eklentisi '
                'kanıt izolasyonu içindir; kurulu x64dbg ikilisinin yinelenmesi değildir.'
            )

    return {
        'schema': TOOL_REUSE_POLICY_SCHEMA,
        'ordering': 'os_first_then_discover_then_reuse_then_install',
        'lab_id': lab_id,
        'machine_id': effective_machine_id,
        'host_name': guest_os['host_name'],
        'guest_os': guest_os,
        'verification_warnings': verification_warnings,
        'discovery_adapter': {'id': adapter_id, 'status': adapter_status},
        'supported': supported,
        'stopped_reason': '',
        'reuse_first': True,
        'allow_missing_install': bool(allow_missing_install),
        'general_auto_installer_implemented': False,
        'counts': counts,
        'integration_counts': integration_counts,
        'selected_debugger': selected_debugger,
        'tools': entries,
        'summary_lines': summary_lines,
    }


def evaluate_unauthenticated_linux_inventory(
    linux_tools_report,
    *,
    linux_os_probe=None,
    passive_qga=None,
    vm_label='',
):
    """Classify read-only Linux tool inventory observed WITHOUT an authenticated AnkaRe Worker.

    ALWAYS marks trusted=False, worker_authenticated=False, execution_allowed=False, and every
    tool's execution status as blocked_no_worker (honestly separating installed/adapter capability
    from live Worker readiness).
    """
    from rea_lab_os_context import build_unauthenticated_guest_observation
    report = linux_tools_report if isinstance(linux_tools_report, dict) else {}
    probe = (linux_os_probe or {}).get('probe') if isinstance(linux_os_probe, dict) and linux_os_probe.get('supported') else None
    receipt = (linux_os_probe or {}).get('receipt') if isinstance(linux_os_probe, dict) else None
    if probe is not None:
        ev_source = 'ssh_readonly_probe_no_worker'
        gos = build_unauthenticated_guest_observation(
            evidence_source=ev_source,
            os_name='Linux',
            architecture=probe.get('architecture', 'unknown'),
            distro=probe.get('distro', 'Linux'),
            version=probe.get('version_id', 'unknown'),
            kernel=probe.get('kernel', 'unknown'),
            host_name=probe.get('host_name', 'unknown'),
            account=probe.get('account', 'unknown'),
            elevated=probe.get('elevated'),
            package_managers=probe.get('package_managers'),
            observed_utc=probe.get('observed_utc'),
            probe_receipt_sha256=(receipt or {}).get('receipt_sha256'),
        )
    elif isinstance(passive_qga, dict):
        ev_source = 'proxmox_qga_passive_readonly'
        obs = passive_qga.get('os_observation') or {}
        gos = build_unauthenticated_guest_observation(
            evidence_source=ev_source,
            os_name=obs.get('os', 'Linux'),
            architecture=obs.get('architecture', 'unknown'),
            distro=obs.get('pretty_name', 'Linux'),
            version=obs.get('version_id', 'unknown'),
            kernel=obs.get('kernel_release', 'unknown'),
            observed_utc=passive_qga.get('observed_utc'),
            network_isolated_hint=bool(passive_qga.get('network_isolated_hint')),
        )
    else:
        ev_source = 'ssh_readonly_probe_no_worker'
        gos = build_unauthenticated_guest_observation(evidence_source=ev_source, os_name='Linux')

    entries = []
    counts = {'available_compatible': 0, 'incompatible': 0, 'not_found': 0, 'blocked': 0, 'unknown': 0}
    integration_counts = {
        'integrated': 0, 'installed_not_integrated': 0, 'unavailable': 0, 'blocked': 0, 'health_unknown': 0,
    }
    raw_tools = report.get('tools') if isinstance(report.get('tools'), list) else []
    for row in raw_tools:
        if not isinstance(row, dict) or not isinstance(row.get('id'), str):
            continue
        tid = row['id']
        st = str(row.get('state') or row.get('status') or 'unavailable').lower()
        base_int_state, int_adapter = _adapter_spec_for('linux', tid)
        if st == 'available':
            counts['available_compatible'] += 1
            # Without authenticated Worker, integrated tools are clearly marked blocked (no Worker)
            # while preserving planned_integration_state transparently.
            int_state = 'blocked' if base_int_state == 'integrated' else 'installed_not_integrated'
            label_tr = (
                f'Kurulu · Adaptör mevcut ancak AnkaRe Worker KAYITLI DEĞİL ({int_adapter})'
                if base_int_state == 'integrated'
                else f'Kurulu ancak entegre değil ({int_adapter})'
            )
        elif st == 'blocked':
            counts['blocked'] += 1
            int_state = 'blocked'
            label_tr = 'Erişim engelli / güvensiz yol'
        else:
            counts['not_found'] += 1
            int_state = 'unavailable'
            label_tr = 'Bulunamadı'
        integration_counts[int_state] += 1
        entries.append({
            'id': tid,
            'category': str(row.get('category') or ''),
            'classification': 'available_compatible' if st == 'available' else ('blocked' if st == 'blocked' else 'not_found'),
            'integration_state': int_state,
            'adapter_when_worker_enrolled': base_int_state,
            'integration_adapter': int_adapter,
            'health_state': 'blocked_no_worker' if st == 'available' and base_int_state == 'integrated' else st,
            'path': str(row.get('resolved_path') or row.get('path') or ''),
            'sha256': str(row.get('sha256') or ''),
            'discovery_source': str(row.get('discovery_source') or ''),
            'duplicate_detected': bool(row.get('alternate_installs')),
            'alternate_installs': list(row.get('alternate_installs') or ()),
            'status_label': label_tr,
        })

    src_label = (
        'Pinli SSH salt-okunur probu (AnkaRe Worker KAYITLI DEĞİL — yürütme kapalı)'
        if ev_source == 'ssh_readonly_probe_no_worker'
        else 'Pasif Proxmox QGA salt-okunur envanteri (AnkaRe Worker DEĞİL — yürütme kapalı)'
    )
    summary_lines = [
        '--- 1. Konuk İşletim Sistemi Gözlemi (Worker Doğrulaması YOK) ---',
        f"Gözlenen Konuk OS: {format_guest_os_summary(gos)} · Kaynak: {src_label}",
        f"Konak: {gos['host_name']} · Çekirdek: {gos['kernel']} · Paket yöneticileri: {gos['package_managers']}",
        'UYARI: AnkaRe Linux Worker kurulu/kayıtlı değil. SSH veya Proxmox QGA kimliği AnkaRe Worker yerine geçmez; görev yürütme KAPALIDIR.',
        '--- 2. Salt-Okunur Linux POSIX Araç Envanteri ---',
        f"Kurulu: {counts['available_compatible']} (Worker kaydıyla entegre olacak: {sum(1 for e in entries if e['classification'] == 'available_compatible' and e['adapter_when_worker_enrolled'] == 'integrated')} · "
        f"Kurulu/entegre değil: {integration_counts['installed_not_integrated']}) · Bulunamadı: {counts['not_found']} · Engelli: {counts['blocked']}",
    ]
    return {
        'schema': TOOL_REUSE_POLICY_SCHEMA,
        'ordering': 'os_first_readonly_unauthenticated_preview',
        'vm_label': vm_label,
        'evidence_source': ev_source,
        'trusted': False,
        'worker_authenticated': False,
        'execution_allowed': False,
        'guest_os': gos,
        'discovery_adapter': {'id': 'linux-posix-catalog-v1', 'status': 'readonly_unauthenticated'},
        'supported': bool(report.get('supported')),
        'counts': counts,
        'integration_counts': integration_counts,
        'tools': entries,
        'summary_lines': summary_lines,
    }
