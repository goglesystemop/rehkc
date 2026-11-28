"""Offline readiness schema validator & secret-free exemplars for dedicated TLS+HMAC trusted guest Workers.

Governance & safety invariants (Stage 6E-R1 Part D — strictly offline, zero network/enrollment/install):
- Existing VM116 historical `rea.lab-ssh-client/2` (`PERMANENT_SCHEMA`, `lab.file.sha256`-only)
  is NOT a trusted guest Worker and is explicitly rejected by this validator.
- VM114 (protected REMnux/Codex LAB) and original VM116 (`disposable=False`) are hard-blocked
  both by VMID AND by optional known protected identities (machine_id, worker_id, IP, SSH host key,
  or protected labels) so merely declaring a fake VMID cannot bypass protection (S6E-F06).
- Endpoints MUST be canonical literal IPv4/IPv6 HTTPS URLs (`https://<canonical-ip>:<port>/rpc`)
  strictly OUTSIDE `proxmox_mgmt_cidr` — rejecting DNS hostnames, `localhost.`, shorthand IPv4
  (`127.1`), decimal integer IPv4 (`168427575`, `2130706433`), and octal IPv4 (`012.012.0.55`).
- Bridges directly to real runtime TLS pinning in `LabTransport` (`expected_ca_cert_sha256`,
  `expected_server_cert_sha256`, `min_tls_version`) via `build_lab_transport_profile_from_trusted_enrollment()`,
  while explicitly stating this module performs offline schema preflight only (no live enrollment).
- Never promises snapshots or automatic rollback (`rollback_guaranteed=False`).
"""
import copy
import ipaddress
import re
from urllib.parse import urlsplit

from rea_lab_associations import assert_no_secrets
from rea_lab_guest_privilege import (
    ALLOWED_TRUSTED_GUEST_HOST_ROLE,
    GUEST_OPERATIONS,
    GUEST_PRIVILEGE_PROFILE_SCHEMA,
)
from rea_lab_isolation_verifier import (
    DEFAULT_LIVE_RECEIPT_TTL_SECONDS,
    MAX_LIVE_RECEIPT_TTL_SECONDS,
)
from rea_lab_relay_policy import PERMANENT_SCHEMA
from rea_privilege_grants import (
    LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
    LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
    PrivilegeDenied,
)

TRUSTED_WORKER_ENROLLMENT_SCHEMA = 'rea.trusted-guest-worker-enrollment/1'
TRUSTED_WORKER_SERVER_SCHEMA = 'rea.trusted-guest-worker-server/1'
DISPOSABLE_LAB_ENROLLMENT_SCHEMA = 'rea.disposable-lab-full-guest-enrollment/1'
DISPOSABLE_LAB_SERVER_SCHEMA = 'rea.disposable-lab-full-guest-server/1'
PROTECTED_LAB_VMIDS = frozenset((114, 116))
_PROTECTED_LABEL_TOKENS = ('vm114', 'vm-114', 'vm_114', 'remnux', 'codex', 'vm116', 'vm-116', 'vm_116')
_FORBIDDEN_SERVER_PATH_TOKENS = (
    '/etc/pve',
    '.local/share/rehkc',
    '/.codex',
    '/.ssh',
    '/.gnupg',
    '/proc/',
    '/sys/',
    '/dev/',
    'ankare-product-stage',
)

_HEX32 = re.compile(r'^[a-f0-9]{32}$')
_HEX64 = re.compile(r'^[a-f0-9]{64}$')
_SSH_FP_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]{43}=?$')
_SAFE_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$')
_SAFE_CLIENT_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$')
_CANONICAL_IPV4_RE = re.compile(r'^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$')

_EXTRA_SECRET_PATTERNS = (
    re.compile(r'\bsk-[A-Za-z0-9_-]{12,}'),
    re.compile(r'\bAIza[0-9A-Za-z_-]{20,}'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{16,}'),
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'),
    re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}'),
    re.compile(r'(?i)\bAuthorization\s*:'),
)

REQUIRED_FUTURE_OPERATOR_APPROVALS = (
    {
        'approval_id': 'A_DISPOSABLE_GUEST_VM',
        'title': 'Disposable Guest VM Clone Designation (Never VM114; Never Destructive Original VM116)',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Operator must explicitly approve cloning or designating a fresh disposable Linux or Windows test VM. '
            'VM114 (REMnux/Codex LAB) is permanently protected; original VM116 is non-disposable. '
            'Snapshots/VM rollback are NEVER created or promised without separate explicit operator permission.'
        ),
    },
    {
        'approval_id': 'B_PROXMOX_NETWORK_CONTAINMENT',
        'title': 'Proxmox VLAN/vSwitch/Firewall Management-Plane Containment',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Operator must separately authorize Proxmox bridge/VLAN/firewall containment blocking TCP/UDP/ICMP '
            'from the disposable guest subnet to proxmox_mgmt_cidr (including :8006, :22, and Kubuntu operator host).'
        ),
    },
    {
        'approval_id': 'C_OUT_OF_BAND_VERIFIER_AND_TRUST_ROOT',
        'title': 'Independent Out-of-Band Verifier Probe Infra & Ed25519 Keypair Custody',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Operator provisions independent verifier probe infrastructure and generates the production Ed25519 '
            'keypair strictly out-of-band (0600 private key never inside guest VM); only the 0600 public PEM and '
            'SHA-256 fingerprint pin are provisioned to controller and Worker.'
        ),
    },
    {
        'approval_id': 'D_TRUSTED_GUEST_WORKER_DEPLOYMENT',
        'title': 'Dedicated TLS+HMAC Trusted Guest Worker Enrollment & Service Startup',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Deploy dedicated HTTPS TLS+HMAC trusted guest Worker (rea.trusted-guest-worker-server/1) inside '
            'the disposable guest VM only (separate from VM116 historical rea.lab-ssh-client/2 hash-only route), '
            'with guest_privilege.elevation.authorized=false initially.'
        ),
    },
    {
        'approval_id': 'E_PER_RUN_GUI_AND_PER_ACTION_CONSENT',
        'title': 'Per-Run GUI Full-Privilege Toggle & Separate Per-Action Approval',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Operator manually loads pinned verifier PEM + live signed receipt into GoalDialog (read-only opt-in), '
            'confirms the per-run privilege toggle (default OFF on every new/reopened/resumed run), and approves '
            'every Yardımcı Mühendis privileged action individually. rollback_guaranteed=False.'
        ),
    },
)


def _assert_secret_free_config(doc):
    try:
        assert_no_secrets(doc)
    except ValueError as exc:
        raise PrivilegeDenied('secret_in_worker_config', str(exc)) from exc

    def _walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if kl in ('hmac_key', 'hmac_secret', 'api_key', 'client_secret', 'raw_token', 'private_key_pem'):
                    raise PrivilegeDenied('secret_in_worker_config', f'Ham sır alanı yapılandırmada yasaktır: {k}')
                _walk(v)
        elif isinstance(obj, list):
            for x in obj:
                _walk(x)
        elif isinstance(obj, str):
            for pat in _EXTRA_SECRET_PATTERNS:
                if pat.search(obj):
                    raise PrivilegeDenied('secret_in_worker_config', 'Yapılandırmada ham gizli belirteç/özel anahtar yasaktır')

    _walk(doc)


def _validate_abs_path(value, field_name: str, *, guest_os_family: str = 'linux') -> str:
    if not isinstance(value, str) or not value.strip() or '\x00' in value or any(ord(c) < 32 for c in value):
        raise PrivilegeDenied('invalid_worker_readiness_config', f'Geçersiz mutlak yol ({field_name})')
    s = value.strip()
    norm_low = s.replace('\\', '/').lower()
    if '..' in norm_low.split('/'):
        raise PrivilegeDenied('path_traversal', f'Yol geçişi (..) yasaktır ({field_name})')
    for tok in _FORBIDDEN_SERVER_PATH_TOKENS:
        if tok in norm_low:
            raise PrivilegeDenied(
                'forbidden_protected_path',
                f'Korunan sistem/host/arşiv dizini Worker yapılandırmasında yasaktır ({field_name}: {tok})',
            )
    if guest_os_family == 'windows':
        if not re.match(r'^[A-Za-z]:\\', s):
            raise PrivilegeDenied('invalid_worker_readiness_config', f'Windows mutlak yolu (C:\\...) gerekli ({field_name})')
    else:
        if not s.startswith('/'):
            raise PrivilegeDenied('invalid_worker_readiness_config', f'POSIX mutlak yolu (/...) gerekli ({field_name})')
    return s


def _validate_https_endpoint(endpoint: str, proxmox_mgmt_cidr: str) -> tuple[str, str, int]:
    """Validate strictly canonical literal IPv4/IPv6 HTTPS Worker endpoint outside `proxmox_mgmt_cidr` (S6E-F06).

    Rejects ALL DNS hostnames, `localhost.`, shorthand IPv4 (`127.1`), decimal integer IPv4 (`168427575`,
    `2130706433`), octal IPv4 (`012.012.0.55`), loopback, link-local, multicast, unspecified, reserved,
    and any IP overlapping `proxmox_mgmt_cidr`.
    """
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise PrivilegeDenied('invalid_worker_endpoint', 'HTTPS Worker endpoint gereklidir')
    raw_ep = endpoint.strip()
    u = urlsplit(raw_ep)
    if u.scheme != 'https' or not u.hostname or u.path != '/rpc' or u.username or u.password or u.query or u.fragment:
        raise PrivilegeDenied(
            'invalid_worker_endpoint',
            'Güvenilir konuk Worker uç noktası yalnızca kimliksiz https://<kanonik-ip>:<port>/rpc olabilir',
        )
    port = u.port if u.port is not None else 443
    if not 1 <= port <= 65535:
        raise PrivilegeDenied('invalid_worker_endpoint', 'Geçersiz HTTPS portu')

    try:
        mgmt_net = ipaddress.ip_network(proxmox_mgmt_cidr.strip(), strict=False)
    except ValueError as exc:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', f'Geçersiz proxmox_mgmt_cidr: {proxmox_mgmt_cidr!r}') from exc
    if mgmt_net.prefixlen <= 0:
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geniş /0 proxmox_mgmt_cidr reddedildi')

    # Extract raw netloc host text before urlsplit normalization to catch octal/shorthand/uppercase/trailing-dot forms.
    host = u.hostname.strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise PrivilegeDenied(
            'invalid_worker_endpoint',
            f'Ön hazırlık Worker uç noktası yalnızca kanonik IPv4/IPv6 adresi kabul eder (DNS/kısa/sekizli/ondalık biçim yasak): {host!r}',
        ) from exc

    if ip.version == 4:
        if not _CANONICAL_IPV4_RE.fullmatch(host) or str(ip) != host:
            raise PrivilegeDenied('invalid_worker_endpoint', f'Kanonik olmayan IPv4 adresi reddedildi: {host!r}')
    else:
        if str(ip) != host.lower():
            raise PrivilegeDenied('invalid_worker_endpoint', f'Kanonik olmayan IPv6 adresi reddedildi: {host!r}')

    target_ip = getattr(ip, 'ipv4_mapped', None) or ip
    if (target_ip.is_loopback
            or target_ip.is_unspecified
            or target_ip.is_multicast
            or target_ip.is_link_local
            or target_ip.is_reserved):
        raise PrivilegeDenied(
            'invalid_worker_endpoint',
            f'Güvenilir uzak konuk Worker için loopback/bağlantı-yerel/rezerve IP reddedildi: {host}',
        )
    if target_ip.version == mgmt_net.version and target_ip in mgmt_net:
        raise PrivilegeDenied(
            'worker_endpoint_in_proxmox_mgmt_cidr',
            f'Konuk Worker IP ({target_ip}) Proxmox yönetim alt ağı ({mgmt_net}) içinde olamaz',
        )
    return raw_ep, str(ip), port


def _validate_target_vm_guard(vm_guard, *, endpoint_ip: str = '', machine_id: str = '', worker_id: str = '',
                              ssh_pin: str | None = None, protected_identities: dict | None = None):
    """Validate disposable target VM guard and cross-check against protected VM114/VM116 identities (S6E-F06)."""
    if not isinstance(vm_guard, dict):
        raise PrivilegeDenied('missing_target_vm_guard', 'target_vm_guard bloğu zorunludur')
    vmid = vm_guard.get('vmid')
    if type(vmid) is not int or vmid <= 0:
        raise PrivilegeDenied('invalid_target_vm_guard', 'Geçerli pozitif tamsayı vmid gereklidir')
    if vmid in PROTECTED_LAB_VMIDS:
        raise PrivilegeDenied('protected_vm_forbidden', f'VM{vmid} korunan/tek kullanımlık olmayan LAB VM hedef alınamaz')
    if vm_guard.get('disposable') is not True:
        raise PrivilegeDenied('non_disposable_vm_forbidden', 'Güvenilir tam-yetki konuk Worker yalnız disposable=True VM içindir')
    if vm_guard.get('rollback_guaranteed') is not False:
        raise PrivilegeDenied('invalid_rollback_claim', 'rollback_guaranteed kesinlikle False olarak beyan edilmelidir')
    for text_field in ('label', 'vm_name', 'name', 'hostname', 'display_name', 'notes'):
        val = str(vm_guard.get(text_field) or '').strip().lower()
        if val and any(tok in val for tok in _PROTECTED_LABEL_TOKENS):
            raise PrivilegeDenied(
                'protected_vm_identity_forbidden',
                f'Korunan VM etiketi (VM114/REMnux/Codex/VM116) reddedildi ({text_field}={val!r})',
            )

    if isinstance(protected_identities, dict):
        if endpoint_ip and endpoint_ip in set(protected_identities.get('ips') or ()):
            raise PrivilegeDenied('protected_vm_identity_forbidden', f'Uç nokta IP ({endpoint_ip}) korunan VM114/VM116 listesinde')
        if machine_id and machine_id in set(protected_identities.get('machine_ids') or ()):
            raise PrivilegeDenied('protected_vm_identity_forbidden', 'machine_id korunan VM114/VM116 kimlik listesinde')
        if worker_id and worker_id in set(protected_identities.get('worker_ids') or ()):
            raise PrivilegeDenied('protected_vm_identity_forbidden', 'worker_id korunan VM114/VM116 kimlik listesinde')
        if ssh_pin and ssh_pin in set(protected_identities.get('ssh_host_key_sha256s') or ()):
            raise PrivilegeDenied('protected_vm_identity_forbidden', 'SSH host anahtarı korunan VM114/VM116 kimlik listesinde')


def validate_trusted_guest_worker_enrollment(doc: dict, *, protected_identities: dict | None = None) -> dict:
    """Validate an offline controller-side enrollment schema for a dedicated TLS+HMAC trusted guest Worker."""
    if not isinstance(doc, dict):
        raise PrivilegeDenied('invalid_worker_enrollment', 'Worker kayıt belgesi sözlük olmalıdır')
    _assert_secret_free_config(doc)

    schema = doc.get('schema')
    if schema in ('rea.lab-ssh-client/1', PERMANENT_SCHEMA):
        raise PrivilegeDenied(
            'legacy_ssh_profile_not_trusted_worker',
            f'Mevcut {schema!r} (ör. VM116 hash-only profili) güvenilir konuk tam-yetki Worker kaydı değildir',
        )
    if schema != TRUSTED_WORKER_ENROLLMENT_SCHEMA:
        raise PrivilegeDenied(
            'invalid_worker_enrollment',
            f'Beklenen şema {TRUSTED_WORKER_ENROLLMENT_SCHEMA!r}, alınan {schema!r}',
        )

    fam = str(doc.get('guest_os_family') or '').strip().lower()
    if fam not in ('linux', 'windows'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS ailesi: {doc.get("guest_os_family")!r}')

    if doc.get('transport_kind') != 'worker_hmac_rpc':
        raise PrivilegeDenied('unsupported_transport', 'Güvenilir konuk Worker kaydı worker_hmac_rpc taşımalıdır')

    # Network isolation & trust root pins
    net = doc.get('network_isolation_trust')
    if not isinstance(net, dict):
        raise PrivilegeDenied('missing_network_isolation_trust', 'network_isolation_trust bloğu zorunludur')
    perim = net.get('expected_network_perimeter_id')
    if not isinstance(perim, str) or not _SAFE_ID_RE.fullmatch(perim.strip()):
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geçerli expected_network_perimeter_id gerekli')
    cidr = net.get('proxmox_mgmt_cidr')
    if not isinstance(cidr, str):
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'proxmox_mgmt_cidr gerekli')
    _, ep_ip, _ = _validate_https_endpoint(doc.get('endpoint', ''), cidr)
    _validate_abs_path(net.get('trusted_verifier_public_key_path'), 'trusted_verifier_public_key_path', guest_os_family='linux')
    pub_pin = net.get('trusted_verifier_public_key_sha256')
    if not isinstance(pub_pin, str) or not _HEX64.fullmatch(pub_pin):
        raise PrivilegeDenied('network_isolation_pubkey_pin_invalid', '64-hex trusted_verifier_public_key_sha256 pini gerekli')
    if net.get('require_live_probe') is not True:
        raise PrivilegeDenied('live_probe_required', 'Canlı konuk Worker kaydında require_live_probe=True zorunludur')

    # TLS pinning (enforced at runtime via LabTransport when converted via build_lab_transport_profile_from_trusted_enrollment)
    tls = doc.get('tls_pinning')
    if not isinstance(tls, dict):
        raise PrivilegeDenied('missing_tls_pinning', 'tls_pinning bloğu zorunludur')
    _validate_abs_path(tls.get('ca_file'), 'tls_pinning.ca_file', guest_os_family='linux')
    for k in ('ca_cert_sha256', 'server_cert_sha256'):
        if not isinstance(tls.get(k), str) or not _HEX64.fullmatch(tls[k]):
            raise PrivilegeDenied('invalid_tls_pin', f'Geçerli 64-hex {k} pini gerekli')
    if tls.get('min_tls_version') not in ('TLSv1.2', 'TLSv1.3'):
        raise PrivilegeDenied('invalid_tls_pin', 'min_tls_version TLSv1.2 veya TLSv1.3 olmalıdır')

    # HMAC & Worker identity pins
    hmac_cfg = doc.get('hmac_auth')
    if not isinstance(hmac_cfg, dict):
        raise PrivilegeDenied('missing_hmac_auth', 'hmac_auth bloğu zorunludur')
    if not isinstance(hmac_cfg.get('client_id'), str) or not _SAFE_CLIENT_ID_RE.fullmatch(hmac_cfg['client_id']):
        raise PrivilegeDenied('invalid_hmac_auth', 'Geçerli hmac_auth.client_id gerekli')
    _validate_abs_path(hmac_cfg.get('token_file'), 'hmac_auth.token_file', guest_os_family='linux')
    if hmac_cfg.get('session_bound_tokens') is not True:
        raise PrivilegeDenied('session_binding_required', 'F-04: hmac_auth.session_bound_tokens=True zorunludur')

    pins = doc.get('worker_pins')
    if not isinstance(pins, dict):
        raise PrivilegeDenied('missing_worker_pins', 'worker_pins bloğu zorunludur')
    for k in ('expected_worker_id', 'expected_machine_id'):
        if not isinstance(pins.get(k), str) or not _HEX32.fullmatch(pins[k]) or pins[k] == 'local':
            raise PrivilegeDenied('invalid_worker_pins', f'Geçerli 32-hex {k} gerekli')
    if not isinstance(pins.get('expected_manifest_sha256'), str) or not _HEX64.fullmatch(pins['expected_manifest_sha256']):
        raise PrivilegeDenied('invalid_worker_pins', 'Geçerli 64-hex static expected_manifest_sha256 gerekli')
    ssh_pin = pins.get('pinned_ssh_host_key_sha256')
    if ssh_pin is not None and (not isinstance(ssh_pin, str) or not _SSH_FP_RE.fullmatch(ssh_pin)):
        raise PrivilegeDenied('invalid_worker_pins', 'Geçersiz pinned_ssh_host_key_sha256')

    # Protected VM guard (VMID + real protected identity denylist cross-check!)
    _validate_target_vm_guard(
        doc.get('target_vm_guard'),
        endpoint_ip=ep_ip,
        machine_id=pins['expected_machine_id'],
        worker_id=pins['expected_worker_id'],
        ssh_pin=ssh_pin,
        protected_identities=protected_identities,
    )

    return copy.deepcopy(doc)


def build_lab_transport_profile_from_trusted_enrollment(doc: dict, *, protected_identities: dict | None = None) -> dict:
    """Validate either disposable-LAB or advanced-attested enrollment and project pinned TLS+HMAC params into `LabTransport`."""
    if isinstance(doc, dict) and doc.get('schema') == DISPOSABLE_LAB_ENROLLMENT_SCHEMA:
        valid = validate_disposable_lab_full_guest_enrollment(doc, protected_identities=protected_identities)
    else:
        valid = validate_trusted_guest_worker_enrollment(doc, protected_identities=protected_identities)
    return {
        'endpoint': valid['endpoint'],
        'client_id': valid['hmac_auth']['client_id'],
        'token_file': valid['hmac_auth']['token_file'],
        'expected_worker_id': valid['worker_pins']['expected_worker_id'],
        'ca_file': valid['tls_pinning']['ca_file'],
        'expected_ca_cert_sha256': valid['tls_pinning']['ca_cert_sha256'],
        'expected_server_cert_sha256': valid['tls_pinning']['server_cert_sha256'],
        'min_tls_version': valid['tls_pinning']['min_tls_version'],
    }


def validate_trusted_guest_worker_server_config(doc: dict, *, protected_identities: dict | None = None) -> dict:
    """Validate an offline guest-side server config schema for a dedicated TLS+HMAC trusted guest Worker."""
    if not isinstance(doc, dict):
        raise PrivilegeDenied('invalid_worker_server_config', 'Worker sunucu yapılandırması sözlük olmalıdır')
    _assert_secret_free_config(doc)

    if doc.get('schema') != TRUSTED_WORKER_SERVER_SCHEMA:
        raise PrivilegeDenied(
            'invalid_worker_server_config',
            f'Beklenen şema {TRUSTED_WORKER_SERVER_SCHEMA!r}, alınan {doc.get("schema")!r}',
        )

    gp = doc.get('guest_privilege')
    if not isinstance(gp, dict) or gp.get('schema') != GUEST_PRIVILEGE_PROFILE_SCHEMA:
        raise PrivilegeDenied('invalid_guest_privilege_profile', 'Geçerli rea.lab-guest-privilege-profile/1 gerekli')
    fam = str(gp.get('guest_os_family') or '').strip().lower()
    if fam not in ('linux', 'windows'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS: {gp.get("guest_os_family")!r}')
    if gp.get('host_role') != ALLOWED_TRUSTED_GUEST_HOST_ROLE:
        raise PrivilegeDenied('untrusted_host_role', f'host_role yalnız {ALLOWED_TRUSTED_GUEST_HOST_ROLE!r} olabilir')
    if gp.get('enabled') not in (True, False):
        raise PrivilegeDenied('invalid_guest_privilege_profile', 'guest_privilege.enabled bool olmalıdır')
    if not isinstance(gp.get('pinned_machine_id'), str) or not _HEX32.fullmatch(gp['pinned_machine_id']):
        raise PrivilegeDenied('invalid_machine_pin', 'Geçerli 32-hex pinned_machine_id gerekli')
    # F-03: live production Worker config MUST NOT set execution_root!
    if gp.get('execution_root') is not None:
        raise PrivilegeDenied(
            'execution_root_forbidden_in_live_server_config',
            'F-03: Canlı üretim Worker sunucu yapılandırmasında execution_root None olmalıdır',
        )
    if 'trusted_verifier_public_key_pem' in gp or 'trusted_verifier_public_key_path' in gp:
        raise PrivilegeDenied(
            'verifier_key_inside_untrusted_profile',
            'Güvenilen doğrulayıcı genel anahtarı guest_privilege bloğunun dışında sabitlenmelidir',
        )
    elev = gp.get('elevation')
    if not isinstance(elev, dict) or type(elev.get('authorized')) is not bool:
        raise PrivilegeDenied('invalid_elevation_profile', 'guest_privilege.elevation.authorized bool olmalıdır')
    if elev['authorized'] and (not elev.get('credential_source') or not elev.get('account')):
        raise PrivilegeDenied('invalid_elevation_profile', 'Yetkili elevation için credential_source ve account gerekli')

    # Verifier pin at top level
    _validate_abs_path(doc.get('trusted_verifier_public_key_path'), 'trusted_verifier_public_key_path', guest_os_family=fam)
    pub_pin = doc.get('trusted_verifier_public_key_sha256')
    if not isinstance(pub_pin, str) or not _HEX64.fullmatch(pub_pin):
        raise PrivilegeDenied('network_isolation_pubkey_pin_invalid', '64-hex trusted_verifier_public_key_sha256 pini gerekli')

    # Paths & TLS listener
    _validate_abs_path(doc.get('root'), 'root', guest_os_family=fam)
    _validate_abs_path(doc.get('tls_cert'), 'tls_cert', guest_os_family=fam)
    _validate_abs_path(doc.get('tls_key'), 'tls_key', guest_os_family=fam)

    net_iso = gp.get('network_isolation')
    if not isinstance(net_iso, dict):
        raise PrivilegeDenied('invalid_guest_privilege_profile', 'guest_privilege.network_isolation bloğu gerekli')
    if not isinstance(net_iso.get('expected_network_perimeter_id'), str) or not _SAFE_ID_RE.fullmatch(net_iso['expected_network_perimeter_id']):
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'Geçerli expected_network_perimeter_id gerekli')
    _, ep_ip, _ = _validate_https_endpoint(doc.get('endpoint', ''), net_iso.get('proxmox_mgmt_cidr', ''))

    # Server config also enforces target_vm_guard (S6E-F06)!
    _validate_target_vm_guard(
        doc.get('target_vm_guard'),
        endpoint_ip=ep_ip,
        machine_id=gp['pinned_machine_id'],
        ssh_pin=gp.get('pinned_ssh_host_key_sha256'),
        protected_identities=protected_identities,
    )

    # Clients HMAC config
    clients = doc.get('clients')
    if not isinstance(clients, dict) or not clients:
        raise PrivilegeDenied('invalid_worker_server_config', 'En az bir HMAC istemcisi tanımlanmalıdır')
    for cname, cgrant in clients.items():
        if not isinstance(cname, str) or not _SAFE_CLIENT_ID_RE.fullmatch(cname) or not isinstance(cgrant, dict):
            raise PrivilegeDenied('invalid_worker_server_config', f'Geçersiz istemci tanımı: {cname!r}')
        _validate_abs_path(cgrant.get('token_file'), f'clients.{cname}.token_file', guest_os_family=fam)
        ops = cgrant.get('operations')
        if not isinstance(ops, list) or not ops:
            raise PrivilegeDenied('invalid_worker_server_config', f'İstemci {cname!r} operations listesi boş olamaz')
        if gp['enabled'] and any(op.startswith('lab.guest.') for op in ops):
            if 'guest_full' not in (cgrant.get('privileges') or ()):
                raise PrivilegeDenied('invalid_worker_server_config', 'lab.guest.* için guest_full ayrıcalığı gerekli')

    # F-01 receipt renewal policy
    ren = doc.get('receipt_renewal_policy')
    if not isinstance(ren, dict):
        raise PrivilegeDenied('missing_renewal_policy', 'receipt_renewal_policy bloğu zorunludur')
    min_ttl = ren.get('min_ttl_seconds')
    max_ttl = ren.get('max_ttl_seconds')
    lead = ren.get('renew_before_expiry_seconds')
    if (type(min_ttl) is not int or type(max_ttl) is not int or type(lead) is not int
            or not 60 <= min_ttl <= max_ttl <= MAX_LIVE_RECEIPT_TTL_SECONDS
            or not 30 <= lead < max_ttl):
        raise PrivilegeDenied('invalid_renewal_policy', 'Geçersiz makbuz yenileme TTL politikası')
    if ren.get('static_manifest_invariant') is not True:
        raise PrivilegeDenied('invalid_renewal_policy', 'F-01: static_manifest_invariant=True zorunludur')

    # F-04 revocation & audit policy
    rev = doc.get('revocation_and_audit_policy')
    if not isinstance(rev, dict):
        raise PrivilegeDenied('missing_revocation_policy', 'revocation_and_audit_policy bloğu zorunludur')
    if (rev.get('durable_sqlite_synchronous') != 'FULL'
            or rev.get('session_bound_tokens') is not True
            or rev.get('fail_closed_corrupt_audit') is not True
            or rev.get('reconcile_queued_guest_ops_on_restart') is not True
            or rev.get('rollback_guaranteed') is not False):
        raise PrivilegeDenied('invalid_revocation_policy', 'F-04: kalıcı FULL senkron iptal/oturum/geri-alma politikası eksik')

    # F-02 backend readiness
    be = doc.get('backend_readiness')
    if not isinstance(be, dict):
        raise PrivilegeDenied('missing_backend_readiness', 'backend_readiness bloğu zorunludur')
    if fam == 'linux':
        if be.get('backend_entry') != 'linux_static_backend' or be.get('typed_posix_argv') is not True:
            raise PrivilegeDenied('invalid_backend_readiness', 'Linux konuk backend_readiness linux_static_backend + typed_posix_argv gerektirir')
    else:
        if (be.get('backend_entry') != 'windows_backend'
                or be.get('powershell_encoded_command_only') is not True
                or be.get('no_command_string_interpolation') is not True):
            raise PrivilegeDenied(
                'invalid_backend_readiness',
                'F-02: Windows konuk backend_readiness windows_backend + powershell_encoded_command_only gerektirir',
            )

    return copy.deepcopy(doc)


def build_trusted_guest_worker_exemplar(guest_os_family: str = 'linux') -> dict:
    """Return a validated, secret-free, placeholder-only offline readiness exemplar (NO real keys/enrollment)."""
    fam = str(guest_os_family or '').strip().lower()
    if fam not in ('linux', 'windows'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS ailesi: {guest_os_family!r}')

    worker_id = ('1' if fam == 'linux' else '2') * 32
    machine_id = ('a' if fam == 'linux' else 'b') * 32
    manifest_sha = ('c' if fam == 'linux' else 'd') * 64
    verifier_pub_sha = 'e' * 64
    ca_sha = '3' * 64
    srv_sha = '4' * 64
    ssh_pin = 'SHA256:' + ('L' if fam == 'linux' else 'W') * 43
    vmid = 214 if fam == 'linux' else 216
    guest_ip = '10.99.20.14' if fam == 'linux' else '10.99.20.16'
    perimeter_id = f'disposable-lab-vlan-99-{fam}'
    mgmt_cidr = '10.10.0.0/24'
    endpoint = f'https://{guest_ip}:8443/rpc'

    vm_guard = {
        'vmid': vmid,
        'label': f'disposable-{fam}-clone-placeholder',
        'disposable': True,
        'vm114_untouched': True,
        'original_vm116_untouched': True,
        'rollback_guaranteed': False,
    }

    enrollment = {
        'schema': TRUSTED_WORKER_ENROLLMENT_SCHEMA,
        'exemplar_only': True,
        'offline_preflight_only': True,
        'deployed': False,
        'guest_os_family': fam,
        'transport_kind': 'worker_hmac_rpc',
        'endpoint': endpoint,
        'target_vm_guard': copy.deepcopy(vm_guard),
        'tls_pinning': {
            'ca_file': f'/etc/ankare-lab/pki/{fam}-disposable-ca.crt',
            'ca_cert_sha256': ca_sha,
            'server_cert_sha256': srv_sha,
            'min_tls_version': 'TLSv1.3',
        },
        'hmac_auth': {
            'client_id': 'operator',
            'token_file': f'/home/operator/.config/rehkc/lab-enrollments/{fam}-disposable-hmac.key',
            'session_bound_tokens': True,
        },
        'worker_pins': {
            'expected_worker_id': worker_id,
            'expected_machine_id': machine_id,
            'expected_manifest_sha256': manifest_sha,
            'pinned_ssh_host_key_sha256': ssh_pin,
        },
        'network_isolation_trust': {
            'expected_network_perimeter_id': perimeter_id,
            'proxmox_mgmt_cidr': mgmt_cidr,
            'trusted_verifier_public_key_path': '/home/operator/.config/rehkc/verifier-trust/isolation-verifier.pub.pem',
            'trusted_verifier_public_key_sha256': verifier_pub_sha,
            'require_live_probe': True,
        },
    }

    if fam == 'linux':
        srv_root = '/var/lib/ankare-lab-worker/state'
        tls_cert = '/etc/ankare-lab-worker/tls/worker.crt'
        tls_key = '/etc/ankare-lab-worker/tls/worker.key'
        tok_file = '/etc/ankare-lab-worker/keys/operator.hmac.key'
        ver_pub_path = '/etc/ankare-lab-worker/trust/isolation-verifier.pub.pem'
        be_ready = {
            'backend_entry': 'linux_static_backend',
            'linux_static_only': True,
            'typed_posix_argv': True,
            'mandatory_network_isolation_for_mutating_ops': True,
        }
    else:
        srv_root = r'C:\ProgramData\AnkaRe-TrustedWorker\state'
        tls_cert = r'C:\ProgramData\AnkaRe-TrustedWorker\tls\worker.crt'
        tls_key = r'C:\ProgramData\AnkaRe-TrustedWorker\tls\worker.key'
        tok_file = r'C:\ProgramData\AnkaRe-TrustedWorker\keys\operator.hmac.key'
        ver_pub_path = r'C:\ProgramData\AnkaRe-TrustedWorker\trust\isolation-verifier.pub.pem'
        be_ready = {
            'backend_entry': 'windows_backend',
            'powershell_encoded_command_only': True,
            'no_command_string_interpolation': True,
            'scm_service_isolation_ready': True,
            'mandatory_network_isolation_for_mutating_ops': True,
        }

    server_config = {
        'schema': TRUSTED_WORKER_SERVER_SCHEMA,
        'exemplar_only': True,
        'offline_preflight_only': True,
        'deployed': False,
        'root': srv_root,
        'endpoint': endpoint,
        'tls_cert': tls_cert,
        'tls_key': tls_key,
        'target_vm_guard': copy.deepcopy(vm_guard),
        'trusted_verifier_public_key_path': ver_pub_path,
        'trusted_verifier_public_key_sha256': verifier_pub_sha,
        'clients': {
            'operator': {
                'token_file': tok_file,
                'realm': 'operator',
                'targets': ['0' * 64],
                'operations': list(GUEST_OPERATIONS),
                'privileges': ['user', 'guest_full'],
            },
        },
        'guest_privilege': {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
            'guest_os_family': fam,
            'pinned_machine_id': machine_id,
            'pinned_ssh_host_key_sha256': ssh_pin,
            'execution_root': None,
            'network_isolation': {
                'expected_network_perimeter_id': perimeter_id,
                'proxmox_mgmt_cidr': mgmt_cidr,
            },
            'elevation': {
                'authorized': False,
            },
        },
        'receipt_renewal_policy': {
            'min_ttl_seconds': 300,
            'default_ttl_seconds': DEFAULT_LIVE_RECEIPT_TTL_SECONDS,
            'max_ttl_seconds': MAX_LIVE_RECEIPT_TTL_SECONDS,
            'renew_before_expiry_seconds': 180,
            'static_manifest_invariant': True,
        },
        'revocation_and_audit_policy': {
            'durable_sqlite_synchronous': 'FULL',
            'session_bound_tokens': True,
            'fail_closed_corrupt_audit': True,
            'reconcile_queued_guest_ops_on_restart': True,
            'rollback_guaranteed': False,
        },
        'backend_readiness': be_ready,
    }

    return {
        'guest_os_family': fam,
        'authority_mode': LAB_AUTHORITY_MODE_ADVANCED_ATTESTED,
        'enrollment': validate_trusted_guest_worker_enrollment(enrollment),
        'server_config': validate_trusted_guest_worker_server_config(server_config),
        'lab_transport_profile_preview': build_lab_transport_profile_from_trusted_enrollment(enrollment),
        'required_operator_approvals': copy.deepcopy(list(REQUIRED_FUTURE_OPERATOR_APPROVALS)),
    }


# ---------------------------------------------------------------------------
# Stage 6E-R2 Default Simple Disposable-LAB Full-Guest Model (NO external verifier/HSM/receipt ceremony)
# ---------------------------------------------------------------------------

DISPOSABLE_LAB_OPERATOR_APPROVALS = (
    {
        'approval_id': 'A_DISPOSABLE_GUEST_VM',
        'title': 'Tek Kullanımlık Konuk VM Klonu / Seçimi (Asla VM114, Asla Orijinal VM116)',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Operatör açıkça tek kullanımlık bir Linux veya Windows test VM klonu belirler. '
            'VM114 (REMnux/Codex LAB) ve orijinal VM116 kalıcı olarak yasaktır. '
            'Snapshot/geri alma garanti edilmez (rollback_guaranteed=False).'
        ),
    },
    {
        'approval_id': 'B_PROXMOX_NETWORK_SEPARATION',
        'title': 'Basit Proxmox Ağ/VLAN/Güvenlik Duvarı Ayrımı (Host-Pivot Riski Sınırı)',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Gerçek host/VM ayrımı yazılım makbuzuna değil Proxmox köprü/VLAN/güvenlik duvarı '
            'kurallarına dayanır (konuk alt ağından proxmox_mgmt_cidr, :8006, :22 ve Kubuntu '
            'operatör makinesine erişim engelli; paylaşılan host dizini, host soketi, Proxmox API '
            'belirteci veya passthrough aygıtı varsayılan olarak bağlanmaz). Çekirdek/hipervizör '
            'kaçışına karşı desteklenmeyen garanti verilmez.'
        ),
    },
    {
        'approval_id': 'C_DISPOSABLE_WORKER_AND_SINGLE_GUI_TOGGLE',
        'title': 'Tek Kullanımlık Konuk Worker (TLS+HMAC) + Görev Başına Tek GUI Onayı',
        'requires_explicit_operator_approval': True,
        'snapshot_or_rollback_promised': False,
        'notes': (
            'Konuk VM içinde authority_mode=disposable_lab_full_guest ve disposable_guest_confirmed=True '
            'ile Worker başlatılır; harici Ed25519 doğrulayıcı/HSM/imzalı makbuz/tekrar defteri gerekmez. '
            'AnkaRe GUI içinde tek "Bu LAB içinde tam yetki" seçimiyle o konukta tam root/Admin yetkisi '
            'açılır; varsayılan KAPALI, tek tıkla iptal edilebilir ve 0600 denetim kaydı tutulur.'
        ),
    },
)


def validate_disposable_lab_full_guest_enrollment(doc: dict, *, protected_identities: dict | None = None) -> dict:
    """Validate offline enrollment for the default simple Disposable-LAB Full-Guest model (NO external verifier/receipt ceremony)."""
    if not isinstance(doc, dict):
        raise PrivilegeDenied('invalid_worker_enrollment', 'Disposable LAB Worker kayıt belgesi sözlük olmalıdır')
    _assert_secret_free_config(doc)

    schema = doc.get('schema')
    if schema in ('rea.lab-ssh-client/1', PERMANENT_SCHEMA):
        raise PrivilegeDenied(
            'legacy_ssh_profile_not_trusted_worker',
            f'Mevcut {schema!r} (ör. VM116 hash-only profili) tek kullanımlık tam-yetki konuk Worker kaydı değildir',
        )
    if schema != DISPOSABLE_LAB_ENROLLMENT_SCHEMA:
        raise PrivilegeDenied(
            'invalid_worker_enrollment',
            f'Beklenen şema {DISPOSABLE_LAB_ENROLLMENT_SCHEMA!r}, alınan {schema!r}',
        )
    if doc.get('authority_mode') != LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
        raise PrivilegeDenied(
            'invalid_authority_mode',
            f'authority_mode yalnız {LAB_AUTHORITY_MODE_DISPOSABLE_FULL!r} olmalıdır',
        )

    fam = str(doc.get('guest_os_family') or '').strip().lower()
    if fam not in ('linux', 'windows'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS ailesi: {doc.get("guest_os_family")!r}')
    if doc.get('transport_kind') != 'worker_hmac_rpc':
        raise PrivilegeDenied('unsupported_transport', 'Tek kullanımlık konuk Worker kaydı worker_hmac_rpc taşımalıdır')

    net_b = doc.get('proxmox_network_boundary')
    if not isinstance(net_b, dict):
        raise PrivilegeDenied('missing_proxmox_network_boundary', 'proxmox_network_boundary bloğu zorunludur')
    cidr = net_b.get('proxmox_mgmt_cidr')
    if not isinstance(cidr, str):
        raise PrivilegeDenied('network_isolation_perimeter_invalid', 'proxmox_mgmt_cidr gerekli')
    _, ep_ip, _ = _validate_https_endpoint(doc.get('endpoint', ''), cidr)
    if net_b.get('no_shared_host_dirs') is not True or net_b.get('no_proxmox_api_tokens') is not True:
        raise PrivilegeDenied(
            'unsafe_host_boundary',
            'Tek kullanımlık LAB kaydı paylaşılan host dizini ve Proxmox API belirteci olmadığını beyan etmelidir',
        )

    tls = doc.get('tls_pinning')
    if not isinstance(tls, dict):
        raise PrivilegeDenied('missing_tls_pinning', 'tls_pinning bloğu zorunludur')
    _validate_abs_path(tls.get('ca_file'), 'tls_pinning.ca_file', guest_os_family='linux')
    for k in ('ca_cert_sha256', 'server_cert_sha256'):
        if not isinstance(tls.get(k), str) or not _HEX64.fullmatch(tls[k]):
            raise PrivilegeDenied('invalid_tls_pin', f'Geçerli 64-hex {k} pini gerekli')
    if tls.get('min_tls_version') not in ('TLSv1.2', 'TLSv1.3'):
        raise PrivilegeDenied('invalid_tls_pin', 'min_tls_version TLSv1.2 veya TLSv1.3 olmalıdır')

    hmac_cfg = doc.get('hmac_auth')
    if not isinstance(hmac_cfg, dict):
        raise PrivilegeDenied('missing_hmac_auth', 'hmac_auth bloğu zorunludur')
    if not isinstance(hmac_cfg.get('client_id'), str) or not _SAFE_CLIENT_ID_RE.fullmatch(hmac_cfg['client_id']):
        raise PrivilegeDenied('invalid_hmac_auth', 'Geçerli hmac_auth.client_id gerekli')
    _validate_abs_path(hmac_cfg.get('token_file'), 'hmac_auth.token_file', guest_os_family='linux')
    if hmac_cfg.get('session_bound_tokens') is not True:
        raise PrivilegeDenied('session_binding_required', 'hmac_auth.session_bound_tokens=True zorunludur')

    pins = doc.get('worker_pins')
    if not isinstance(pins, dict):
        raise PrivilegeDenied('missing_worker_pins', 'worker_pins bloğu zorunludur')
    for k in ('expected_worker_id', 'expected_machine_id'):
        if not isinstance(pins.get(k), str) or not _HEX32.fullmatch(pins[k]) or pins[k] == 'local':
            raise PrivilegeDenied('invalid_worker_pins', f'Geçerli 32-hex {k} gerekli')
    if not isinstance(pins.get('expected_manifest_sha256'), str) or not _HEX64.fullmatch(pins['expected_manifest_sha256']):
        raise PrivilegeDenied('invalid_worker_pins', 'Geçerli 64-hex static expected_manifest_sha256 gerekli')
    ssh_pin = pins.get('pinned_ssh_host_key_sha256')
    if ssh_pin is not None and (not isinstance(ssh_pin, str) or not _SSH_FP_RE.fullmatch(ssh_pin)):
        raise PrivilegeDenied('invalid_worker_pins', 'Geçersiz pinned_ssh_host_key_sha256')

    _validate_target_vm_guard(
        doc.get('target_vm_guard'),
        endpoint_ip=ep_ip,
        machine_id=pins['expected_machine_id'],
        worker_id=pins['expected_worker_id'],
        ssh_pin=ssh_pin,
        protected_identities=protected_identities,
    )
    return copy.deepcopy(doc)


def validate_disposable_lab_full_guest_server_config(doc: dict, *, protected_identities: dict | None = None) -> dict:
    """Validate offline guest-side server config for the default simple Disposable-LAB Full-Guest model."""
    if not isinstance(doc, dict):
        raise PrivilegeDenied('invalid_worker_server_config', 'Disposable LAB Worker sunucu yapılandırması sözlük olmalıdır')
    _assert_secret_free_config(doc)

    if doc.get('schema') != DISPOSABLE_LAB_SERVER_SCHEMA:
        raise PrivilegeDenied(
            'invalid_worker_server_config',
            f'Beklenen şema {DISPOSABLE_LAB_SERVER_SCHEMA!r}, alınan {doc.get("schema")!r}',
        )

    gp = doc.get('guest_privilege')
    if not isinstance(gp, dict) or gp.get('schema') != GUEST_PRIVILEGE_PROFILE_SCHEMA:
        raise PrivilegeDenied('invalid_guest_privilege_profile', 'Geçerli rea.lab-guest-privilege-profile/1 gerekli')
    if gp.get('authority_mode') != LAB_AUTHORITY_MODE_DISPOSABLE_FULL:
        raise PrivilegeDenied(
            'invalid_authority_mode',
            f'guest_privilege.authority_mode yalnız {LAB_AUTHORITY_MODE_DISPOSABLE_FULL!r} olmalıdır',
        )
    if gp.get('disposable_guest_confirmed') is not True:
        raise PrivilegeDenied(
            'disposable_guest_unconfirmed',
            'guest_privilege.disposable_guest_confirmed=True zorunludur',
        )
    fam = str(gp.get('guest_os_family') or '').strip().lower()
    if fam not in ('linux', 'windows'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS: {gp.get("guest_os_family")!r}')
    if gp.get('host_role') != ALLOWED_TRUSTED_GUEST_HOST_ROLE:
        raise PrivilegeDenied('untrusted_host_role', f'host_role yalnız {ALLOWED_TRUSTED_GUEST_HOST_ROLE!r} olabilir')
    if gp.get('enabled') not in (True, False):
        raise PrivilegeDenied('invalid_guest_privilege_profile', 'guest_privilege.enabled bool olmalıdır')
    if not isinstance(gp.get('pinned_machine_id'), str) or not _HEX32.fullmatch(gp['pinned_machine_id']):
        raise PrivilegeDenied('invalid_machine_pin', 'Geçerli 32-hex pinned_machine_id gerekli')
    if gp.get('execution_root') is not None:
        raise PrivilegeDenied(
            'execution_root_forbidden_in_live_server_config',
            'Canlı üretim Worker sunucu yapılandırmasında execution_root None olmalıdır',
        )
    elev = gp.get('elevation')
    if not isinstance(elev, dict) or type(elev.get('authorized')) is not bool:
        raise PrivilegeDenied('invalid_elevation_profile', 'guest_privilege.elevation.authorized bool olmalıdır')
    if elev['authorized'] and (not elev.get('credential_source') or not elev.get('account')):
        raise PrivilegeDenied('invalid_elevation_profile', 'Yetkili elevation için credential_source ve account gerekli')

    _validate_abs_path(doc.get('root'), 'root', guest_os_family=fam)
    _validate_abs_path(doc.get('tls_cert'), 'tls_cert', guest_os_family=fam)
    _validate_abs_path(doc.get('tls_key'), 'tls_key', guest_os_family=fam)

    net_b = doc.get('proxmox_network_boundary')
    if not isinstance(net_b, dict):
        raise PrivilegeDenied('missing_proxmox_network_boundary', 'proxmox_network_boundary bloğu zorunludur')
    _, ep_ip, _ = _validate_https_endpoint(doc.get('endpoint', ''), net_b.get('proxmox_mgmt_cidr', ''))

    _validate_target_vm_guard(
        doc.get('target_vm_guard'),
        endpoint_ip=ep_ip,
        machine_id=gp['pinned_machine_id'],
        ssh_pin=gp.get('pinned_ssh_host_key_sha256'),
        protected_identities=protected_identities,
    )

    clients = doc.get('clients')
    if not isinstance(clients, dict) or not clients:
        raise PrivilegeDenied('invalid_worker_server_config', 'En az bir HMAC istemcisi tanımlanmalıdır')
    for cname, cgrant in clients.items():
        if not isinstance(cname, str) or not _SAFE_CLIENT_ID_RE.fullmatch(cname) or not isinstance(cgrant, dict):
            raise PrivilegeDenied('invalid_worker_server_config', f'Geçersiz istemci tanımı: {cname!r}')
        _validate_abs_path(cgrant.get('token_file'), f'clients.{cname}.token_file', guest_os_family=fam)
        ops = cgrant.get('operations')
        if not isinstance(ops, list) or not ops:
            raise PrivilegeDenied('invalid_worker_server_config', f'İstemci {cname!r} operations listesi boş olamaz')
        if gp['enabled'] and any(op.startswith('lab.guest.') for op in ops):
            if 'guest_full' not in (cgrant.get('privileges') or ()):
                raise PrivilegeDenied('invalid_worker_server_config', 'lab.guest.* için guest_full ayrıcalığı gerekli')

    rev = doc.get('revocation_and_audit_policy')
    if not isinstance(rev, dict):
        raise PrivilegeDenied('missing_revocation_policy', 'revocation_and_audit_policy bloğu zorunludur')
    if (rev.get('durable_sqlite_synchronous') != 'FULL'
            or rev.get('session_bound_tokens') is not True
            or rev.get('fail_closed_corrupt_audit') is not True
            or rev.get('reconcile_queued_guest_ops_on_restart') is not True
            or rev.get('rollback_guaranteed') is not False):
        raise PrivilegeDenied('invalid_revocation_policy', 'Kalıcı FULL senkron iptal/oturum/geri-alma politikası eksik')

    be = doc.get('backend_readiness')
    if not isinstance(be, dict):
        raise PrivilegeDenied('missing_backend_readiness', 'backend_readiness bloğu zorunludur')
    if fam == 'linux':
        if be.get('backend_entry') != 'linux_static_backend' or be.get('typed_posix_argv') is not True:
            raise PrivilegeDenied('invalid_backend_readiness', 'Linux konuk backend_readiness linux_static_backend + typed_posix_argv gerektirir')
    else:
        if (be.get('backend_entry') != 'windows_backend'
                or be.get('powershell_encoded_command_only') is not True
                or be.get('no_command_string_interpolation') is not True):
            raise PrivilegeDenied(
                'invalid_backend_readiness',
                'Windows konuk backend_readiness windows_backend + powershell_encoded_command_only gerektirir',
            )

    return copy.deepcopy(doc)


def build_disposable_lab_full_guest_exemplar(guest_os_family: str = 'linux') -> dict:
    """Return a validated, secret-free placeholder exemplar for the simple default Disposable-LAB Full-Guest model."""
    fam = str(guest_os_family or '').strip().lower()
    if fam not in ('linux', 'windows'):
        raise PrivilegeDenied('unsupported_guest_os', f'Desteklenmeyen konuk OS ailesi: {guest_os_family!r}')

    worker_id = ('5' if fam == 'linux' else '6') * 32
    machine_id = ('7' if fam == 'linux' else '8') * 32
    manifest_sha = ('9' if fam == 'linux' else 'a') * 64
    ca_sha = '3' * 64
    srv_sha = '4' * 64
    vmid = 214 if fam == 'linux' else 216
    guest_ip = '10.99.20.14' if fam == 'linux' else '10.99.20.16'
    mgmt_cidr = '10.10.0.0/24'
    endpoint = f'https://{guest_ip}:8443/rpc'

    vm_guard = {
        'vmid': vmid,
        'label': f'disposable-{fam}-lab-placeholder',
        'disposable': True,
        'vm114_untouched': True,
        'original_vm116_untouched': True,
        'rollback_guaranteed': False,
    }
    net_boundary = {
        'proxmox_mgmt_cidr': mgmt_cidr,
        'host_isolation_model': 'proxmox_network_and_vm_boundary_only',
        'software_attestation_required': False,
        'no_shared_host_dirs': True,
        'no_host_sockets': True,
        'no_proxmox_api_tokens': True,
        'no_passthrough_devices': True,
        'vm_escape_guarantee': False,
    }

    enrollment = {
        'schema': DISPOSABLE_LAB_ENROLLMENT_SCHEMA,
        'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
        'exemplar_only': True,
        'offline_preflight_only': True,
        'deployed': False,
        'guest_os_family': fam,
        'transport_kind': 'worker_hmac_rpc',
        'endpoint': endpoint,
        'target_vm_guard': copy.deepcopy(vm_guard),
        'proxmox_network_boundary': copy.deepcopy(net_boundary),
        'tls_pinning': {
            'ca_file': f'/etc/ankare-lab/pki/{fam}-disposable-ca.crt',
            'ca_cert_sha256': ca_sha,
            'server_cert_sha256': srv_sha,
            'min_tls_version': 'TLSv1.3',
        },
        'hmac_auth': {
            'client_id': 'operator',
            'token_file': f'/home/operator/.config/rehkc/lab-enrollments/{fam}-disposable-hmac.key',
            'session_bound_tokens': True,
        },
        'worker_pins': {
            'expected_worker_id': worker_id,
            'expected_machine_id': machine_id,
            'expected_manifest_sha256': manifest_sha,
        },
    }

    if fam == 'linux':
        srv_root = '/var/lib/ankare-lab-worker/state'
        tls_cert = '/etc/ankare-lab-worker/tls/worker.crt'
        tls_key = '/etc/ankare-lab-worker/tls/worker.key'
        tok_file = '/etc/ankare-lab-worker/keys/operator.hmac.key'
        elev_cfg = {'authorized': True, 'credential_source': 'guest_sudoers_nopasswd', 'account': 'root'}
        be_ready = {
            'backend_entry': 'linux_static_backend',
            'linux_static_only': True,
            'typed_posix_argv': True,
            'external_verifier_required': False,
        }
    else:
        srv_root = r'C:\ProgramData\AnkaRe-DisposableWorker\state'
        tls_cert = r'C:\ProgramData\AnkaRe-DisposableWorker\tls\worker.crt'
        tls_key = r'C:\ProgramData\AnkaRe-DisposableWorker\tls\worker.key'
        tok_file = r'C:\ProgramData\AnkaRe-DisposableWorker\keys\operator.hmac.key'
        elev_cfg = {'authorized': True, 'credential_source': 'windows_service_admin_context', 'account': 'Administrator'}
        be_ready = {
            'backend_entry': 'windows_backend',
            'powershell_encoded_command_only': True,
            'no_command_string_interpolation': True,
            'external_verifier_required': False,
        }

    server_config = {
        'schema': DISPOSABLE_LAB_SERVER_SCHEMA,
        'exemplar_only': True,
        'offline_preflight_only': True,
        'deployed': False,
        'root': srv_root,
        'endpoint': endpoint,
        'tls_cert': tls_cert,
        'tls_key': tls_key,
        'target_vm_guard': copy.deepcopy(vm_guard),
        'proxmox_network_boundary': copy.deepcopy(net_boundary),
        'clients': {
            'operator': {
                'token_file': tok_file,
                'realm': 'operator',
                'targets': ['0' * 64],
                'operations': list(GUEST_OPERATIONS),
                'privileges': ['user', 'guest_full'],
            },
        },
        'guest_privilege': {
            'schema': GUEST_PRIVILEGE_PROFILE_SCHEMA,
            'enabled': True,
            'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
            'disposable_guest_confirmed': True,
            'host_role': ALLOWED_TRUSTED_GUEST_HOST_ROLE,
            'guest_os_family': fam,
            'pinned_machine_id': machine_id,
            'execution_root': None,
            'elevation': elev_cfg,
        },
        'revocation_and_audit_policy': {
            'durable_sqlite_synchronous': 'FULL',
            'session_bound_tokens': True,
            'fail_closed_corrupt_audit': True,
            'reconcile_queued_guest_ops_on_restart': True,
            'rollback_guaranteed': False,
        },
        'backend_readiness': be_ready,
    }

    return {
        'guest_os_family': fam,
        'authority_mode': LAB_AUTHORITY_MODE_DISPOSABLE_FULL,
        'live_lab_status': 'BLOCKED_FOR_LIVE_ACCEPTANCE',
        'enrollment': validate_disposable_lab_full_guest_enrollment(enrollment),
        'server_config': validate_disposable_lab_full_guest_server_config(server_config),
        'lab_transport_profile_preview': build_lab_transport_profile_from_trusted_enrollment(enrollment),
        'required_operator_approvals': copy.deepcopy(list(DISPOSABLE_LAB_OPERATOR_APPROVALS)),
    }
