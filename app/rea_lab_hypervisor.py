"""Read-only hypervisor inventory adapters for AnkaRe LAB connections.

Architectural boundary:
- A hypervisor adapter (currently Proxmox VE only) describes *where a VM runs*
  using strictly read-only inventory/status GET endpoints.
- Analysis operations are NEVER performed through the hypervisor API; they run
  strictly over the separately authenticated, pinned AnkaRe LAB Worker.
- No mutating hypervisor endpoints (start, stop, reboot, shutdown, snapshot,
  clone, delete, migrate, guest exec, host shell) exist on this interface.
"""
from dataclasses import dataclass
import hashlib
import hmac
import http.client
import ipaddress
import math
import re
import socket
import ssl
import threading
import time
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

from rea_mcp_http import McpError, decode_json

SUPPORTED_PROVIDERS = ('proxmox',)
DEFAULT_PROXMOX_PORT = 8006
DEFAULT_TIMEOUT_SECONDS = 8.0
MIN_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

_NODE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
_TOKEN_ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32}![A-Za-z0-9._-]{1,64}$')
_HOST_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
_READONLY_PATH_ALLOWLIST = (
    re.compile(r'^/version$'),
    re.compile(r'^/cluster/resources\?type=vm$'),
    re.compile(r'^/nodes$'),
    re.compile(r'^/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/qemu$'),
    re.compile(r'^/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/qemu/[1-9][0-9]{0,8}/status/current$'),
)
_PVE_TOKEN_PATTERN = re.compile(r'PVEAPIToken=[^\s\'";,]+', re.IGNORECASE)
_AUTH_HEADER_PATTERN = re.compile(r'Authorization\s*:\s*[^\r\n]+', re.IGNORECASE)


class HypervisorError(RuntimeError):
    """Base error for read-only hypervisor connections; messages are secret-redacted."""


class HypervisorTlsError(HypervisorError):
    """TLS verification failure or SHA-256 certificate pin mismatch."""


class HypervisorAuthError(HypervisorError):
    """Authentication rejected (e.g. HTTP 401)."""


class HypervisorPermissionError(HypervisorError):
    """Authenticated but lacking read-only inventory permission (e.g. HTTP 403 / VM.Audit)."""


class HypervisorProtocolError(HypervisorError):
    """Malformed response, redirect, oversized payload, or disallowed endpoint."""


class HypervisorTimeoutError(HypervisorError):
    """Connection or read deadline expired."""


def redact_secrets(text, secrets=()):
    """Remove any API token secrets or Authorization headers from diagnostics."""
    out = '' if text is None else str(text)
    for secret in secrets or ():
        if isinstance(secret, str) and len(secret) >= 3:
            out = out.replace(secret, '<redacted>')
    out = _PVE_TOKEN_PATTERN.sub('PVEAPIToken=<redacted>', out)
    out = _AUTH_HEADER_PATTERN.sub('Authorization: <redacted>', out)
    return out


def normalize_sha256_fingerprint(raw):
    """Validate and canonicalize a SHA-256 certificate fingerprint as AA:BB:...:FF."""
    if not isinstance(raw, str):
        raise ValueError('SHA-256 sertifika parmak izi metin olmalı')
    cleaned = raw.strip()
    if cleaned.lower().startswith('sha256:'):
        cleaned = cleaned[7:].strip()
    hex_only = re.sub(r'[:\s-]+', '', cleaned)
    if not re.fullmatch(r'[0-9a-fA-F]{64}', hex_only):
        raise ValueError('Geçerli 64 karakterlik SHA-256 sertifika parmak izi gerekli')
    upper = hex_only.upper()
    return ':'.join(upper[i:i + 2] for i in range(0, 64, 2))


def validate_node_name(node):
    if not isinstance(node, str) or not _NODE_RE.fullmatch(node):
        raise ValueError('Geçersiz Proxmox node adı')
    return node


def validate_vmid(vmid):
    if type(vmid) is bool or not isinstance(vmid, int) or not 1 <= vmid <= 999999999:
        raise ValueError('Geçersiz Proxmox VMID')
    return vmid


def _validate_host(host):
    if not host or len(host) > 253 or any(ord(c) <= 32 or ord(c) >= 127 for c in host):
        raise ValueError('Geçersiz Proxmox sunucu adresi')
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        lower = host.rstrip('.').lower()
        if not lower or not _HOST_RE.fullmatch(lower):
            raise ValueError('Geçersiz Proxmox alan adı veya IP adresi')
        return lower, False
    target = getattr(addr, 'ipv4_mapped', None) or addr
    if target.is_unspecified or target.is_multicast or target.is_link_local or (target.is_reserved and not target.is_loopback):
        raise ValueError('Güvensiz veya desteklenmeyen hedef IP adresi reddedildi')
    return str(addr), addr.version == 6


def normalize_proxmox_endpoint(raw):
    """Validate and normalize a Proxmox VE HTTPS endpoint (default port 8006).

    Accepts 'https://host', 'https://host:8006', 'host', or 'host:8006'.
    Refuses http://, userinfo, paths, query strings, fragments, and unsafe hosts.
    """
    if not isinstance(raw, str):
        raise ValueError('Proxmox adresi gerekli')
    text = raw.strip()
    if not text or any(ord(c) <= 32 or ord(c) >= 127 for c in text):
        raise ValueError('Proxmox adresi boşluk veya kontrol karakteri içeremez')
    if '://' not in text:
        text = 'https://' + text
    parsed = urlsplit(text)
    if parsed.scheme.lower() != 'https':
        raise ValueError('Proxmox bağlantısı yalnızca HTTPS destekler')
    if parsed.username is not None or parsed.password is not None or '@' in parsed.netloc:
        raise ValueError('Proxmox adresinde kullanıcı adı/parola bilgisi bulunamaz')
    if parsed.path not in ('', '/') or parsed.query or parsed.fragment:
        raise ValueError('Proxmox adresi yalnızca https://sunucu:port biçiminde olmalı (yol veya sorgu içermemeli)')
    if not parsed.hostname:
        raise ValueError('Proxmox sunucu adı eksik')
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError('Geçersiz Proxmox port numarası') from exc
    port = DEFAULT_PROXMOX_PORT if port is None else port
    if not 1 <= port <= 65535:
        raise ValueError('Proxmox portu 1-65535 aralığında olmalı')
    host, is_ipv6 = _validate_host(parsed.hostname)
    host_display = f'[{host}]' if is_ipv6 else host
    return f'https://{host_display}:{port}', host, port


def validate_proxmox_token_id(token_id):
    if not isinstance(token_id, str):
        raise ValueError('Proxmox API Token ID gerekli')
    value = token_id.strip()
    if not _TOKEN_ID_RE.fullmatch(value) or '=' in value or 'pveapitoken' in value.lower():
        raise ValueError('Proxmox API Token ID "kullanici@realm!tokenadi" biçiminde olmalı')
    return value


def validate_proxmox_token_secret(token_secret):
    if not isinstance(token_secret, str):
        raise ValueError('Proxmox API Token gizli anahtarı gerekli')
    value = token_secret.strip()
    if not 4 <= len(value) <= 256 or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        raise ValueError('Geçersiz Proxmox API Token gizli anahtarı biçimi')
    if value.lower().startswith('pveapitoken='):
        raise ValueError('Yalnızca token gizli anahtar değerini girin (PVEAPIToken= öneki olmadan)')
    return value


class ProxmoxCredentials:
    """In-memory Proxmox API token credentials whose repr/str never leaks the secret."""

    __slots__ = ('token_id', '_token_secret')

    def __init__(self, token_id, token_secret):
        self.token_id = validate_proxmox_token_id(token_id)
        self._token_secret = validate_proxmox_token_secret(token_secret)

    def authorization_header(self):
        return f'PVEAPIToken={self.token_id}={self._token_secret}'

    def secret_values(self):
        return (self._token_secret, self.authorization_header())

    def __repr__(self):
        return f'ProxmoxCredentials(token_id={self.token_id!r}, token_secret=<redacted>)'

    __str__ = __repr__


@dataclass(frozen=True)
class TlsTrustConfig:
    """Strict TLS verification configuration; verify=False is intentionally absent."""

    mode: str = 'system_ca'
    ca_file: str | None = None
    fingerprint_sha256: str | None = None

    def __post_init__(self):
        if self.mode not in ('system_ca', 'pinned_sha256'):
            raise ValueError('TLS güven modu yalnızca "system_ca" veya "pinned_sha256" olabilir')
        if self.mode == 'system_ca':
            if self.fingerprint_sha256 is not None:
                raise ValueError('system_ca modunda SHA-256 parmak izi kullanılamaz')
            if self.ca_file is not None:
                if not isinstance(self.ca_file, str) or not self.ca_file.strip() or any(ord(c) < 32 for c in self.ca_file):
                    raise ValueError('Geçersiz CA sertifika dosya yolu')
        else:
            if self.ca_file is not None:
                raise ValueError('pinned_sha256 modunda CA dosyası kullanılamaz')
            canonical_fp = normalize_sha256_fingerprint(self.fingerprint_sha256)
            object.__setattr__(self, 'fingerprint_sha256', canonical_fp)


@dataclass(frozen=True)
class HypervisorVm:
    """Normalized read-only VM inventory row."""

    provider: str
    node: str
    vmid: int
    name: str
    vm_type: str
    status: str
    template: bool = False
    uptime: int | None = None
    maxcpu: int | None = None
    maxmem: int | None = None
    raw_id: str = ''

    def to_dict(self):
        return {
            'provider': self.provider,
            'node': self.node,
            'vmid': self.vmid,
            'name': self.name,
            'vm_type': self.vm_type,
            'status': self.status,
            'template': self.template,
            'uptime': self.uptime,
            'maxcpu': self.maxcpu,
            'maxmem': self.maxmem,
            'raw_id': self.raw_id,
        }


@dataclass(frozen=True)
class HypervisorInventory:
    """Normalized read-only inventory returned by a hypervisor provider."""

    provider: str
    endpoint: str
    vms: tuple
    cluster_version: str = ''
    permission_warning: str = ''
    partial_inventory: bool = False
    lxc_count: int = 0
    source_endpoint: str = ''
    notes: tuple = ()


@runtime_checkable
class HypervisorProvider(Protocol):
    """Future-friendly minimal read-only hypervisor contract (zero mutation operations)."""

    provider_name: str
    endpoint: str

    def test_connection(self, check=lambda: None) -> dict: ...
    def list_vms(self, check=lambda: None) -> HypervisorInventory: ...
    def vm_status(self, node: str, vmid: int, check=lambda: None) -> dict: ...


def _parse_x509_der(der_bytes):
    digest_hex = hashlib.sha256(der_bytes).hexdigest().upper()
    fp = ':'.join(digest_hex[i:i + 2] for i in range(0, 64, 2))
    info = {
        'fingerprint_sha256': fp,
        'subject': '',
        'issuer': '',
        'not_before': '',
        'not_after': '',
        'sans': [],
        'serial_number': '',
        'self_signed_hint': False,
    }
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der_bytes)
        info['subject'] = cert.subject.rfc4514_string()
        info['issuer'] = cert.issuer.rfc4514_string()
        not_before = getattr(cert, 'not_valid_before_utc', None) or cert.not_valid_before
        not_after = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after
        info['not_before'] = not_before.isoformat()
        info['not_after'] = not_after.isoformat()
        info['serial_number'] = format(cert.serial_number, 'X')
        info['self_signed_hint'] = info['subject'] == info['issuer']
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = []
            for item in san_ext.value:
                sans.append(str(item.value))
            info['sans'] = sans[:16]
        except Exception:
            info['sans'] = []
    except Exception:
        pass
    return info


def fetch_peer_certificate_info(endpoint, *, timeout=6.0):
    """Perform a TLS handshake ONLY (no HTTP request, no credentials) to inspect the peer cert.

    Allows the operator to transparently verify a Proxmox self-signed certificate's
    SHA-256 fingerprint before explicitly opting into pinned_sha256 mode.
    """
    canonical_ep, host, port = normalize_proxmox_endpoint(endpoint)
    if not math.isfinite(timeout) or not MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ValueError('Geçersiz zaman aşımı değeri')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                if not der:
                    raise HypervisorTlsError('Sunucu TLS sertifikası sunmadı')
                info = _parse_x509_der(der)
                info['endpoint'] = canonical_ep
                info['host'] = host
                info['port'] = port
                return info
    except HypervisorTlsError:
        raise
    except (socket.timeout, TimeoutError) as exc:
        raise HypervisorTimeoutError(f'Sertifika inceleme zaman aşımına uğradı ({canonical_ep})') from exc
    except ssl.SSLError as exc:
        raise HypervisorTlsError('TLS el sıkışması başarısız: ' + redact_secrets(type(exc).__name__)) from None
    except OSError as exc:
        raise HypervisorError(f'Sunucuya erişilemedi ({canonical_ep}): {type(exc).__name__}') from None


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    """HTTPSConnection that enforces leaf certificate SHA-256 pin before any HTTP byte is sent."""

    def __init__(self, host, port, *, expected_sha256_hex, timeout):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._expected_sha256_hex = expected_sha256_hex.lower()
        self.verified_peer_fingerprint = None

    def connect(self):
        super().connect()
        try:
            der = self.sock.getpeercert(binary_form=True) if self.sock is not None else None
            if not der:
                raise HypervisorTlsError('Sunucu TLS sertifikası sunmadı; pin doğrulanamadı')
            actual = hashlib.sha256(der).hexdigest().lower()
            if not hmac.compare_digest(actual, self._expected_sha256_hex):
                actual_fmt = ':'.join(actual.upper()[i:i + 2] for i in range(0, 64, 2))
                raise HypervisorTlsError(
                    'Proxmox TLS sertifika parmak izi uyuşmuyor (token gönderilmedi). '
                    f'Gözlenen SHA-256: {actual_fmt}'
                )
            self.verified_peer_fingerprint = ':'.join(actual.upper()[i:i + 2] for i in range(0, 64, 2))
        except BaseException:
            self.close()
            raise


class ProxmoxLabProvider:
    """Strictly read-only Proxmox VE HTTPS API adapter for LAB VM inventory & status."""

    provider_name = 'proxmox'

    def __init__(
        self,
        endpoint,
        credentials,
        *,
        tls=None,
        timeout=DEFAULT_TIMEOUT_SECONDS,
        max_bytes=MAX_RESPONSE_BYTES,
    ):
        self.endpoint, self.host, self.port = normalize_proxmox_endpoint(endpoint)
        if not isinstance(credentials, ProxmoxCredentials):
            raise TypeError('ProxmoxCredentials gerekli')
        self._credentials = credentials
        self.tls = TlsTrustConfig() if tls is None else tls
        if not isinstance(self.tls, TlsTrustConfig):
            raise TypeError('TlsTrustConfig gerekli')
        if not math.isfinite(timeout) or not MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS:
            raise ValueError('Zaman aşımı 1-30 saniye arasında olmalı')
        if type(max_bytes) is not int or not 1024 <= max_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError('Yanıt boyut sınırı geçersiz')
        self.timeout = float(timeout)
        self.max_bytes = max_bytes
        if self.tls.mode == 'system_ca':
            ctx = ssl.create_default_context(cafile=self.tls.ca_file)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            self._ssl_context = ctx
        else:
            self._ssl_context = None

    @staticmethod
    def _validate_readonly_request(method, path):
        if method != 'GET':
            raise HypervisorProtocolError('Salt-okunur GET izin listesi: değiştirici HTTP yöntemi reddedildi')
        if (not isinstance(path, str) or any(ord(c) <= 32 or ord(c) >= 127 for c in path)
                or '..' in path or '%' in path):
            raise HypervisorProtocolError('Salt-okunur Proxmox API yolu geçersiz')
        if not any(pattern.fullmatch(path) for pattern in _READONLY_PATH_ALLOWLIST):
            raise HypervisorProtocolError('İzin listesi dışındaki Proxmox API uç noktası reddedildi')

    def _open_connection(self):
        if self.tls.mode == 'pinned_sha256':
            expected_hex = self.tls.fingerprint_sha256.replace(':', '').lower()
            return _PinnedHttpsConnection(
                self.host,
                self.port,
                expected_sha256_hex=expected_hex,
                timeout=self.timeout,
            )
        return http.client.HTTPSConnection(
            self.host,
            self.port,
            timeout=self.timeout,
            context=self._ssl_context,
        )

    def _request(self, method, path, check=lambda: None):
        self._validate_readonly_request(method, path)
        check()
        secrets = self._credentials.secret_values()
        connection = self._open_connection()
        done = threading.Event()
        failures = []
        sockets = []
        started = time.monotonic()

        def watchdog():
            while not done.wait(0.05):
                try:
                    check()
                    if time.monotonic() - started >= self.timeout:
                        raise HypervisorTimeoutError(
                            f'Proxmox API isteği zaman aşımına uğradı ({self.timeout:.0f} sn)'
                        )
                except Exception as exc:
                    failures.append(exc)
                    sock = sockets[0] if sockets else connection.sock
                    if sock is not None:
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                    return

        watcher = threading.Thread(target=watchdog, name='rea-pve-lab-watchdog', daemon=True)
        watcher.start()
        try:
            connection.connect()
            if connection.sock is not None:
                sockets.append(connection.sock)
                remaining = max(0.05, self.timeout - (time.monotonic() - started))
                connection.sock.settimeout(remaining)
            if failures:
                raise failures[0]
            headers = {
                'Authorization': self._credentials.authorization_header(),
                'Accept': 'application/json',
                'User-Agent': 'AnkaRe-LAB-ReadOnly/1',
                'Connection': 'close',
            }
            connection.request('GET', '/api2/json' + path, None, headers)
            response = connection.getresponse()
            if 300 <= response.status < 400:
                raise HypervisorProtocolError(
                    f'Proxmox HTTP yönlendirmesi (HTTP {response.status}) güvenlik politikası gereği reddedildi'
                )
            raw = response.read(self.max_bytes + 1)
            if failures:
                raise failures[0]
            check()
            if len(raw) > self.max_bytes:
                raise HypervisorProtocolError('Proxmox yanıt boyutu üst sınırı aşıldı')
            if response.status == 401:
                raise HypervisorAuthError(
                    'Proxmox kimlik doğrulaması reddedildi (HTTP 401): Token ID veya gizli anahtar geçersiz.'
                )
            if response.status == 403:
                raise HypervisorPermissionError(
                    'Proxmox yetki hatası (HTTP 403): API token en az salt-okunur VM.Audit iznine sahip olmalı '
                    '(Privilege Separation açıksa token rolüne de VM.Audit atanmalıdır).'
                )
            if response.status != 200:
                raise HypervisorProtocolError(f'Proxmox API beklenmeyen HTTP durumu döndürdü: HTTP {response.status}')
            try:
                envelope = decode_json(raw.decode('utf-8', 'strict'))
            except (UnicodeDecodeError, ValueError, McpError):
                raise HypervisorProtocolError('Proxmox API geçersiz JSON yanıtı döndürdü') from None
            if not isinstance(envelope, dict) or 'data' not in envelope:
                raise HypervisorProtocolError('Proxmox API yanıtında beklenen "data" zarfı yok')
            return envelope['data']
        except HypervisorError:
            raise
        except (socket.timeout, TimeoutError):
            if failures and isinstance(failures[0], HypervisorError):
                raise failures[0] from None
            raise HypervisorTimeoutError(f'Proxmox API isteği zaman aşımına uğradı ({self.endpoint})') from None
        except ssl.SSLCertVerificationError as exc:
            msg = redact_secrets(getattr(exc, 'verify_message', '') or str(exc), secrets)
            raise HypervisorTlsError(
                'Proxmox TLS sertifikası doğrulanamadı (kendinden imzalı sertifikalar otomatik kabul edilmez). '
                f'Ayrıntı: {msg[:240]}'
            ) from None
        except ssl.SSLError as exc:
            msg = redact_secrets(type(exc).__name__, secrets)
            raise HypervisorTlsError(f'Proxmox TLS bağlantısı başarısız: {msg}') from None
        except OSError as exc:
            if failures:
                if isinstance(failures[0], HypervisorError):
                    raise failures[0] from None
                raise HypervisorError(redact_secrets(str(failures[0]), secrets)) from None
            raise HypervisorError(
                f'Proxmox sunucusuna bağlanılamadı ({self.endpoint}): {redact_secrets(type(exc).__name__, secrets)}'
            ) from None
        except Exception as exc:
            if failures and isinstance(failures[0], HypervisorError):
                raise failures[0] from None
            raise HypervisorError(
                'Proxmox isteği başarısız: ' + redact_secrets(type(exc).__name__, secrets)
            ) from None
        finally:
            done.set()
            try:
                connection.close()
            except Exception:
                pass
            watcher.join(timeout=1.0)

    def _safe_version(self, check):
        try:
            data = self._request('GET', '/version', check)
            if isinstance(data, dict):
                ver = data.get('version')
                rel = data.get('release')
                if isinstance(ver, str) and ver:
                    return f'PVE {ver}' + (f' (release {rel})' if isinstance(rel, str) and rel else '')
        except (HypervisorPermissionError, HypervisorProtocolError):
            return ''
        return ''

    @staticmethod
    def _normalize_vm_row(row, *, default_node=None, default_type='qemu'):
        if not isinstance(row, dict):
            return None
        vm_type = str(row.get('type') or default_type).strip().lower()
        if vm_type not in ('qemu', 'lxc'):
            return None
        node = row.get('node', default_node)
        vmid = row.get('vmid')
        if not isinstance(node, str) or not _NODE_RE.fullmatch(node):
            return None
        if type(vmid) is bool or not isinstance(vmid, int) or not 1 <= vmid <= 999999999:
            return None
        name = row.get('name')
        if not isinstance(name, str) or not name.strip():
            name = f'vm-{vmid}'
        status = row.get('status')
        if not isinstance(status, str) or not status.strip():
            status = 'unknown'
        template = bool(row.get('template'))
        uptime = row.get('uptime') if type(row.get('uptime')) is int else None
        maxcpu = row.get('maxcpu') if type(row.get('maxcpu')) is int else (
            row.get('cpus') if type(row.get('cpus')) is int else None
        )
        maxmem = row.get('maxmem') if type(row.get('maxmem')) is int else None
        raw_id = str(row.get('id') or f'{vm_type}/{vmid}')
        return HypervisorVm(
            provider='proxmox',
            node=node,
            vmid=vmid,
            name=name.strip()[:128],
            vm_type=vm_type,
            status=status.strip().lower()[:32],
            template=template,
            uptime=uptime,
            maxcpu=maxcpu,
            maxmem=maxmem,
            raw_id=raw_id[:64],
        )

    def test_connection(self, check=lambda: None):
        """Verify TLS + API token and retrieve read-only VM inventory summary."""
        inv = self.list_vms(check=check)
        return {
            'ok': True,
            'provider': self.provider_name,
            'endpoint': self.endpoint,
            'cluster_version': inv.cluster_version,
            'qemu_count': len(inv.vms),
            'lxc_count': inv.lxc_count,
            'partial_inventory': inv.partial_inventory,
            'permission_warning': inv.permission_warning,
            'source_endpoint': inv.source_endpoint,
        }

    def list_vms(self, check=lambda: None):
        """List readable QEMU VMs using read-only GET /cluster/resources?type=vm (or /nodes/{node}/qemu fallback)."""
        version = self._safe_version(check)
        source_ep = '/api2/json/cluster/resources?type=vm'
        partial = False
        warning = ''
        notes = [
            'Salt-okunur Proxmox API envanteri yalnızca bu API token’ın görebildiği VM’leri listeler (en az VM.Audit gerekir).',
            'Proxmox VM listesi veya durumu Worker kimliğini doğrulamaz; analiz için ayrı Worker enrollment doğrulaması zorunludur.',
        ]
        lxc_count = 0
        vms = []
        try:
            data = self._request('GET', '/cluster/resources?type=vm', check)
            if not isinstance(data, list):
                raise HypervisorProtocolError('Proxmox /cluster/resources yanıtı liste biçiminde değil')
            for row in data:
                item = self._normalize_vm_row(row)
                if item is None:
                    continue
                if item.vm_type == 'lxc':
                    lxc_count += 1
                    continue
                if item.vm_type == 'qemu':
                    vms.append(item)
        except HypervisorPermissionError:
            # Fallback to node-scoped read-only QEMU listing if cluster/resources is restricted.
            source_ep = '/api2/json/nodes/{node}/qemu'
            nodes_data = self._request('GET', '/nodes', check)
            if not isinstance(nodes_data, list):
                raise HypervisorProtocolError('Proxmox /nodes yanıtı liste biçiminde değil')
            denied_nodes = []
            offline_nodes = []
            readable_nodes = 0
            for nrow in nodes_data:
                if not isinstance(nrow, dict):
                    continue
                nname = nrow.get('node')
                if not isinstance(nname, str) or not _NODE_RE.fullmatch(nname):
                    continue
                if str(nrow.get('status', '')).lower() not in ('', 'online'):
                    offline_nodes.append(nname)
                    continue
                try:
                    qrows = self._request('GET', f'/nodes/{nname}/qemu', check)
                except HypervisorPermissionError:
                    denied_nodes.append(nname)
                    partial = True
                    continue
                readable_nodes += 1
                if not isinstance(qrows, list):
                    raise HypervisorProtocolError(f'Proxmox /nodes/{nname}/qemu yanıtı liste biçiminde değil')
                for qrow in qrows:
                    item = self._normalize_vm_row(qrow, default_node=nname, default_type='qemu')
                    if item is not None and item.vm_type == 'qemu':
                        vms.append(item)
            if readable_nodes == 0 and denied_nodes:
                raise HypervisorPermissionError(
                    'Proxmox yetki hatası (HTTP 403): Hiçbir düğümde QEMU VM okuma izni (VM.Audit) yok.'
                )
            if denied_nodes:
                warning = (
                    'Kısmi envanter: şu düğümlerde VM.Audit izni yok (HTTP 403): '
                    + ', '.join(sorted(denied_nodes))
                )
            if offline_nodes:
                notes.append('Çevrimdışı düğümler atlandı: ' + ', '.join(sorted(offline_nodes)))

        seen_vmids = {}
        for vm in vms:
            prev = seen_vmids.get(vm.vmid)
            if prev is not None:
                raise HypervisorProtocolError(
                    f'Proxmox envanterinde yinelenen VMID tespit edildi ({vm.vmid}: {prev} ve {vm.node}); '
                    'belirsiz VM seçimi reddedildi.'
                )
            seen_vmids[vm.vmid] = vm.node
        vms.sort(key=lambda vm: (vm.node.casefold(), vm.vmid))
        if not vms and not warning:
            partial = True
            warning = (
                'Proxmox bağlantısı doğrulandı ancak görünür QEMU VM bulunamadı. '
                'API token üzerinde Privilege Separation açıksa token’a (ve kullanıcıya) hedef VM veya /vms üzerinde '
                'en az salt-okunur VM.Audit rolü verilmiş olmalıdır; yetki nedeniyle filtrelenmiş VM’ler olabilir.'
            )
        if lxc_count:
            notes.append(f'{lxc_count} LXC kapsayıcı QEMU VM seçim listesinin dışında bırakıldı.')
        return HypervisorInventory(
            provider=self.provider_name,
            endpoint=self.endpoint,
            vms=tuple(vms),
            cluster_version=version,
            permission_warning=warning,
            partial_inventory=partial,
            lxc_count=lxc_count,
            source_endpoint=source_ep,
            notes=tuple(notes),
        )

    def vm_status(self, node, vmid, check=lambda: None):
        """Read-only current status of one explicitly selected QEMU VM."""
        node = validate_node_name(node)
        vmid = validate_vmid(vmid)
        data = self._request('GET', f'/nodes/{node}/qemu/{vmid}/status/current', check)
        if not isinstance(data, dict):
            raise HypervisorProtocolError('Proxmox VM durum yanıtı nesne biçiminde değil')
        return {
            'provider': self.provider_name,
            'endpoint': self.endpoint,
            'node': node,
            'vmid': vmid,
            'name': str(data.get('name') or f'vm-{vmid}')[:128],
            'status': str(data.get('status') or 'unknown').strip().lower()[:32],
            'qmpstatus': str(data.get('qmpstatus') or '')[:32],
            'uptime': data.get('uptime') if type(data.get('uptime')) is int else None,
            'cpus': data.get('cpus') if type(data.get('cpus')) is int else None,
            'maxmem': data.get('maxmem') if type(data.get('maxmem')) is int else None,
            'agent_enabled': bool(data.get('agent')),
        }


def create_hypervisor_provider(kind, **kwargs):
    """Future-friendly provider factory. Only Proxmox VE is implemented now."""
    if kind == 'proxmox':
        return ProxmoxLabProvider(**kwargs)
    raise NotImplementedError(f'Hypervisor sağlayıcısı henüz uygulanmadı: {kind!r}')
