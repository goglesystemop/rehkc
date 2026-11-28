"""Hardened, vendor-neutral HTTP/HTTPS transport enforcing `PHASE_1B_TRANSPORT_SECURITY_CONTRACT`.

Security invariants enforced on EVERY connection:
- Validates `ApprovedEndpointBinding` (canonical origin, base path, endpoint paths, network policy).
- Resolves DNS ONCE per connection via bounded worker pool (`BoundedDnsResolver`), validates EVERY
  returned IPv4/IPv6 address with `validate_resolved_peer_ip(..., host_kind=...)`, rejects mixed
  or unapproved answers fail-closed, connects directly to the pinned IP (zero second DNS lookup),
  and verifies `socket.getpeername()` matches `(pinned_ip, port)` BEFORE TLS or sending any bytes.
- Enforces HTTPS TLS SNI (`server_hostname=endpoint.host`), `check_hostname=True`, and
  `verify_mode=ssl.CERT_REQUIRED` (no disable switch, no insecure fallback, even with test CA).
- Ignores `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` environment variables and never
  forwards ambient credentials.
- Unconditionally rejects HTTP 3xx redirects (even same-origin) without reading/following Location.
- Resolves API secret via injected scoped `secret_resolver` ONLY AFTER connection policy, DNS,
  peer-IP pinning, and TLS handshake succeed, holding it only to construct the Authorization header.
- Enforces strict header injection checks, no arbitrary user headers, bounded response headers/body,
  bounded decompression (`gzip`/`deflate` zip-bomb defense), cancellation/deadline socket shutdown,
  and complete raw-secret redaction across all exceptions and summaries.

Honest concurrency limit:
- Python's standard library `socket.getaddrinfo` cannot be hard-cancelled mid-syscall in portable
  Python. `BoundedDnsResolver` isolates lookups in a fixed-size daemon worker pool (`max_workers=4`)
  so caller deadlines fail promptly without spawning unbounded threads.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence
import zlib

from rea_api_secrets import (
    SecretLease,
    SecretStoreError,
    redact_text,
    validate_secret_value,
)
from rea_api_url_policy import (
    ApprovedEndpointBinding,
    UrlPolicyError,
    ValidatedEndpoint,
    validate_base_url,
    validate_endpoint_path,
    validate_resolved_peer_ip,
)

DEFAULT_CONNECT_TIMEOUT_SECONDS = 15.0
DEFAULT_REQUEST_TIMEOUT_SECONDS = 60.0
DEFAULT_DNS_WORKERS = 4
MAX_RESPONSE_HEADERS = 100
MAX_RESPONSE_HEADER_BYTES = 65536
MAX_RETRY_AFTER_SECONDS = 86400
MAX_QUERY_PARAM_CHARS = 256
_SAFE_QUERY_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/~-]{1,200}$")
_SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_ALLOWED_INTERNAL_HEADERS = frozenset((
    "Accept",
    "Accept-Encoding",
    "Authorization",
    "Connection",
    "Content-Length",
    "Content-Type",
    "Host",
    "User-Agent",
))


class ApiTransportError(RuntimeError):
    """Base error for hardened API transport (guaranteed free of raw secret material)."""

    def __init__(self, code: str, message: str, *, details: Mapping[str, Any] | None = None):
        self.code = code
        self.message = message
        self.details = dict(details) if details is not None else {}
        super().__init__(f"[{code}] {message}")


class TransportPreSendError(ApiTransportError):
    """Proven pre-send failure: zero HTTP request bytes or Authorization headers were transmitted."""

    request_sent = False


class TransportSecretError(ApiTransportError):
    """Secret resolution/binding failure BEFORE any HTTP request bytes were transmitted."""

    request_sent = False

    def __init__(self, code: str, message: str, *, secret_error_code: str, details: Mapping[str, Any] | None = None):
        self.secret_error_code = secret_error_code
        super().__init__(code, message, details=details)


class TransportPostSendUnresolvedError(ApiTransportError):
    """Ambiguous post-send failure: request bytes were sent or started; outcome is unknown."""

    request_sent = True


class TransportRedirectError(ApiTransportError):
    """Definite HTTP 3xx response rejected without following Location."""

    request_sent = True

    def __init__(self, status: int, *, pinned_ip: str, elapsed_seconds: float):
        self.http_status = status
        self.pinned_ip = pinned_ip
        self.elapsed_seconds = elapsed_seconds
        super().__init__(
            "redirect_not_allowed",
            f"HTTP {status} redirect rejected unconditionally to protect bound credentials.",
            details={"http_status": status, "pinned_ip": pinned_ip, "elapsed_seconds": elapsed_seconds},
        )


@dataclass(frozen=True)
class HttpTransportResponse:
    """Bounded, sanitized response returned by `HardenedApiTransport.request`."""

    status: int
    content_type: str
    body_bytes: bytes
    body_sha256: str
    retry_after_seconds: int | None
    pinned_ip: str
    peer_port: int
    elapsed_seconds: float
    content_encoding: str | None = None
    link_header: str | None = None


class DnsResolver(Protocol):
    """Injectable deterministic DNS resolver seam for offline tests."""

    def resolve(self, host: str, port: int) -> Sequence[str]:
        ...


class SocketConnector(Protocol):
    """Injectable deterministic TCP socket connector seam for offline tests."""

    def connect(self, pinned_ip: str, port: int, family: int, timeout: float) -> socket.socket:
        ...


TlsContextFactory = Callable[[ValidatedEndpoint], ssl.SSLContext]
SecretResolverFn = Callable[[], SecretLease]


_DNS_EXECUTOR_LOCK = threading.Lock()
_DNS_EXECUTOR: ThreadPoolExecutor | None = None


def _shared_dns_executor() -> ThreadPoolExecutor:
    global _DNS_EXECUTOR
    with _DNS_EXECUTOR_LOCK:
        if _DNS_EXECUTOR is None:
            _DNS_EXECUTOR = ThreadPoolExecutor(
                max_workers=DEFAULT_DNS_WORKERS,
                thread_name_prefix="ankare-api-dns",
            )
        return _DNS_EXECUTOR


class BoundedDnsResolver:
    """Production DNS resolver using a bounded worker pool so deadlines fail promptly.

    Honest limit: Python's stdlib `socket.getaddrinfo` cannot be hard-cancelled mid-syscall;
    a timed-out lookup returns promptly to the caller while the fixed-size pool (`max_workers=4`)
    bounds concurrent DNS worker threads.
    """

    def resolve(self, host: str, port: int) -> Sequence[str]:
        infos = socket.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
        addresses: list[str] = []
        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            raw_ip = str(sockaddr[0])
            if raw_ip not in seen:
                seen.add(raw_ip)
                addresses.append(raw_ip)
        return tuple(addresses)


class PinnedSocketConnector:
    """Production TCP connector opening a socket directly to ONE validated IP literal (no second DNS lookup)."""

    def connect(self, pinned_ip: str, port: int, family: int, timeout: float) -> socket.socket:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(max(0.05, float(timeout)))
            sock.connect((pinned_ip, int(port)))
            return sock
        except BaseException:
            try:
                sock.close()
            except OSError:
                pass
            raise


def default_tls_context_factory(_endpoint: ValidatedEndpoint) -> ssl.SSLContext:
    """Create a strict TLS >= 1.2 SSLContext using system CA trust store with hostname verification."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _validate_header_pair(name: str, value: str) -> None:
    if not isinstance(name, str) or not _SAFE_HEADER_NAME_RE.fullmatch(name):
        raise TransportPreSendError("header_injection_rejected", "Invalid HTTP header name.")
    if name not in _ALLOWED_INTERNAL_HEADERS:
        raise TransportPreSendError(
            "arbitrary_headers_not_permitted",
            f"Header {name!r} is not permitted in Phase 1B transport.",
        )
    if not isinstance(value, str):
        raise TransportPreSendError("header_injection_rejected", "HTTP header value must be a string.")
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise TransportPreSendError("header_injection_rejected", "HTTP header value contains forbidden CR/LF/NUL bytes.")
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        raise TransportPreSendError("header_injection_rejected", "HTTP header value must be ASCII.") from None


def _parse_bounded_retry_after(raw_value: str | None, *, now_epoch: float | None = None) -> int | None:
    """Parse HTTP Retry-After header safely and bound it to `[0, MAX_RETRY_AFTER_SECONDS]`."""
    if not isinstance(raw_value, str):
        return None
    text = raw_value.strip()
    if not text or len(text) > 128:
        return None
    if re.fullmatch(r"[0-9]{1,7}", text):
        seconds = int(text)
        return min(max(0, seconds), MAX_RETRY_AFTER_SECONDS)
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ref_now = time.time() if now_epoch is None else float(now_epoch)
    delta = int(dt.timestamp() - ref_now)
    return min(max(0, delta), MAX_RETRY_AFTER_SECONDS)


def _decompress_bounded(raw_bytes: bytes, *, content_encoding: str | None, max_bytes: int) -> bytes:
    """Decompress `gzip`/`deflate` incrementally with strict output byte cap to defeat zip bombs."""
    if not content_encoding:
        return raw_bytes
    enc = content_encoding.strip().lower()
    if enc in ("", "identity"):
        return raw_bytes
    if "," in enc or enc not in ("gzip", "x-gzip", "deflate"):
        raise TransportPostSendUnresolvedError(
            "unsupported_content_encoding",
            f"Unsupported HTTP Content-Encoding {enc!r}.",
        )
    wbits = 16 + zlib.MAX_WBITS if enc in ("gzip", "x-gzip") else zlib.MAX_WBITS
    try:
        decomp = zlib.decompressobj(wbits)
        out = decomp.decompress(raw_bytes, max_bytes + 1)
        if len(out) > max_bytes or decomp.unconsumed_tail:
            raise TransportPostSendUnresolvedError(
                "response_decompressed_size_exceeded",
                f"Decompressed HTTP response exceeded {max_bytes}-byte cap.",
            )
        tail = decomp.flush(max_bytes + 1 - len(out))
        if len(out) + len(tail) > max_bytes:
            raise TransportPostSendUnresolvedError(
                "response_decompressed_size_exceeded",
                f"Decompressed HTTP response exceeded {max_bytes}-byte cap.",
            )
        if not decomp.eof and enc in ("gzip", "x-gzip"):
            raise TransportPostSendUnresolvedError(
                "corrupt_compressed_response",
                "Truncated gzip HTTP response body.",
            )
        return out + tail
    except TransportPostSendUnresolvedError:
        raise
    except zlib.error:
        raise TransportPostSendUnresolvedError(
            "corrupt_compressed_response",
            "Failed to decode compressed HTTP response body.",
        ) from None


def _validate_peer_socket(
    sock: socket.socket,
    *,
    pinned_ip: str,
    expected_port: int,
    endpoint: ValidatedEndpoint,
    binding: ApprovedEndpointBinding,
) -> tuple[str, int]:
    """Verify `sock.getpeername()` matches the exact pinned IP and port before any TLS/HTTP bytes."""
    try:
        peer = sock.getpeername()
    except OSError:
        raise TransportPreSendError("peer_lookup_failed", "Unable to inspect connected peer address.") from None
    if not isinstance(peer, tuple) or len(peer) < 2:
        raise TransportPreSendError("peer_ip_mismatch", "Connected socket returned malformed peer address.")
    raw_peer_ip = str(peer[0])
    peer_port = int(peer[1])
    if peer_port != expected_port:
        raise TransportPreSendError(
            "peer_port_mismatch",
            f"Connected peer port {peer_port} does not match approved port {expected_port}.",
        )
    try:
        peer_addr = ipaddress.ip_address(raw_peer_ip)
        pinned_addr = ipaddress.ip_address(pinned_ip)
    except ValueError:
        raise TransportPreSendError("peer_ip_mismatch", "Connected peer IP is not a valid IP address.") from None
    if peer_addr != pinned_addr:
        raise TransportPreSendError(
            "peer_ip_mismatch",
            "Connected peer IP does not match pinned validated IP address (possible DNS/socket drift).",
        )
    try:
        validate_resolved_peer_ip(
            raw_peer_ip,
            scheme=endpoint.scheme,
            policy=binding.network_policy,
            host_kind=endpoint.host_kind,
        )
    except UrlPolicyError as exc:
        raise TransportPreSendError(exc.code, exc.message) from None
    return peer_addr.compressed, peer_port


class _PinnedHttpConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection bound to an already-connected, peer-pinned (and TLS-wrapped) socket.

    Refuses implicit `connect()` so `http.client` can NEVER silently re-resolve DNS or reconnect.
    """

    def __init__(self, host: str, port: int, *, pinned_sock: socket.socket):
        super().__init__(host=host, port=port)
        self.sock = pinned_sock

    def connect(self) -> None:
        raise TransportPreSendError("implicit_reconnect_forbidden", "Implicit socket reconnect is forbidden.")


def _build_safe_request_target(
    endpoint: ValidatedEndpoint,
    endpoint_path: str,
    *,
    query_params: Mapping[str, str] | None = None,
) -> str:
    norm_ep_path = validate_endpoint_path(endpoint_path)
    full_path = f"{endpoint.base_path}{norm_ep_path}"
    if "//" in full_path:
        raise TransportPreSendError("ambiguous_double_slash", "Composed request path contains '//'.")
    if not query_params:
        return full_path
    # Only explicit bounded cursor pagination params (e.g. 'after') are permitted in Phase 1B.
    parts: list[str] = []
    for k, v in query_params.items():
        if k not in ("after", "limit"):
            raise TransportPreSendError("disallowed_query_param", f"Query parameter {k!r} is not permitted.")
        if not isinstance(v, str) or not _SAFE_QUERY_TOKEN_RE.fullmatch(v):
            raise TransportPreSendError("invalid_query_param", f"Query parameter {k!r} has invalid value.")
        parts.append(f"{k}={v}")
    qs = "&".join(parts)
    if len(qs) > MAX_QUERY_PARAM_CHARS:
        raise TransportPreSendError("query_too_long", "Query string exceeds maximum allowed length.")
    return f"{full_path}?{qs}"


class HardenedApiTransport:
    """Single-connection, peer-pinned, redirect-free, proxy-ignoring HTTP/HTTPS transport."""

    def __init__(
        self,
        *,
        dns_resolver: DnsResolver | None = None,
        socket_connector: SocketConnector | None = None,
        tls_context_factory: TlsContextFactory | None = None,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        user_agent: str = "AnkaRe-API-Transport/1",
    ):
        self._dns_resolver: DnsResolver = dns_resolver if dns_resolver is not None else BoundedDnsResolver()
        self._socket_connector: SocketConnector = socket_connector if socket_connector is not None else PinnedSocketConnector()
        self._tls_context_factory: TlsContextFactory = (
            tls_context_factory if tls_context_factory is not None else default_tls_context_factory
        )
        self._connect_timeout_seconds = max(0.05, float(connect_timeout_seconds))
        self._user_agent = user_agent

    def _resolve_and_pin_ip(
        self,
        endpoint: ValidatedEndpoint,
        binding: ApprovedEndpointBinding,
        *,
        deadline: float,
        check: Callable[[], None],
    ) -> tuple[str, int]:
        """Resolve DNS ONCE (if hostname) and validate EVERY candidate IP fail-closed."""
        check()
        if endpoint.host_kind in ("ipv4", "ipv6"):
            try:
                cls = validate_resolved_peer_ip(
                    endpoint.host,
                    scheme=endpoint.scheme,
                    policy=binding.network_policy,
                    host_kind=endpoint.host_kind,
                )
            except UrlPolicyError as exc:
                raise TransportPreSendError(exc.code, exc.message) from None
            family = socket.AF_INET6 if cls.family == "ipv6" else socket.AF_INET
            return cls.canonical_ip, family

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TransportPreSendError("dns_deadline_expired", "Deadline expired before DNS resolution.")

        if isinstance(self._dns_resolver, BoundedDnsResolver):
            future = _shared_dns_executor().submit(self._dns_resolver.resolve, endpoint.host, endpoint.port)
            try:
                while True:
                    check()
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TransportPreSendError("dns_timeout", "DNS resolution exceeded request deadline.")
                    try:
                        raw_candidates = future.result(timeout=min(0.05, rem))
                        break
                    except FutureTimeoutError:
                        continue
            except TransportPreSendError:
                raise
            except OSError as exc:
                raise TransportPreSendError("dns_resolution_failed", f"DNS resolution failed: {type(exc).__name__}") from None
        else:
            try:
                raw_candidates = self._dns_resolver.resolve(endpoint.host, endpoint.port)
            except TransportPreSendError:
                raise
            except OSError as exc:
                raise TransportPreSendError("dns_resolution_failed", f"DNS resolution failed: {type(exc).__name__}") from None
            except Exception as exc:
                raise TransportPreSendError("dns_resolution_failed", f"DNS resolution failed: {type(exc).__name__}") from None

        check()
        if not raw_candidates:
            raise TransportPreSendError("dns_no_records", "DNS resolution returned no IP addresses.")

        # Validate EVERY SINGLE candidate address fail-closed before selecting any IP.
        validated_candidates: list[tuple[str, int, str]] = []
        seen_ips: set[str] = set()
        for raw_ip in raw_candidates:
            try:
                cls = validate_resolved_peer_ip(
                    raw_ip,
                    scheme=endpoint.scheme,
                    policy=binding.network_policy,
                    host_kind=endpoint.host_kind,
                )
            except UrlPolicyError as exc:
                raise TransportPreSendError(
                    exc.code,
                    f"DNS answer rejected by network security policy ({exc.code}): {exc.message}",
                ) from None
            if cls.canonical_ip not in seen_ips:
                seen_ips.add(cls.canonical_ip)
                family = socket.AF_INET6 if cls.family == "ipv6" else socket.AF_INET
                validated_candidates.append((cls.canonical_ip, family, cls.category))

        categories = {cat for _, _, cat in validated_candidates}
        if "public" in categories and len(categories) > 1:
            raise TransportPreSendError(
                "mixed_public_private_dns_rejected",
                "DNS returned mixed public and local/private addresses; failing closed.",
            )

        pinned_ip, family, _ = validated_candidates[0]
        return pinned_ip, family

    def _build_verified_tls_context(self, endpoint: ValidatedEndpoint) -> ssl.SSLContext:
        ctx = self._tls_context_factory(endpoint)
        if not isinstance(ctx, ssl.SSLContext):
            raise TransportPreSendError("invalid_tls_context", "TLS context factory must return ssl.SSLContext.")
        if ctx.verify_mode != ssl.CERT_REQUIRED or ctx.check_hostname is not True:
            raise TransportPreSendError(
                "tls_verification_cannot_be_disabled",
                "TLS certificate and hostname verification cannot be disabled.",
            )
        return ctx

    def request(
        self,
        *,
        method: str,
        binding: ApprovedEndpointBinding,
        endpoint_path: str,
        body_bytes: bytes | None = None,
        query_params: Mapping[str, str] | None = None,
        secret_resolver: SecretResolverFn,
        max_response_bytes: int,
        timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS,
        check: Callable[[], None] = lambda: None,
        before_send: Callable[[str, int], None] | None = None,
    ) -> HttpTransportResponse:
        """Execute ONE bounded, peer-pinned, redirect-free HTTP/HTTPS request."""
        if method not in ("GET", "POST"):
            raise TransportPreSendError("unsupported_http_method", f"HTTP method {method!r} is not supported.")
        if not isinstance(binding, ApprovedEndpointBinding):
            raise TransportPreSendError("invalid_endpoint_binding", "Expected ApprovedEndpointBinding.")
        if type(max_response_bytes) is not int or max_response_bytes < 1024:
            raise TransportPreSendError("invalid_max_response_bytes", "max_response_bytes must be int >= 1024.")

        started = time.monotonic()
        effective_timeout = max(0.05, float(timeout_seconds))
        deadline = started + effective_timeout
        check()

        # 1) Validate canonical base URL & endpoint path strictly against approved binding
        try:
            endpoint = validate_base_url(binding.canonical_base_url, binding.network_policy)
            if endpoint.canonical_origin != binding.canonical_origin or endpoint.base_path != binding.base_path:
                raise TransportPreSendError("endpoint_binding_mismatch", "Endpoint does not match approved binding.")
            request_target = _build_safe_request_target(endpoint, endpoint_path, query_params=query_params)
        except UrlPolicyError as exc:
            raise TransportPreSendError(exc.code, exc.message) from None

        # 2) Resolve DNS once & validate ALL candidate IPs fail-closed
        pinned_ip, family = self._resolve_and_pin_ip(endpoint, binding, deadline=deadline, check=check)

        # 3) Connect socket directly to pinned IP + validate getpeername() BEFORE TLS or auth
        check()
        rem_connect = min(self._connect_timeout_seconds, deadline - time.monotonic())
        if rem_connect <= 0:
            raise TransportPreSendError("connect_deadline_expired", "Deadline expired before TCP connect.")

        raw_sock: socket.socket | None = None
        active_sock: socket.socket | None = None
        conn: _PinnedHttpConnection | None = None
        done = threading.Event()
        watcher_failures: list[BaseException] = []
        watcher: threading.Thread | None = None
        sent = False
        known_secrets: list[str] = []

        try:
            try:
                raw_sock = self._socket_connector.connect(pinned_ip, endpoint.port, family, rem_connect)
            except TransportPreSendError:
                raise
            except (TimeoutError, socket.timeout):
                raise TransportPreSendError("transport_connect_timeout", "TCP connection timed out before request send.") from None
            except OSError as exc:
                raise TransportPreSendError(
                    "transport_connect_failed",
                    f"TCP connection failed before request send ({type(exc).__name__}).",
                ) from None

            peer_ip, peer_port = _validate_peer_socket(
                raw_sock,
                pinned_ip=pinned_ip,
                expected_port=endpoint.port,
                endpoint=endpoint,
                binding=binding,
            )

            # 4) Wrap TLS (for HTTPS) with SNI = original canonical hostname & strict cert verification
            check()
            if endpoint.scheme == "https":
                tls_ctx = self._build_verified_tls_context(endpoint)
                rem_tls = deadline - time.monotonic()
                if rem_tls <= 0:
                    raise TransportPreSendError("tls_deadline_expired", "Deadline expired before TLS handshake.")
                try:
                    raw_sock.settimeout(max(0.05, rem_tls))
                    tls_sock = tls_ctx.wrap_socket(
                        raw_sock,
                        server_hostname=endpoint.host,
                        do_handshake_on_connect=False,
                    )
                    active_sock = tls_sock
                    raw_sock = None
                    tls_sock.do_handshake()
                except ssl.SSLCertVerificationError as exc:
                    raise TransportPreSendError(
                        "tls_certificate_verification_failed",
                        f"TLS certificate/hostname verification failed ({getattr(exc, 'verify_code', 'verify_error')}).",
                    ) from None
                except (ssl.SSLError, TimeoutError, socket.timeout, OSError) as exc:
                    raise TransportPreSendError(
                        "tls_handshake_failed",
                        f"TLS handshake failed before request send ({type(exc).__name__}).",
                    ) from None
                peer_ip, peer_port = _validate_peer_socket(
                    active_sock,
                    pinned_ip=pinned_ip,
                    expected_port=endpoint.port,
                    endpoint=endpoint,
                    binding=binding,
                )
            else:
                active_sock = raw_sock
                raw_sock = None

            check()

            # 5) Resolve bound API key ONLY after connection policy, DNS, peer-IP, and TLS checks succeed
            try:
                lease = secret_resolver()
            except SecretStoreError as exc:
                raise TransportSecretError(
                    "secret_unavailable",
                    f"Bound API secret could not be resolved before request send ({exc.code}).",
                    secret_error_code=exc.code,
                ) from None

            try:
                with lease:
                    token = validate_secret_value(lease.reveal())
                    known_secrets.append(token)
                    host_header = (
                        f"[{endpoint.host}]" if endpoint.host_kind == "ipv6" else endpoint.host
                    )
                    default_port = 443 if endpoint.scheme == "https" else 80
                    if endpoint.port != default_port:
                        host_header = f"{host_header}:{endpoint.port}"

                    headers: dict[str, str] = {
                        "Host": host_header,
                        "Accept": "application/json",
                        "Accept-Encoding": "identity",
                        "Connection": "close",
                        "User-Agent": self._user_agent,
                        "Authorization": f"Bearer {token}",
                    }
                    if body_bytes is not None:
                        headers["Content-Type"] = "application/json"
                        headers["Content-Length"] = str(len(body_bytes))

                    for h_name, h_val in headers.items():
                        _validate_header_pair(h_name, h_val)

                    # Start cancellation/deadline watcher right before send
                    def _monitor() -> None:
                        while not done.wait(0.025):
                            try:
                                check()
                                if time.monotonic() >= deadline:
                                    raise TimeoutError("API request deadline expired")
                            except BaseException as exc:
                                watcher_failures.append(exc)
                                if active_sock is not None:
                                    try:
                                        active_sock.shutdown(socket.SHUT_RDWR)
                                    except OSError:
                                        pass
                                return

                    watcher = threading.Thread(target=_monitor, name="ankare-api-cancel", daemon=True)
                    watcher.start()

                    rem_io = deadline - time.monotonic()
                    if rem_io <= 0:
                        raise TransportPreSendError("request_deadline_expired", "Deadline expired before sending request.")
                    active_sock.settimeout(max(0.05, rem_io))
                    conn = _PinnedHttpConnection(endpoint.host, endpoint.port, pinned_sock=active_sock)
                    check()

                    # Mark dispatch boundary BEFORE first HTTP byte leaves the socket
                    if before_send is not None:
                        before_send(peer_ip, peer_port)
                    sent = True
                    conn.putrequest(method, request_target, skip_host=True, skip_accept_encoding=True)
                    for h_name, h_val in headers.items():
                        conn.putheader(h_name, h_val)
                    conn.endheaders(message_body=body_bytes)
                    # Clear local header dict containing Bearer token immediately after send
                    headers.clear()
                    token = ""
            except (TransportPreSendError, TransportSecretError):
                raise
            except BaseException as exc:
                if not sent:
                    raise
                if watcher_failures:
                    cause = watcher_failures[0]
                    if isinstance(cause, TimeoutError):
                        raise TransportPostSendUnresolvedError(
                            "post_send_timeout",
                            "Request timed out after dispatch; remote outcome is unknown.",
                            details={"pinned_ip": peer_ip, "elapsed_seconds": round(time.monotonic() - started, 3)},
                        ) from None
                    raise TransportPostSendUnresolvedError(
                        "operator_cancelled_in_flight",
                        "Request cancelled in-flight after dispatch; remote outcome is unknown.",
                        details={"pinned_ip": peer_ip, "cause_type": type(cause).__name__},
                    ) from None
                safe_msg = redact_text(type(exc).__name__, known_secrets=known_secrets)
                raise TransportPostSendUnresolvedError(
                    "post_send_socket_drop",
                    f"Transport failed while sending request ({safe_msg}); outcome is unknown.",
                    details={"pinned_ip": peer_ip},
                ) from None

            # 6) Read bounded response headers & body (NO redirects!)
            try:
                resp = conn.getresponse()
                raw_header_items = resp.getheaders()
                if len(raw_header_items) > MAX_RESPONSE_HEADERS:
                    raise TransportPostSendUnresolvedError(
                        "response_headers_limit_exceeded",
                        f"HTTP response exceeded maximum header count ({MAX_RESPONSE_HEADERS}).",
                    )
                header_bytes = sum(len(k) + len(v) + 4 for k, v in raw_header_items)
                if header_bytes > MAX_RESPONSE_HEADER_BYTES:
                    raise TransportPostSendUnresolvedError(
                        "response_headers_limit_exceeded",
                        f"HTTP response headers exceeded {MAX_RESPONSE_HEADER_BYTES}-byte limit.",
                    )

                elapsed = round(time.monotonic() - started, 3)
                if 300 <= resp.status <= 399:
                    raise TransportRedirectError(resp.status, pinned_ip=peer_ip, elapsed_seconds=elapsed)

                raw_body = resp.read(max_response_bytes + 1)
                if watcher_failures:
                    cause = watcher_failures[0]
                    if isinstance(cause, TimeoutError):
                        raise TransportPostSendUnresolvedError(
                            "post_send_timeout",
                            "Request timed out while reading response; remote outcome is unknown.",
                            details={"pinned_ip": peer_ip, "elapsed_seconds": elapsed},
                        ) from None
                    raise TransportPostSendUnresolvedError(
                        "operator_cancelled_in_flight",
                        "Request cancelled while reading response; remote outcome is unknown.",
                        details={"pinned_ip": peer_ip, "cause_type": type(cause).__name__},
                    ) from None
                if len(raw_body) > max_response_bytes:
                    raise TransportPostSendUnresolvedError(
                        "response_body_too_large",
                        f"HTTP response body exceeded {max_response_bytes}-byte cap.",
                        details={"http_status": resp.status, "pinned_ip": peer_ip},
                    )

                content_encoding = resp.getheader("Content-Encoding")
                decoded_body = _decompress_bounded(
                    raw_body,
                    content_encoding=content_encoding,
                    max_bytes=max_response_bytes,
                )
                content_type = (resp.getheader("Content-Type") or "").strip()
                retry_after = (
                    _parse_bounded_retry_after(resp.getheader("Retry-After"))
                    if resp.status == 429
                    else None
                )
                link_header = resp.getheader("Link")
                elapsed_final = round(time.monotonic() - started, 3)
                return HttpTransportResponse(
                    status=int(resp.status),
                    content_type=content_type,
                    body_bytes=decoded_body,
                    body_sha256=hashlib.sha256(decoded_body).hexdigest(),
                    retry_after_seconds=retry_after,
                    pinned_ip=peer_ip,
                    peer_port=peer_port,
                    elapsed_seconds=elapsed_final,
                    content_encoding=content_encoding,
                    link_header=link_header,
                )
            except (TransportRedirectError, TransportPostSendUnresolvedError):
                raise
            except (TimeoutError, socket.timeout):
                raise TransportPostSendUnresolvedError(
                    "post_send_timeout",
                    "HTTP response timed out after dispatch; remote outcome is unknown.",
                    details={"pinned_ip": peer_ip},
                ) from None
            except (http.client.HTTPException, ssl.SSLError, OSError) as exc:
                if watcher_failures:
                    cause = watcher_failures[0]
                    if isinstance(cause, TimeoutError):
                        raise TransportPostSendUnresolvedError(
                            "post_send_timeout",
                            "Request timed out after dispatch; remote outcome is unknown.",
                            details={"pinned_ip": peer_ip},
                        ) from None
                    raise TransportPostSendUnresolvedError(
                        "operator_cancelled_in_flight",
                        "Request cancelled in-flight after dispatch; remote outcome is unknown.",
                        details={"pinned_ip": peer_ip, "cause_type": type(cause).__name__},
                    ) from None
                raise TransportPostSendUnresolvedError(
                    "post_send_socket_drop",
                    f"Connection interrupted after dispatch ({type(exc).__name__}); remote outcome is unknown.",
                    details={"pinned_ip": peer_ip},
                ) from None
        finally:
            done.set()
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            if active_sock is not None:
                try:
                    active_sock.close()
                except OSError:
                    pass
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            if watcher is not None:
                watcher.join(timeout=1.0)
            known_secrets.clear()
