"""Offline security & runtime tests for app/rea_api_transport.py (Phase 1B).

Strictly offline:
- Uses deterministic fake DNS resolvers/connectors AND local loopback-only HTTP/TLS test
  servers with an ephemeral in-memory/tempdir test CA (never installed globally).
- Zero internet access, zero LAN access, zero real OS keyring access.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "app")]

from rea_api_secrets import SecretBackendLockedError, SecretLease
from rea_api_transport import (
    HardenedApiTransport,
    PinnedSocketConnector,
    TransportPostSendUnresolvedError,
    TransportPreSendError,
    TransportRedirectError,
    TransportSecretError,
    _parse_bounded_retry_after,
)
from rea_api_url_policy import (
    ApprovedEndpointBinding,
    EndpointPaths,
    LOCAL_ACCESS_SCOPE_LOOPBACK,
    LOCAL_ACCESS_SCOPE_NONE,
    LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
    NetworkPolicy,
)

DUMMY_KEY = "sk-transport-test-canary-998877665544ZZZZ"


class FakeDns:
    def __init__(self, answers: dict[str, list[str]]):
        self.answers = answers
        self.calls: list[tuple[str, int]] = []

    def resolve(self, host: str, port: int):
        self.calls.append((host, port))
        return list(self.answers.get(host, ()))


class CountingSecretResolver:
    def __init__(self, value: str = DUMMY_KEY, error: Exception | None = None):
        self.value = value
        self.error = error
        self.calls = 0

    def __call__(self) -> SecretLease:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return SecretLease(self.value, secret_id="sec_" + "a" * 32, version=1, bound_origin="https://api.test.invalid")


def _generate_ephemeral_test_ca_and_cert(tmpdir: Path, *, dns_name: str, ip_san: str | None = None):
    """Create a temporary self-signed CA + server cert strictly inside `tmpdir` for offline TLS tests."""
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AnkaRe Offline Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
    san_list: list[x509.GeneralName] = [x509.DNSName(dns_name)]
    if ip_san is not None:
        san_list.append(x509.IPAddress(ipaddress.ip_address(ip_san)))
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = tmpdir / "test_ca.pem"
    srv_cert_pem = tmpdir / "server_cert.pem"
    srv_key_pem = tmpdir / "server_key.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_cert_pem.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_pem.write_bytes(
        srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return ca_pem, srv_cert_pem, srv_key_pem


class _LoopbackServer:
    def __init__(self, handler_cls, *, ssl_context: ssl.SSLContext | None = None):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.server.daemon_threads = True
        if ssl_context is not None:
            self.server.socket = ssl_context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


class TestHardenedApiTransport(unittest.TestCase):
    def test_dns_policy_mixed_answers_metadata_localhost_and_peer_mismatch_block_before_secret(self):
        # Connector that MUST never be invoked when DNS fails policy checks
        class ForbidConnect:
            def __init__(self):
                self.calls = 0

            def connect(self, pinned_ip, port, family, timeout):
                self.calls += 1
                raise AssertionError(f"Should never connect to forbidden IP {pinned_ip}")

        # 1) Mixed public + metadata / private / deprecated IPv4-compatible IPv6 / IPv4-mapped IPv6
        public_binding = ApprovedEndpointBinding(
            canonical_origin="https://api.example.test",
            base_path="/v1",
            endpoint_paths=EndpointPaths(),
            network_policy=NetworkPolicy(),
        )
        bad_dns_sets = [
            ["93.184.216.34", "169.254.169.254"],
            ["93.184.216.34", "127.0.0.1"],
            ["93.184.216.34", "10.0.0.5"],
            ["93.184.216.34", "::169.254.169.254"],
            ["93.184.216.34", "::ffff:0:127.0.0.1"],
            ["93.184.216.34", "::ffff:127.0.0.1"],
            ["93.184.216.34", "fe80::1"],
            [],
        ]
        for answers in bad_dns_sets:
            with self.subTest(answers=answers):
                connector = ForbidConnect()
                secrets_fn = CountingSecretResolver()
                transport = HardenedApiTransport(
                    dns_resolver=FakeDns({"api.example.test": answers}),
                    socket_connector=connector,
                )
                with self.assertRaises(TransportPreSendError):
                    transport.request(
                        method="GET",
                        binding=public_binding,
                        endpoint_path="/models",
                        secret_resolver=secrets_fn,
                        max_response_bytes=65536,
                    )
                self.assertEqual(connector.calls, 0)
                self.assertEqual(secrets_fn.calls, 0)

        # 2) Localhost resolving to non-loopback rejected even under private LAN HTTPS scope!
        lan_https = NetworkPolicy(
            require_https=True,
            local_http_opt_in=False,
            local_access_scope=LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
        )
        localhost_binding = ApprovedEndpointBinding(
            canonical_origin="https://localhost:8443",
            base_path="/v1",
            endpoint_paths=EndpointPaths(),
            network_policy=lan_https,
        )
        for bad_lh in (["192.168.1.50"], ["127.0.0.1", "192.168.1.50"], ["8.8.8.8"]):
            connector = ForbidConnect()
            secrets_fn = CountingSecretResolver()
            transport = HardenedApiTransport(
                dns_resolver=FakeDns({"localhost": bad_lh}),
                socket_connector=connector,
            )
            with self.assertRaises(TransportPreSendError) as ctx_lh:
                transport.request(
                    method="GET",
                    binding=localhost_binding,
                    endpoint_path="/models",
                    secret_resolver=secrets_fn,
                    max_response_bytes=65536,
                )
            self.assertEqual(ctx_lh.exception.code, "localhost_must_resolve_to_loopback")
            self.assertEqual(connector.calls, 0)
            self.assertEqual(secrets_fn.calls, 0)

        # 3) Local/private LAN scope MUST NOT allow public IP DNS answers!
        corp_binding = ApprovedEndpointBinding(
            canonical_origin="https://llm.internal.test",
            base_path="/v1",
            endpoint_paths=EndpointPaths(),
            network_policy=lan_https,
        )
        connector = ForbidConnect()
        secrets_fn = CountingSecretResolver()
        transport = HardenedApiTransport(
            dns_resolver=FakeDns({"llm.internal.test": ["93.184.216.34"]}),
            socket_connector=connector,
        )
        with self.assertRaises(TransportPreSendError) as ctx_pub:
            transport.request(
                method="GET",
                binding=corp_binding,
                endpoint_path="/models",
                secret_resolver=secrets_fn,
                max_response_bytes=65536,
            )
        self.assertEqual(ctx_pub.exception.code, "public_target_not_permitted_by_local_scope")
        self.assertEqual(connector.calls, 0)
        self.assertEqual(secrets_fn.calls, 0)

        # 4) Peer IP / Port mismatch (`getpeername()` drift) rejected BEFORE TLS and BEFORE secret lookup!
        class DriftSocket:
            def __init__(self, peer_tuple):
                self._peer = peer_tuple
                self.closed = False

            def getpeername(self):
                return self._peer

            def close(self):
                self.closed = True

        for drift_peer, expected_code in (
            (("169.254.169.254", 443), "peer_ip_mismatch"),
            (("127.0.0.1", 443), "peer_ip_mismatch"),
            (("93.184.216.34", 8443), "peer_port_mismatch"),
        ):
            drift_sock = DriftSocket(drift_peer)

            class DriftConnector:
                def connect(self, pinned_ip, port, family, timeout):
                    return drift_sock

            secrets_fn = CountingSecretResolver()
            transport = HardenedApiTransport(
                dns_resolver=FakeDns({"api.example.test": ["93.184.216.34"]}),
                socket_connector=DriftConnector(),
            )
            with self.assertRaises(TransportPreSendError) as ctx_drift:
                transport.request(
                    method="GET",
                    binding=public_binding,
                    endpoint_path="/models",
                    secret_resolver=secrets_fn,
                    max_response_bytes=65536,
                )
            self.assertEqual(ctx_drift.exception.code, expected_code)
            self.assertTrue(drift_sock.closed)
            self.assertEqual(secrets_fn.calls, 0)

    def test_real_loopback_tls_sni_ca_verification_and_no_verify_bypass(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ca_pem, srv_cert_pem, srv_key_pem = _generate_ephemeral_test_ca_and_cert(
                tmp_path, dns_name="localhost", ip_san="127.0.0.1"
            )
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=str(srv_cert_pem), keyfile=str(srv_key_pem))

            seen_auth: list[str] = []

            class OkHandler(BaseHTTPRequestHandler):
                def do_GET(self):
                    seen_auth.append(self.headers.get("Authorization", ""))
                    body = b'{"data":[{"id":"tls-model-1"}]}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, format, *args):
                    pass

            srv = _LoopbackServer(OkHandler, ssl_context=srv_ctx)
            try:
                loop_https = NetworkPolicy(
                    require_https=True,
                    local_http_opt_in=False,
                    local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
                )
                binding = ApprovedEndpointBinding(
                    canonical_origin=f"https://localhost:{srv.port}",
                    base_path="/v1",
                    endpoint_paths=EndpointPaths(),
                    network_policy=loop_https,
                )

                # 1) Valid test CA trust store + SNI='localhost' -> succeeds!
                def _good_tls_ctx(_ep):
                    ctx = ssl.create_default_context(cafile=str(ca_pem))
                    ctx.check_hostname = True
                    ctx.verify_mode = ssl.CERT_REQUIRED
                    return ctx

                dns = FakeDns({"localhost": ["127.0.0.1"]})
                secrets_fn = CountingSecretResolver()
                transport = HardenedApiTransport(
                    dns_resolver=dns,
                    socket_connector=PinnedSocketConnector(),
                    tls_context_factory=_good_tls_ctx,
                )
                resp = transport.request(
                    method="GET",
                    binding=binding,
                    endpoint_path="/models",
                    secret_resolver=secrets_fn,
                    max_response_bytes=65536,
                )
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.pinned_ip, "127.0.0.1")
                self.assertEqual(len(dns.calls), 1)
                self.assertEqual(seen_auth, [f"Bearer {DUMMY_KEY}"])

                # 2) Wrong hostname SAN (`sub.localhost`) -> TLS cert verification fails BEFORE secret lookup!
                bad_host_binding = ApprovedEndpointBinding(
                    canonical_origin=f"https://sub.localhost:{srv.port}",
                    base_path="/v1",
                    endpoint_paths=EndpointPaths(),
                    network_policy=loop_https,
                )
                secrets_bad_host = CountingSecretResolver()
                transport_bad = HardenedApiTransport(
                    dns_resolver=FakeDns({"sub.localhost": ["127.0.0.1"]}),
                    socket_connector=PinnedSocketConnector(),
                    tls_context_factory=_good_tls_ctx,
                )
                with self.assertRaises(TransportPreSendError) as ctx_sni:
                    transport_bad.request(
                        method="GET",
                        binding=bad_host_binding,
                        endpoint_path="/models",
                        secret_resolver=secrets_bad_host,
                        max_response_bytes=65536,
                    )
                self.assertEqual(ctx_sni.exception.code, "tls_certificate_verification_failed")
                self.assertEqual(secrets_bad_host.calls, 0)

                # 3) Untrusted CA (default system trust store against ephemeral test CA) -> fails BEFORE secret lookup!
                secrets_untrusted = CountingSecretResolver()
                transport_untrusted = HardenedApiTransport(
                    dns_resolver=FakeDns({"localhost": ["127.0.0.1"]}),
                    socket_connector=PinnedSocketConnector(),
                )
                with self.assertRaises(TransportPreSendError) as ctx_ca:
                    transport_untrusted.request(
                        method="GET",
                        binding=binding,
                        endpoint_path="/models",
                        secret_resolver=secrets_untrusted,
                        max_response_bytes=65536,
                    )
                self.assertEqual(ctx_ca.exception.code, "tls_certificate_verification_failed")
                self.assertEqual(secrets_untrusted.calls, 0)

                # 4) Attempt to pass verify=False / CERT_NONE in custom TLS factory -> rejected!
                def _insecure_ctx(_ep):
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    return ctx

                transport_insec = HardenedApiTransport(
                    dns_resolver=FakeDns({"localhost": ["127.0.0.1"]}),
                    socket_connector=PinnedSocketConnector(),
                    tls_context_factory=_insecure_ctx,
                )
                with self.assertRaises(TransportPreSendError) as ctx_bypass:
                    transport_insec.request(
                        method="GET",
                        binding=binding,
                        endpoint_path="/models",
                        secret_resolver=CountingSecretResolver(),
                        max_response_bytes=65536,
                    )
                self.assertEqual(ctx_bypass.exception.code, "tls_verification_cannot_be_disabled")
            finally:
                srv.close()

    def test_redirects_proxy_env_zip_bomb_size_limit_and_cancel_cleanup(self):
        trap_hits: list[str] = []

        class TrapHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                trap_hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def do_POST(self):
                trap_hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        trap_srv = _LoopbackServer(TrapHandler)

        class MainHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/v1/redirect-cross":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{trap_srv.port}/steal")
                    self.end_headers()
                    return
                if self.path == "/v1/redirect-same":
                    self.send_response(307)
                    self.send_header("Location", "/v1/ok")
                    self.end_headers()
                    return
                if self.path == "/v1/zipbomb":
                    # Compresses 256 KiB of zeros into < 500 bytes (under 64 KiB wire cap, over 64 KiB decompressed cap!)
                    bomb = gzip.compress(b"A" * (256 * 1024))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(bomb)))
                    self.end_headers()
                    self.wfile.write(bomb)
                    return
                if self.path == "/v1/oversized":
                    big = b"{" + b" " * 100000 + b"}"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(big)))
                    self.end_headers()
                    self.wfile.write(big)
                    return
                if self.path == "/v1/slow":
                    time.sleep(5.0)
                    try:
                        self.send_response(200)
                        self.end_headers()
                    except OSError:
                        pass
                    return
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        main_srv = _LoopbackServer(MainHandler)
        try:
            loop_http = NetworkPolicy(
                require_https=False,
                local_http_opt_in=True,
                local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
            )
            binding = ApprovedEndpointBinding(
                canonical_origin=f"http://127.0.0.1:{main_srv.port}",
                base_path="/v1",
                endpoint_paths=EndpointPaths(),
                network_policy=loop_http,
            )
            transport = HardenedApiTransport()

            # 1) Proxy env variables pointing to trap server are completely ignored!
            with patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": f"http://127.0.0.1:{trap_srv.port}",
                    "HTTPS_PROXY": f"http://127.0.0.1:{trap_srv.port}",
                    "ALL_PROXY": f"http://127.0.0.1:{trap_srv.port}",
                    "NO_PROXY": "",
                },
                clear=False,
            ):
                resp_ok = transport.request(
                    method="GET",
                    binding=binding,
                    endpoint_path="/ok",
                    secret_resolver=CountingSecretResolver(),
                    max_response_bytes=65536,
                )
                self.assertEqual(resp_ok.status, 200)
                self.assertEqual(trap_hits, [])

            # 2) Cross-origin 302 AND same-origin 307 redirects BOTH rejected immediately!
            for redir_path, expected_status in (("/redirect-cross", 302), ("/redirect-same", 307)):
                with self.assertRaises(TransportRedirectError) as ctx_r:
                    transport.request(
                        method="GET",
                        binding=binding,
                        endpoint_path=redir_path,
                        secret_resolver=CountingSecretResolver(),
                        max_response_bytes=65536,
                    )
                self.assertEqual(ctx_r.exception.http_status, expected_status)
            self.assertEqual(trap_hits, [])

            # 3) Zip bomb rejected by bounded decompression!
            with self.assertRaises(TransportPostSendUnresolvedError) as ctx_zb:
                transport.request(
                    method="GET",
                    binding=binding,
                    endpoint_path="/zipbomb",
                    secret_resolver=CountingSecretResolver(),
                    max_response_bytes=16384,
                )
            self.assertEqual(ctx_zb.exception.code, "response_decompressed_size_exceeded")

            # 4) Oversized raw response rejected!
            with self.assertRaises(TransportPostSendUnresolvedError) as ctx_big:
                transport.request(
                    method="GET",
                    binding=binding,
                    endpoint_path="/oversized",
                    secret_resolver=CountingSecretResolver(),
                    max_response_bytes=16384,
                )
            self.assertEqual(ctx_big.exception.code, "response_body_too_large")

            # 5) In-flight cancellation shuts down socket quickly with ZERO lingering watcher threads!
            cancel_ev = threading.Event()
            timer = threading.Timer(0.15, cancel_ev.set)
            timer.start()
            t0 = time.monotonic()
            try:
                with self.assertRaises(TransportPostSendUnresolvedError) as ctx_c:
                    transport.request(
                        method="GET",
                        binding=binding,
                        endpoint_path="/slow",
                        secret_resolver=CountingSecretResolver(),
                        max_response_bytes=65536,
                        timeout_seconds=5.0,
                        check=lambda: (_ for _ in ()).throw(RuntimeError("cancelled")) if cancel_ev.is_set() else None,
                    )
                self.assertEqual(ctx_c.exception.code, "operator_cancelled_in_flight")
                self.assertLess(time.monotonic() - t0, 1.5)
            finally:
                timer.cancel()
            alive_watchers = [t for t in threading.enumerate() if t.name == "ankare-api-cancel"]
            self.assertEqual(alive_watchers, [])

            # 6) SecretStore failure maps to pre-send TransportSecretError
            with self.assertRaises(TransportSecretError) as ctx_sec:
                transport.request(
                    method="GET",
                    binding=binding,
                    endpoint_path="/ok",
                    secret_resolver=CountingSecretResolver(
                        error=SecretBackendLockedError("keyring_locked", "locked")
                    ),
                    max_response_bytes=65536,
                )
            self.assertEqual(ctx_sec.exception.secret_error_code, "keyring_locked")

            # 7) Bounded Retry-After parser
            self.assertEqual(_parse_bounded_retry_after("30"), 30)
            self.assertEqual(_parse_bounded_retry_after("999999"), 86400)
            self.assertIsNone(_parse_bounded_retry_after("not-a-date"))

            # 8) Disallowed query param & header injection rejected pre-send (zero requests sent!)
            with self.assertRaises(TransportPreSendError) as ctx_qp:
                transport.request(
                    method="GET",
                    binding=binding,
                    endpoint_path="/ok",
                    query_params={"api_key": DUMMY_KEY},
                    secret_resolver=CountingSecretResolver(),
                    max_response_bytes=65536,
                )
            self.assertEqual(ctx_qp.exception.code, "disallowed_query_param")

            # 9) Single DNS resolution per connection: mutating DNS record after first call cannot hijack connect
            class MutatingDns:
                def __init__(self):
                    self.calls = 0

                def resolve(self, host: str, port: int):
                    self.calls += 1
                    if self.calls == 1:
                        return ["127.0.0.1"]
                    return ["169.254.169.254"]

            mdns = MutatingDns()
            lh_binding = ApprovedEndpointBinding(
                canonical_origin=f"http://localhost:{main_srv.port}",
                base_path="/v1",
                endpoint_paths=EndpointPaths(),
                network_policy=loop_http,
            )
            t_single = HardenedApiTransport(dns_resolver=mdns, socket_connector=PinnedSocketConnector())
            r_single = t_single.request(
                method="GET",
                binding=lh_binding,
                endpoint_path="/ok",
                secret_resolver=CountingSecretResolver(),
                max_response_bytes=65536,
            )
            self.assertEqual(r_single.status, 200)
            self.assertEqual(mdns.calls, 1)
            # Second independent connection resolves fresh and rejects the rebinding metadata IP!
            with self.assertRaises(TransportPreSendError) as ctx_rebind:
                t_single.request(
                    method="GET",
                    binding=lh_binding,
                    endpoint_path="/ok",
                    secret_resolver=CountingSecretResolver(),
                    max_response_bytes=65536,
                )
            self.assertEqual(ctx_rebind.exception.code, "link_local_or_metadata_denied")
        finally:
            main_srv.close()
            trap_srv.close()


if __name__ == "__main__":
    unittest.main()
