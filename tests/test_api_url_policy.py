"""Offline unit tests for app/rea_api_url_policy.py (Phase 1A).

Strictly offline: asserts zero DNS or socket calls occur during URL/policy validation.
"""
from __future__ import annotations

from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "app")]

from rea_api_url_policy import (
    EndpointPaths,
    LOCAL_ACCESS_SCOPE_LOOPBACK,
    LOCAL_ACCESS_SCOPE_NONE,
    LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
    NetworkPolicy,
    PHASE_1B_TRANSPORT_SECURITY_CONTRACT,
    UrlPolicyError,
    classify_ip_address,
    compose_endpoint_url,
    validate_base_url,
    validate_endpoint_path,
    validate_resolved_peer_ip,
)


class TestApiUrlPolicy(unittest.TestCase):
    def test_valid_public_https_canonicalization_and_zero_network_io(self):
        with (
            patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS must not run in Phase 1A")),
            patch.object(socket, "socket", side_effect=AssertionError("Sockets must not open in Phase 1A")),
        ):
            ep = validate_base_url("HTTPS://API.Example-Provider.TEST:443/v1/")
            self.assertEqual(ep.scheme, "https")
            self.assertEqual(ep.host, "api.example-provider.test")
            self.assertEqual(ep.port, 443)
            self.assertEqual(ep.base_path, "/v1")
            self.assertEqual(ep.canonical_origin, "https://api.example-provider.test")
            self.assertEqual(ep.canonical_base_url, "https://api.example-provider.test/v1")
            self.assertEqual(ep.host_kind, "dns_hostname")

            ep_port = validate_base_url("https://api.example-provider.test:8443/openai/v1")
            self.assertEqual(ep_port.canonical_origin, "https://api.example-provider.test:8443")
            self.assertEqual(ep_port.canonical_base_url, "https://api.example-provider.test:8443/openai/v1")

            ep_root = validate_base_url("https://api.example-provider.test/")
            self.assertEqual(ep_root.base_path, "")
            self.assertEqual(ep_root.canonical_base_url, "https://api.example-provider.test")

    def test_rejects_userinfo_query_fragment_control_chars_and_backslashes(self):
        bad_urls = [
            ("https://user:pass@api.example.test/v1", "userinfo_rejected"),
            ("https://user@api.example.test/v1", "userinfo_rejected"),
            ("https://api.example.test/v1?api_key=123", "query_rejected"),
            ("https://api.example.test/v1#frag", "fragment_rejected"),
            ("https://api.example.test/v1\r\nX-Inject: 1", "control_or_whitespace_char"),
            ("https://api.example.test/v1\x00", "control_or_whitespace_char"),
            (" https://api.example.test/v1", "control_or_whitespace_char"),
            ("https://api.example.test\\v1", "backslash_rejected"),
            ("https://api.example.test/v1\\models", "backslash_rejected"),
            ("https://bücher.example.test/v1", "non_ascii_url_rejected"),
            ("ftp://api.example.test/v1", "unsupported_scheme"),
            ("api.example.test/v1", "missing_scheme"),
            ("https://api.example.test:/v1", "invalid_port"),
            ("https://api.example.test:0443/v1", "invalid_port"),
            ("https://api.example.test:99999/v1", "invalid_port"),
            ("https://api.example.test./v1", "trailing_dot_host_rejected"),
        ]
        for url, expected_code in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(UrlPolicyError) as ctx:
                    validate_base_url(url)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_rejects_ambiguous_percent_encoding_and_path_traversal(self):
        bad_urls = [
            ("https://api.example.test/v1/../admin", "path_traversal_rejected"),
            ("https://api.example.test/v1/./models", "path_traversal_rejected"),
            ("https://api.example.test//v1", "ambiguous_double_slash"),
            ("https://api.example.test/v1/%2e%2e/admin", "ambiguous_percent_encoding"),
            ("https://api.example.test/v1/%2fmodels", "ambiguous_percent_encoding"),
            ("https://api.example.test/v1/%5cmodels", "ambiguous_percent_encoding"),
            ("https://api.example.test/v1/%252e/x", "ambiguous_percent_encoding"),
            ("https://api.example.test/v1/%00", "ambiguous_percent_encoding"),
            ("https://api.example.test/v1/%2", "malformed_percent_encoding"),
            ("https://api.example.test/v1/%ZZ", "malformed_percent_encoding"),
            ("https://api%2eexample.test/v1", "ambiguous_host_encoding"),
        ]
        for url, expected_code in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(UrlPolicyError) as ctx:
                    validate_base_url(url)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_rejects_noncanonical_ip_literals_and_ipv4_mapped_ipv6(self):
        local_policy = NetworkPolicy(
            require_https=False,
            local_http_opt_in=True,
            local_access_scope=LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
        )
        noncanonical_urls = [
            "http://2130706433/v1",          # decimal 127.0.0.1
            "http://2852039166/v1",          # decimal 169.254.169.254
            "http://0x7f000001/v1",          # hex 127.0.0.1
            "http://0x7f.0.0.1/v1",          # dotted hex
            "http://0177.0.0.1/v1",          # octal 127.0.0.1
            "http://127.1/v1",               # shorthand loopback
            "http://127.0.1/v1",             # 3-part shorthand
            "http://127.00.0.1/v1",          # leading zero octet
            "http://10.000.0.1/v1",          # leading zero octet
            "http://127.0.0.1./v1",          # trailing dot
            "http://[::ffff:127.0.0.1]/v1",  # IPv4-mapped IPv6 loopback
            "https://[::ffff:169.254.169.254]/v1",  # IPv4-mapped IPv6 metadata
            "http://[::ffff:169.254.169.254]/v1",
            "https://[::ffff:10.0.0.1]/v1",  # IPv4-mapped IPv6 private
            "http://[fe80::1%25eth0]/v1",    # IPv6 zone ID
        ]
        for url in noncanonical_urls:
            with self.subTest(url=url):
                with self.assertRaises(UrlPolicyError):
                    validate_base_url(url, local_policy)

    def test_unconditionally_denies_metadata_link_local_unspecified_multicast_reserved(self):
        permissive_local = NetworkPolicy(
            require_https=False,
            local_http_opt_in=True,
            local_access_scope=LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
        )
        denied_ips = [
            ("169.254.169.254", "denied_metadata"),
            ("169.254.170.2", "denied_metadata"),
            ("fe80::1", "denied_metadata"),
            ("fd00:ec2::254", "denied_metadata"),
            ("::ffff:169.254.169.254", "denied_metadata"),
            ("0.0.0.0", "denied_unspecified"),
            ("0.1.2.3", "denied_unspecified"),
            ("::", "denied_unspecified"),
            ("::ffff:0.0.0.0", "denied_unspecified"),
            ("224.0.0.1", "denied_multicast"),
            ("ff02::1", "denied_multicast"),
            ("::ffff:224.0.0.1", "denied_multicast"),
            ("255.255.255.255", "denied_broadcast"),
            ("100.64.0.1", "denied_reserved"),
            ("192.0.2.1", "denied_reserved"),
            ("2001:db8::1", "denied_reserved"),
        ]
        for ip_text, expected_category in denied_ips:
            with self.subTest(ip=ip_text):
                cls = classify_ip_address(ip_text)
                self.assertTrue(cls.is_denied)
                self.assertEqual(cls.category, expected_category)
                with self.assertRaises(UrlPolicyError):
                    validate_resolved_peer_ip(ip_text, scheme="https", policy=permissive_local)
                with self.assertRaises(UrlPolicyError):
                    validate_resolved_peer_ip(ip_text, scheme="http", policy=permissive_local)

    def test_default_policy_blocks_http_and_local_private_targets(self):
        default_policy = NetworkPolicy()
        for url in (
            "http://api.example.test/v1",
            "http://127.0.0.1:8080/v1",
            "https://127.0.0.1:8443/v1",
            "https://localhost:8443/v1",
            "https://192.168.1.50/v1",
            "https://10.0.0.5/v1",
            "https://169.254.169.254/latest",
        ):
            with self.subTest(url=url):
                with self.assertRaises(UrlPolicyError):
                    validate_base_url(url, default_policy)

    def test_local_http_opt_in_loopback_and_private_lan_scopes(self):
        loopback_http = NetworkPolicy(
            require_https=False,
            local_http_opt_in=True,
            local_access_scope=LOCAL_ACCESS_SCOPE_LOOPBACK,
        )
        ep1 = validate_base_url("http://127.0.0.1:8080/v1/", loopback_http)
        self.assertEqual(ep1.canonical_origin, "http://127.0.0.1:8080")
        self.assertEqual(ep1.canonical_base_url, "http://127.0.0.1:8080/v1")

        ep2 = validate_base_url("http://[::1]:8080/v1", loopback_http)
        self.assertEqual(ep2.canonical_origin, "http://[::1]:8080")

        ep3 = validate_base_url("http://localhost:80/v1", loopback_http)
        self.assertEqual(ep3.canonical_origin, "http://localhost")

        # Loopback-only scope MUST still deny private LAN and public HTTP
        for denied in (
            "http://192.168.1.20:8080/v1",
            "http://10.0.0.5:8080/v1",
            "http://8.8.8.8/v1",
            "http://api.example.test/v1",
        ):
            with self.assertRaises(UrlPolicyError):
                validate_base_url(denied, loopback_http)

        lan_http = NetworkPolicy(
            require_https=False,
            local_http_opt_in=True,
            local_access_scope=LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
        )
        ep_lan = validate_base_url("http://192.168.1.20:8080/v1", lan_http)
        self.assertEqual(ep_lan.canonical_origin, "http://192.168.1.20:8080")
        # Public IP and public DNS hostname HTTP MUST still be denied even with LAN opt-in
        with self.assertRaises(UrlPolicyError) as ctx_pub_ip:
            validate_base_url("http://8.8.8.8/v1", lan_http)
        self.assertEqual(ctx_pub_ip.exception.code, "public_http_denied")
        with self.assertRaises(UrlPolicyError) as ctx_pub_dns:
            validate_base_url("http://api.example.test/v1", lan_http)
        self.assertEqual(ctx_pub_dns.exception.code, "public_or_ambiguous_http_hostname_denied")

    def test_network_policy_forbids_disabling_tls_verification_or_enabling_redirects(self):
        with self.assertRaises(UrlPolicyError) as ctx_tls:
            NetworkPolicy(verify_certificates=False)
        self.assertEqual(ctx_tls.exception.code, "tls_verification_cannot_be_disabled")

        with self.assertRaises(UrlPolicyError) as ctx_redir:
            NetworkPolicy(follow_redirects=True)
        self.assertEqual(ctx_redir.exception.code, "redirects_cannot_be_enabled")

        with self.assertRaises(UrlPolicyError):
            NetworkPolicy(require_https=False, local_http_opt_in=False)

        with self.assertRaises(UrlPolicyError):
            NetworkPolicy(require_https=False, local_http_opt_in=True, local_access_scope=LOCAL_ACCESS_SCOPE_NONE)

    def test_endpoint_path_validation_prevents_url_override(self):
        ep = validate_base_url("https://api.example.test/v1")
        self.assertEqual(
            compose_endpoint_url(ep, "/chat/completions"),
            "https://api.example.test/v1/chat/completions",
        )
        for bad_path in (
            "https://evil.test/steal",
            "//evil.test/steal",
            "models",
            "/",
            "/../admin",
            "/models?x=1",
            "/models#frag",
            "/models/%2e%2e/x",
        ):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(UrlPolicyError):
                    validate_endpoint_path(bad_path)
        paths = EndpointPaths("/models/", "/chat/completions/")
        self.assertEqual(paths.models_path, "/models")
        self.assertEqual(paths.chat_completions_path, "/chat/completions")

    def test_phase1b_transport_contract_explicitly_acknowledges_offline_limit(self):
        self.assertTrue(PHASE_1B_TRANSPORT_SECURITY_CONTRACT["offline_url_validation_is_not_full_ssrf_protection"])
        controls = PHASE_1B_TRANSPORT_SECURITY_CONTRACT["mandatory_runtime_controls"]
        self.assertIn("pin_approved_resolved_ip_for_socket_connect_and_verify_getpeername_against_toctou_rebinding", controls)
        self.assertIn("ignore_environment_proxy_variables_and_forbid_proxy_credential_forwarding", controls)


if __name__ == "__main__":
    unittest.main()
