"""Offline URL, canonical origin, endpoint path, and network-security policy for dynamic API providers.

Phase 1A scope and honest security boundary:
- Performs STRICT offline syntax, identity, canonicalization, and security-policy validation.
- Performs ZERO DNS lookups, ZERO socket connects, and ZERO network I/O.
- Offline URL validation is necessary but NOT sufficient for full SSRF protection.
  Phase 1B HTTP transport MUST enforce `PHASE_1B_TRANSPORT_SECURITY_CONTRACT` at connection time:
  resolve DNS, validate every resolved IPv4/IPv6 address (including IPv4-mapped IPv6) via
  `validate_resolved_peer_ip()`, pin the approved IP for socket connect and verify
  `socket.getpeername()`, enforce TLS hostname/SNI and CA certificate verification,
  disable redirects, ignore proxy env vars, and send `Authorization` strictly to the pinned
  `(canonical_origin, resolved_path)`.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

MAX_BASE_URL_CHARS = 512
MAX_ENDPOINT_PATH_CHARS = 128

DEFAULT_MODELS_PATH = "/models"
DEFAULT_CHAT_COMPLETIONS_PATH = "/chat/completions"

LOCAL_ACCESS_SCOPE_NONE = "none"
LOCAL_ACCESS_SCOPE_LOOPBACK = "loopback_only"
LOCAL_ACCESS_SCOPE_PRIVATE_LAN = "loopback_and_private_lan"
VALID_LOCAL_ACCESS_SCOPES = frozenset((
    LOCAL_ACCESS_SCOPE_NONE,
    LOCAL_ACCESS_SCOPE_LOOPBACK,
    LOCAL_ACCESS_SCOPE_PRIVATE_LAN,
))

# Explicit Phase 1B transport contract — offline URL validation alone is NOT full SSRF defense.
PHASE_1B_TRANSPORT_SECURITY_CONTRACT: Mapping[str, Any] = {
    "schema": "ankare.api-transport-security-contract/1",
    "offline_url_validation_is_not_full_ssrf_protection": True,
    "mandatory_runtime_controls": (
        "resolve_dns_and_validate_all_ipv4_and_ipv6_addresses_via_validate_resolved_peer_ip",
        "unwrap_and_reject_unsafe_ipv4_mapped_ipv6_addresses",
        "pin_approved_resolved_ip_for_socket_connect_and_verify_getpeername_against_toctou_rebinding",
        "enforce_tls_sni_hostname_and_system_ca_certificate_verification_without_disable_switch",
        "disable_http_redirects_unconditionally",
        "ignore_environment_proxy_variables_and_forbid_proxy_credential_forwarding",
        "send_authorization_header_strictly_to_bound_canonical_origin_and_validated_path",
    ),
}

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CANONICAL_IPV4_RE = re.compile(
    r"^(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})$"
)
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_PCT_TOKEN_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_ALLOWED_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~:@!$&'()*+,;=-]+$")

# Explicitly denied networks beyond standard Python properties (metadata, CGNAT, benchmark, docs, NAT64, etc.)
_DENIED_IPV4_METADATA = (
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local + cloud IMDS (169.254.169.254, 169.254.170.2)
)
_DENIED_IPV4_UNSPECIFIED = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # RFC 1122 "this network"
)
_DENIED_IPV4_BROADCAST = (
    ipaddress.IPv4Network("255.255.255.255/32"),
)
_DENIED_IPV4_RESERVED = (
    ipaddress.IPv4Network("100.64.0.0/10"),   # Shared CGNAT (RFC 6598)
    ipaddress.IPv4Network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),    # TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),  # Deprecated 6to4 relay anycast (RFC 7526)
    ipaddress.IPv4Network("198.18.0.0/15"),   # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.IPv4Network("240.0.0.0/4"),     # Reserved future use
)
_PRIVATE_LAN_IPV4 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_DENIED_IPV6_METADATA = (
    ipaddress.IPv6Network("fe80::/10"),        # Link-local
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6 endpoint
)
_IPV6_DEPRECATED_V4_COMPAT = ipaddress.IPv6Network("::/96")          # RFC 4291 deprecated IPv4-compatible (checked after ::/128 and ::1/128)
_IPV6_SIIT_V4_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")  # RFC 2765 SIIT IPv4-translated
_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")             # IANA global unicast allocation only
_DENIED_IPV6_RESERVED = (
    _IPV6_DEPRECATED_V4_COMPAT,
    _IPV6_SIIT_V4_TRANSLATED,
    ipaddress.IPv6Network("64:ff9b::/96"),    # NAT64 well-known prefix (RFC 6052)
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use (RFC 8215)
    ipaddress.IPv6Network("100::/64"),        # Discard-only (RFC 6666)
    ipaddress.IPv6Network("2001::/32"),       # Teredo (RFC 4380)
    ipaddress.IPv6Network("2001:2::/48"),     # Benchmarking (RFC 5180)
    ipaddress.IPv6Network("2001:10::/28"),    # Deprecated ORCHID (RFC 4843)
    ipaddress.IPv6Network("2001:20::/28"),    # ORCHIDv2 (RFC 7343)
    ipaddress.IPv6Network("2001:db8::/32"),   # Documentation (RFC 3849)
    ipaddress.IPv6Network("3fff::/20"),       # Documentation (RFC 9637)
    ipaddress.IPv6Network("2002::/16"),       # 6to4 (RFC 3056)
    ipaddress.IPv6Network("5f00::/16"),       # SRv6 (RFC 9602)
    ipaddress.IPv6Network("fec0::/10"),       # Deprecated site-local (RFC 3879)
)
_PRIVATE_LAN_IPV6 = (
    ipaddress.IPv6Network("fc00::/7"),        # RFC 4193 ULA (excluding fd00:ec2::254 checked above)
)

# Disallowed percent-encoded bytes in URL paths (control chars, %, /, \, ., ?, #, @, space)
_DISALLOWED_PCT_BYTES = frozenset((
    *range(0x00, 0x21),  # control chars + space
    0x23,  # '#'
    0x25,  # '%' (double encoding)
    0x2E,  # '.' (encoded traversal)
    0x2F,  # '/' (encoded slash)
    0x3F,  # '?'
    0x40,  # '@'
    0x5C,  # '\\'
    0x7F,  # DEL
))


class UrlPolicyError(ValueError):
    """Raised when a URL, endpoint path, network policy, or IP target violates security rules."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


@dataclass(frozen=True)
class NetworkPolicy:
    """Explicit, fail-closed TLS and local/private network access policy for a provider instance."""

    require_https: bool = True
    local_http_opt_in: bool = False
    local_access_scope: str = LOCAL_ACCESS_SCOPE_NONE
    verify_certificates: bool = True
    follow_redirects: bool = False

    def __post_init__(self) -> None:
        if type(self.require_https) is not bool:
            raise UrlPolicyError("invalid_network_policy", "require_https must be a boolean")
        if type(self.local_http_opt_in) is not bool:
            raise UrlPolicyError("invalid_network_policy", "local_http_opt_in must be a boolean")
        if type(self.verify_certificates) is not bool:
            raise UrlPolicyError("invalid_network_policy", "verify_certificates must be a boolean")
        if type(self.follow_redirects) is not bool:
            raise UrlPolicyError("invalid_network_policy", "follow_redirects must be a boolean")
        if self.verify_certificates is not True:
            raise UrlPolicyError(
                "tls_verification_cannot_be_disabled",
                "TLS certificate verification cannot be disabled.",
            )
        if self.follow_redirects is not False:
            raise UrlPolicyError(
                "redirects_cannot_be_enabled",
                "HTTP redirect following cannot be enabled.",
            )
        if not isinstance(self.local_access_scope, str) or self.local_access_scope not in VALID_LOCAL_ACCESS_SCOPES:
            raise UrlPolicyError(
                "invalid_local_access_scope",
                f"local_access_scope must be one of {sorted(VALID_LOCAL_ACCESS_SCOPES)}.",
            )
        if self.local_http_opt_in:
            if self.require_https:
                raise UrlPolicyError(
                    "contradictory_network_policy",
                    "local_http_opt_in=True requires require_https=False.",
                )
            if self.local_access_scope == LOCAL_ACCESS_SCOPE_NONE:
                raise UrlPolicyError(
                    "local_http_requires_local_scope",
                    "local_http_opt_in=True requires local_access_scope to be 'loopback_only' or 'loopback_and_private_lan'.",
                )
        else:
            if not self.require_https:
                raise UrlPolicyError(
                    "https_required_without_local_http_opt_in",
                    "require_https=False is only permitted when local_http_opt_in=True for loopback/private LAN.",
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "require_https": self.require_https,
            "local_http_opt_in": self.local_http_opt_in,
            "local_access_scope": self.local_access_scope,
            "verify_certificates": self.verify_certificates,
            "follow_redirects": self.follow_redirects,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "NetworkPolicy":
        if not isinstance(raw, Mapping):
            raise UrlPolicyError("invalid_network_policy", "network_policy must be a mapping")
        allowed = {
            "require_https",
            "local_http_opt_in",
            "local_access_scope",
            "verify_certificates",
            "follow_redirects",
        }
        keys = set(raw.keys())
        if keys != allowed:
            raise UrlPolicyError(
                "invalid_network_policy",
                "network_policy has missing or unexpected fields",
            )
        return cls(
            require_https=raw["require_https"],
            local_http_opt_in=raw["local_http_opt_in"],
            local_access_scope=raw["local_access_scope"],
            verify_certificates=raw["verify_certificates"],
            follow_redirects=raw["follow_redirects"],
        )


@dataclass(frozen=True)
class IpClassification:
    """Classification of an IP literal or resolved peer IP address."""

    canonical_ip: str
    family: str  # "ipv4" | "ipv6"
    category: str  # "public" | "loopback" | "private_lan" | "denied_*"
    was_ipv4_mapped: bool
    deny_reason: str | None = None

    @property
    def is_denied(self) -> bool:
        return self.deny_reason is not None


@dataclass(frozen=True)
class EndpointPaths:
    """Validated relative API endpoint paths for a provider instance."""

    models_path: str = DEFAULT_MODELS_PATH
    chat_completions_path: str = DEFAULT_CHAT_COMPLETIONS_PATH

    def __post_init__(self) -> None:
        norm_models = validate_endpoint_path(self.models_path, field_name="models_path")
        norm_chat = validate_endpoint_path(self.chat_completions_path, field_name="chat_completions_path")
        object.__setattr__(self, "models_path", norm_models)
        object.__setattr__(self, "chat_completions_path", norm_chat)

    def to_dict(self) -> dict[str, str]:
        return {
            "models_path": self.models_path,
            "chat_completions_path": self.chat_completions_path,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "EndpointPaths":
        if not isinstance(raw, Mapping):
            raise UrlPolicyError("invalid_endpoint_paths", "endpoint_paths must be a mapping")
        allowed = {"models_path", "chat_completions_path"}
        if set(raw.keys()) != allowed:
            raise UrlPolicyError(
                "invalid_endpoint_paths",
                "endpoint_paths has missing or unexpected fields",
            )
        return cls(
            models_path=raw["models_path"],
            chat_completions_path=raw["chat_completions_path"],
        )


@dataclass(frozen=True)
class ValidatedEndpoint:
    """Canonicalized offline-validated base URL and identity metadata."""

    scheme: str
    host: str
    port: int
    base_path: str
    canonical_origin: str
    canonical_base_url: str
    host_kind: str  # "dns_hostname" | "localhost" | "ipv4" | "ipv6"
    ip_classification: IpClassification | None


@dataclass(frozen=True)
class ApprovedEndpointBinding:
    """Canonical approved endpoint tuple for credential binding and transport pinning.

    Binds credentials to the complete security scope `(canonical_origin, base_path,
    endpoint_paths, network_policy)` so changing host, port, scheme, tenant base_path,
    endpoint_paths, or local/TLS scope requires explicit rebinding.
    """

    canonical_origin: str
    base_path: str
    endpoint_paths: EndpointPaths
    network_policy: NetworkPolicy

    def __post_init__(self) -> None:
        if not isinstance(self.endpoint_paths, EndpointPaths):
            raise UrlPolicyError("invalid_endpoint_paths", "endpoint_paths must be an EndpointPaths instance")
        if not isinstance(self.network_policy, NetworkPolicy):
            raise UrlPolicyError("invalid_network_policy", "network_policy must be a NetworkPolicy instance")
        canon_origin = validate_canonical_origin(self.canonical_origin)
        norm_base_path = _validate_and_normalize_path(self.base_path, field_name="base_path", allow_empty=True)
        if self.base_path != norm_base_path:
            raise UrlPolicyError("noncanonical_endpoint_binding", "base_path must already be normalized")
        validated = validate_base_url(f"{canon_origin}{norm_base_path}", self.network_policy)
        if validated.canonical_origin != canon_origin or validated.base_path != norm_base_path:
            raise UrlPolicyError(
                "noncanonical_endpoint_binding",
                "ApprovedEndpointBinding does not match canonical validated endpoint",
            )

    @property
    def canonical_base_url(self) -> str:
        return f"{self.canonical_origin}{self.base_path}"

    def binding_sha256(self) -> str:
        canonical_json = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(f"ankare-endpoint-binding-v1:{canonical_json}".encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_origin": self.canonical_origin,
            "base_path": self.base_path,
            "endpoint_paths": self.endpoint_paths.to_dict(),
            "network_policy": self.network_policy.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ApprovedEndpointBinding":
        if not isinstance(raw, Mapping):
            raise UrlPolicyError("invalid_endpoint_binding", "bound_endpoint must be a mapping")
        expected = {"canonical_origin", "base_path", "endpoint_paths", "network_policy"}
        if set(raw.keys()) != expected:
            raise UrlPolicyError("invalid_endpoint_binding", "bound_endpoint has missing or unexpected fields")
        return cls(
            canonical_origin=raw["canonical_origin"],
            base_path=raw["base_path"],
            endpoint_paths=EndpointPaths.from_dict(raw["endpoint_paths"]),
            network_policy=NetworkPolicy.from_dict(raw["network_policy"]),
        )

    @classmethod
    def from_validated(
        cls,
        validated: ValidatedEndpoint,
        *,
        endpoint_paths: EndpointPaths,
        network_policy: NetworkPolicy,
    ) -> "ApprovedEndpointBinding":
        return cls(
            canonical_origin=validated.canonical_origin,
            base_path=validated.base_path,
            endpoint_paths=endpoint_paths,
            network_policy=network_policy,
        )


def _reject_control_and_unsafe_chars(raw: str, *, field_name: str) -> None:
    if not isinstance(raw, str) or not raw:
        raise UrlPolicyError("invalid_url_type", f"{field_name} must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise UrlPolicyError(
            "control_or_whitespace_char",
            f"{field_name} contains control characters or whitespace",
        )
    try:
        raw.encode("ascii")
    except UnicodeEncodeError:
        raise UrlPolicyError(
            "non_ascii_url_rejected",
            f"{field_name} must contain ASCII characters only (use explicit punycode for IDN)",
        ) from None
    if "\\" in raw:
        raise UrlPolicyError(
            "backslash_rejected",
            f"{field_name} must not contain backslashes",
        )


def _validate_percent_encoding(text: str, *, field_name: str) -> None:
    idx = 0
    length = len(text)
    while idx < length:
        if text[idx] == "%":
            if idx + 2 >= length:
                raise UrlPolicyError(
                    "malformed_percent_encoding",
                    f"{field_name} contains truncated percent-encoding",
                )
            hex_pair = text[idx + 1 : idx + 3]
            if not all(c in "0123456789abcdefABCDEF" for c in hex_pair):
                raise UrlPolicyError(
                    "malformed_percent_encoding",
                    f"{field_name} contains invalid percent-encoding",
                )
            byte_val = int(hex_pair, 16)
            if byte_val in _DISALLOWED_PCT_BYTES:
                raise UrlPolicyError(
                    "ambiguous_percent_encoding",
                    f"{field_name} contains disallowed or ambiguous percent-encoded byte %{hex_pair}",
                )
            idx += 3
        else:
            idx += 1


def _validate_and_normalize_path(path: str, *, field_name: str, allow_empty: bool) -> str:
    if not isinstance(path, str):
        raise UrlPolicyError("invalid_path", f"{field_name} must be a string")
    if path == "":
        if allow_empty:
            return ""
        raise UrlPolicyError("invalid_path", f"{field_name} must not be empty")
    _reject_control_and_unsafe_chars(path, field_name=field_name)
    if "://" in path or "?" in path or "#" in path or "@" in path:
        raise UrlPolicyError(
            "url_override_in_path",
            f"{field_name} must be a pure path without scheme, userinfo, query, or fragment",
        )
    if not path.startswith("/"):
        raise UrlPolicyError("invalid_path", f"{field_name} must start with '/'")
    if "//" in path:
        raise UrlPolicyError("ambiguous_double_slash", f"{field_name} must not contain '//'")
    _validate_percent_encoding(path, field_name=field_name)

    stripped = path.rstrip("/")
    if stripped == "":
        return "" if allow_empty else "/"

    segments = stripped.split("/")[1:]
    for seg in segments:
        if seg in ("", ".", ".."):
            raise UrlPolicyError(
                "path_traversal_rejected",
                f"{field_name} must not contain dot or traversal segments",
            )
        # Check stripped/unencoded segment characters
        unpct = _PCT_TOKEN_RE.sub("", seg)
        if not unpct and "%" not in seg:
            raise UrlPolicyError("invalid_path", f"{field_name} contains empty segment")
        if not _ALLOWED_PATH_SEGMENT_RE.fullmatch(unpct):
            raise UrlPolicyError(
                "invalid_path_characters",
                f"{field_name} contains disallowed path characters",
            )
    return stripped


def validate_endpoint_path(path: str, *, field_name: str = "endpoint_path") -> str:
    """Validate a relative API endpoint path (e.g. '/models', '/chat/completions')."""
    if not isinstance(path, str) or not path:
        raise UrlPolicyError("invalid_endpoint_path", f"{field_name} must be a non-empty string")
    if len(path) > MAX_ENDPOINT_PATH_CHARS:
        raise UrlPolicyError(
            "endpoint_path_too_long",
            f"{field_name} exceeds {MAX_ENDPOINT_PATH_CHARS} characters",
        )
    normalized = _validate_and_normalize_path(path, field_name=field_name, allow_empty=False)
    if normalized == "/":
        raise UrlPolicyError(
            "invalid_endpoint_path",
            f"{field_name} must specify an explicit endpoint path segment, not bare '/'",
        )
    return normalized


def compose_endpoint_url(validated: ValidatedEndpoint, endpoint_path: str) -> str:
    """Compose a full endpoint URL without allowing path-based origin/URL override."""
    norm_path = validate_endpoint_path(endpoint_path)
    full_path = f"{validated.base_path}{norm_path}"
    if "//" in full_path:
        raise UrlPolicyError("ambiguous_double_slash", "Composed endpoint path contains '//'")
    return f"{validated.canonical_origin}{full_path}"


def classify_ip_address(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> IpClassification:
    """Classify an IPv4/IPv6 address for SSRF, metadata, loopback, private LAN, and public policy.

    Unwraps IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254) so IPv4 deny rules
    always apply consistently for both offline checks and Phase 1B runtime DNS/peer validation.
    """
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        addr = value
    elif isinstance(value, str):
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            raise UrlPolicyError("invalid_ip_address", "Malformed IP address") from None
    else:
        raise UrlPolicyError("invalid_ip_address", "IP address must be str or ipaddress object")

    was_mapped = False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        was_mapped = True
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address):
        canonical = addr.compressed
        for net in _DENIED_IPV4_METADATA:
            if addr in net:
                return IpClassification(canonical, "ipv4", "denied_metadata", was_mapped, "link_local_or_metadata_denied")
        for net in _DENIED_IPV4_UNSPECIFIED:
            if addr in net:
                return IpClassification(canonical, "ipv4", "denied_unspecified", was_mapped, "unspecified_address_denied")
        for net in _DENIED_IPV4_BROADCAST:
            if addr in net:
                return IpClassification(canonical, "ipv4", "denied_broadcast", was_mapped, "broadcast_address_denied")
        if addr.is_multicast:
            return IpClassification(canonical, "ipv4", "denied_multicast", was_mapped, "multicast_address_denied")
        for net in _DENIED_IPV4_RESERVED:
            if addr in net:
                return IpClassification(canonical, "ipv4", "denied_reserved", was_mapped, "reserved_address_denied")
        if addr.is_loopback:
            return IpClassification(canonical, "ipv4", "loopback", was_mapped, None)
        for net in _PRIVATE_LAN_IPV4:
            if addr in net:
                return IpClassification(canonical, "ipv4", "private_lan", was_mapped, None)
        if addr.is_global:
            return IpClassification(canonical, "ipv4", "public", was_mapped, None)
        return IpClassification(canonical, "ipv4", "denied_reserved", was_mapped, "non_global_address_denied")

    # IPv6 (non-IPv4-mapped)
    canonical = addr.compressed
    for net in _DENIED_IPV6_METADATA:
        if addr in net:
            return IpClassification(canonical, "ipv6", "denied_metadata", was_mapped, "link_local_or_metadata_denied")
    if addr.is_unspecified:
        return IpClassification(canonical, "ipv6", "denied_unspecified", was_mapped, "unspecified_address_denied")
    # Legitimate IPv6 loopback (::1/128) MUST be checked before deprecated IPv4-compatible ::/96.
    if addr.is_loopback:
        return IpClassification(canonical, "ipv6", "loopback", was_mapped, None)
    if addr.is_multicast:
        return IpClassification(canonical, "ipv6", "denied_multicast", was_mapped, "multicast_address_denied")
    if addr in _IPV6_DEPRECATED_V4_COMPAT:
        return IpClassification(
            canonical, "ipv6", "denied_reserved", was_mapped, "deprecated_ipv4_compatible_ipv6_denied"
        )
    if addr in _IPV6_SIIT_V4_TRANSLATED:
        return IpClassification(
            canonical, "ipv6", "denied_reserved", was_mapped, "ipv4_translated_ipv6_denied"
        )
    for net in _DENIED_IPV6_RESERVED:
        if addr in net:
            return IpClassification(canonical, "ipv6", "denied_reserved", was_mapped, "reserved_address_denied")
    for net in _PRIVATE_LAN_IPV6:
        if addr in net:
            return IpClassification(canonical, "ipv6", "private_lan", was_mapped, None)
    if addr in _IPV6_GLOBAL_UNICAST and addr.is_global:
        return IpClassification(canonical, "ipv6", "public", was_mapped, None)
    return IpClassification(canonical, "ipv6", "denied_reserved", was_mapped, "non_global_address_denied")


def _enforce_ip_policy(
    classification: IpClassification,
    *,
    scheme: str,
    policy: NetworkPolicy,
    host_kind: str | None = None,
    allow_ipv4_mapped: bool = False,
) -> None:
    if classification.is_denied:
        raise UrlPolicyError(
            classification.deny_reason or "unsafe_ip_denied",
            f"Target IP category '{classification.category}' is unconditionally denied.",
        )

    if classification.was_ipv4_mapped and not allow_ipv4_mapped:
        raise UrlPolicyError(
            "ipv4_mapped_ipv6_denied",
            "IPv4-mapped IPv6 peer address is rejected; canonical IPv4 or native IPv6 is required.",
        )

    if host_kind == "localhost" and classification.category != "loopback":
        raise UrlPolicyError(
            "localhost_must_resolve_to_loopback",
            "Localhost hostname must resolve exclusively to a loopback IP address.",
        )

    if policy.local_access_scope == LOCAL_ACCESS_SCOPE_LOOPBACK:
        if classification.category != "loopback":
            if scheme == "http" and classification.category == "public":
                raise UrlPolicyError(
                    "public_http_denied",
                    "Cleartext HTTP is unconditionally denied for public targets; HTTPS is required.",
                )
            raise UrlPolicyError(
                "loopback_only_scope_violation",
                "local_access_scope='loopback_only' permits loopback targets only (for both HTTP and HTTPS).",
            )
        if scheme == "http" and not policy.local_http_opt_in:
            raise UrlPolicyError(
                "https_required",
                "Cleartext HTTP to loopback requires explicit local_http_opt_in=True.",
            )
        return

    if policy.local_access_scope == LOCAL_ACCESS_SCOPE_PRIVATE_LAN:
        if classification.category == "public":
            if scheme == "http":
                raise UrlPolicyError(
                    "public_http_denied",
                    "Cleartext HTTP is unconditionally denied for public targets; HTTPS is required.",
                )
            raise UrlPolicyError(
                "public_target_not_permitted_by_local_scope",
                "local_access_scope='loopback_and_private_lan' permits loopback and private LAN targets only.",
            )
        if classification.category in ("loopback", "private_lan"):
            if scheme == "http" and not policy.local_http_opt_in:
                raise UrlPolicyError(
                    "https_required",
                    "Cleartext HTTP to loopback/private LAN requires explicit local_http_opt_in=True.",
                )
            return
        raise UrlPolicyError("unsafe_ip_denied", f"Unapproved IP category '{classification.category}'.")

    # Public-only scope (local_access_scope == LOCAL_ACCESS_SCOPE_NONE)
    if classification.category == "loopback":
        raise UrlPolicyError(
            "local_access_not_permitted",
            "Loopback target requires explicit local_access_scope ('loopback_only' or 'loopback_and_private_lan').",
        )
    if classification.category == "private_lan":
        raise UrlPolicyError(
            "private_lan_access_not_permitted",
            "Private LAN target requires explicit local_access_scope='loopback_and_private_lan'.",
        )
    if scheme != "https":
        raise UrlPolicyError(
            "public_http_denied",
            "Cleartext HTTP is unconditionally denied for public targets; HTTPS is required.",
        )


def validate_resolved_peer_ip(
    ip_value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    scheme: str,
    policy: NetworkPolicy,
    host_kind: str | None = None,
) -> IpClassification:
    """Phase 1B runtime contract helper: validate every DNS-resolved and connected peer IP."""
    if scheme not in ("https", "http"):
        raise UrlPolicyError("unsupported_scheme", "Only 'https' and opt-in local 'http' schemes are supported")
    classification = classify_ip_address(ip_value)
    _enforce_ip_policy(classification, scheme=scheme, policy=policy, host_kind=host_kind)
    return classification


def validate_canonical_origin(raw_origin: str) -> str:
    """Validate that `raw_origin` is an exact canonical `scheme://host[:port]` with zero path/query/fragment/userinfo."""
    _reject_control_and_unsafe_chars(raw_origin, field_name="bound_origin")
    if len(raw_origin) > MAX_BASE_URL_CHARS:
        raise UrlPolicyError("origin_too_long", f"bound_origin exceeds {MAX_BASE_URL_CHARS} characters")
    if "?" in raw_origin:
        raise UrlPolicyError("query_rejected", "bound_origin must not contain a query string")
    if "#" in raw_origin:
        raise UrlPolicyError("fragment_rejected", "bound_origin must not contain a fragment")
    if "://" not in raw_origin:
        raise UrlPolicyError("missing_scheme", "bound_origin must start with 'https://' or 'http://'")
    raw_scheme, remainder = raw_origin.split("://", 1)
    if raw_scheme not in ("https", "http"):
        raise UrlPolicyError("unsupported_scheme", "bound_origin must use lowercase 'https' or 'http' scheme")
    if "/" in remainder:
        raise UrlPolicyError("path_rejected_in_origin", "bound_origin must not include a path or trailing '/'")
    parts = urlsplit(raw_origin)
    if parts.scheme != raw_scheme or parts.netloc != remainder or parts.path or parts.query or parts.fragment:
        raise UrlPolicyError("malformed_origin", "Malformed or ambiguous canonical origin")

    host, explicit_port, host_kind, ip_cls = _parse_authority(remainder)
    if ip_cls is not None and ip_cls.is_denied:
        raise UrlPolicyError(
            ip_cls.deny_reason or "unsafe_ip_denied",
            f"bound_origin IP category '{ip_cls.category}' is unconditionally denied.",
        )
    if raw_scheme == "http":
        if ip_cls is not None:
            if ip_cls.category not in ("loopback", "private_lan"):
                raise UrlPolicyError("public_http_denied", "Cleartext HTTP origin is denied for public IP targets.")
        elif host_kind != "localhost":
            raise UrlPolicyError(
                "public_or_ambiguous_http_hostname_denied",
                "Cleartext HTTP origin is denied for non-localhost DNS hostnames.",
            )

    default_port = 443 if raw_scheme == "https" else 80
    effective_port = default_port if explicit_port is None else explicit_port
    host_for_origin = f"[{host}]" if host_kind == "ipv6" else host
    expected_origin = (
        f"{raw_scheme}://{host_for_origin}"
        if effective_port == default_port
        else f"{raw_scheme}://{host_for_origin}:{effective_port}"
    )
    if raw_origin != expected_origin:
        raise UrlPolicyError(
            "noncanonical_origin",
            "bound_origin must already be in exact canonical lowercase scheme://host[:port] form without default port.",
        )
    return expected_origin


def _looks_like_noncanonical_ip_literal(host: str) -> bool:
    """Detect obfuscated / noncanonical IPv4 forms (decimal, octal, hex, shorthand, leading zeros)."""
    labels = host.split(".")
    if not labels:
        return False
    # Single integer or hex/octal host (e.g. 2130706433, 0x7f000001, 017700000001)
    if len(labels) == 1 and _NUMERIC_OR_HEX_LABEL_RE.fullmatch(labels[0]):
        return True
    # All labels numeric/hex/octal (e.g. 127.1, 127.0.1, 0177.0.0.1, 0x7f.0.0.1, 127.00.0.1)
    if all(_NUMERIC_OR_HEX_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return not bool(_CANONICAL_IPV4_RE.fullmatch(host))
    # RFC 1123/3986: a valid DNS TLD is never purely numeric; trailing numeric TLD is ambiguous IP-like
    if labels[-1] and _NUMERIC_OR_HEX_LABEL_RE.fullmatch(labels[-1]):
        return True
    return False


def _parse_authority(netloc: str) -> tuple[str, int | None, str, IpClassification | None]:
    if not netloc:
        raise UrlPolicyError("missing_host", "URL must include a host")
    if "@" in netloc:
        raise UrlPolicyError("userinfo_rejected", "URL must not contain userinfo (username/password)")
    if "%" in netloc:
        raise UrlPolicyError("ambiguous_host_encoding", "URL authority must not contain percent-encoding or zone IDs")

    port_str: str | None = None
    if netloc.startswith("["):
        closing = netloc.find("]")
        if closing == -1:
            raise UrlPolicyError("malformed_ipv6_literal", "Unclosed IPv6 bracket in URL")
        raw_ipv6 = netloc[1:closing]
        rest = netloc[closing + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise UrlPolicyError("malformed_authority", "Unexpected characters after IPv6 literal")
            port_str = rest[1:]
        if not raw_ipv6 or "%" in raw_ipv6:
            raise UrlPolicyError("malformed_ipv6_literal", "Invalid IPv6 literal or zone identifier")
        try:
            ipv6_obj = ipaddress.IPv6Address(raw_ipv6)
        except ValueError:
            raise UrlPolicyError("malformed_ipv6_literal", "Invalid IPv6 literal in URL") from None
        # Reject IPv4-mapped IPv6 literals directly in URLs (and classify to surface metadata/unsafe codes clearly)
        if ipv6_obj.ipv4_mapped is not None:
            cls = classify_ip_address(ipv6_obj)
            if cls.is_denied:
                raise UrlPolicyError(
                    cls.deny_reason or "ipv4_mapped_ipv6_denied",
                    f"IPv4-mapped IPv6 address targeting '{cls.category}' is denied.",
                )
            raise UrlPolicyError(
                "ipv4_mapped_ipv6_noncanonical",
                "IPv4-mapped IPv6 literals are rejected; use the canonical IPv4 address.",
            )
        cls = classify_ip_address(ipv6_obj)
        host = cls.canonical_ip
        host_kind = "ipv6"
    else:
        if "]" in netloc:
            raise UrlPolicyError("malformed_authority", "Unexpected ']' in URL authority")
        if netloc.count(":") > 1:
            raise UrlPolicyError("malformed_authority", "Unbracketed IPv6 literal or multiple ':' in authority")
        if ":" in netloc:
            raw_host, port_str = netloc.split(":", 1)
        else:
            raw_host = netloc

        if not raw_host:
            raise UrlPolicyError("missing_host", "URL host must not be empty")
        lower_host = raw_host.lower()
        if lower_host.endswith("."):
            raise UrlPolicyError("trailing_dot_host_rejected", "Trailing dot in hostname or IP literal is not permitted")
        if _looks_like_noncanonical_ip_literal(lower_host):
            raise UrlPolicyError(
                "noncanonical_ip_literal",
                "Noncanonical IP literal (decimal/octal/hex/shorthand/leading-zero) is rejected.",
            )

        if _CANONICAL_IPV4_RE.fullmatch(lower_host):
            try:
                ipv4_obj = ipaddress.IPv4Address(lower_host)
            except ValueError:
                raise UrlPolicyError("invalid_ip_address", "IPv4 octet out of range") from None
            cls = classify_ip_address(ipv4_obj)
            host = cls.canonical_ip
            host_kind = "ipv4"
        else:
            if len(lower_host) > 253:
                raise UrlPolicyError("hostname_too_long", "Hostname exceeds 253 characters")
            labels = lower_host.split(".")
            if any(not _DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
                raise UrlPolicyError("invalid_hostname", "Hostname contains invalid DNS labels")
            host = lower_host
            cls = None
            if host == "localhost" or host.endswith(".localhost"):
                host_kind = "localhost"
            else:
                host_kind = "dns_hostname"

    port: int | None = None
    if port_str is not None:
        if not port_str or not _PORT_RE.fullmatch(port_str):
            raise UrlPolicyError("invalid_port", "Port must be a canonical integer in 1..65535")
        port_val = int(port_str)
        if not 1 <= port_val <= 65535:
            raise UrlPolicyError("invalid_port", "Port must be in 1..65535")
        port = port_val

    return host, port, host_kind, cls


def validate_base_url(
    raw_url: str,
    policy: NetworkPolicy | None = None,
) -> ValidatedEndpoint:
    """Validate and canonicalize a provider base URL strictly offline against `policy`.

    NOTE: This performs offline validation only (no DNS/network). Runtime connections in
    Phase 1B MUST additionally enforce `PHASE_1B_TRANSPORT_SECURITY_CONTRACT`.
    """
    eff_policy = policy if policy is not None else NetworkPolicy()
    if not isinstance(eff_policy, NetworkPolicy):
        raise UrlPolicyError("invalid_network_policy", "policy must be a NetworkPolicy instance")

    _reject_control_and_unsafe_chars(raw_url, field_name="base_url")
    if len(raw_url) > MAX_BASE_URL_CHARS:
        raise UrlPolicyError(
            "base_url_too_long",
            f"base_url exceeds {MAX_BASE_URL_CHARS} characters",
        )
    if "?" in raw_url:
        raise UrlPolicyError("query_rejected", "base_url must not contain a query string")
    if "#" in raw_url:
        raise UrlPolicyError("fragment_rejected", "base_url must not contain a fragment")

    if "://" not in raw_url:
        raise UrlPolicyError("missing_scheme", "base_url must start with 'https://' (or opt-in local 'http://')")
    raw_scheme, remainder = raw_url.split("://", 1)
    scheme = raw_scheme.lower()
    if scheme not in ("https", "http"):
        raise UrlPolicyError(
            "unsupported_scheme",
            f"Unsupported URL scheme {raw_scheme!r}; only 'https' (or opt-in local 'http') is allowed.",
        )

    parts = urlsplit(raw_url)
    if parts.scheme.lower() != scheme or parts.query or parts.fragment:
        raise UrlPolicyError("malformed_url", "Malformed base_url structure")
    # Ensure exact authority without hidden tricks
    slash_idx = remainder.find("/")
    raw_netloc = remainder if slash_idx == -1 else remainder[:slash_idx]
    raw_path = "" if slash_idx == -1 else remainder[slash_idx:]
    if raw_netloc != parts.netloc:
        raise UrlPolicyError("malformed_authority", "Ambiguous authority in base_url")

    host, explicit_port, host_kind, ip_cls = _parse_authority(raw_netloc)
    norm_path = _validate_and_normalize_path(raw_path, field_name="base_url path", allow_empty=True)

    # Enforce scheme & local/private policy offline
    if scheme == "http" and eff_policy.require_https:
        raise UrlPolicyError(
            "https_required",
            "HTTPS is required by default; cleartext HTTP is denied unless explicitly opted in for loopback/private LAN.",
        )

    if ip_cls is not None:
        _enforce_ip_policy(ip_cls, scheme=scheme, policy=eff_policy, host_kind=host_kind)
    elif host_kind == "localhost":
        if eff_policy.local_access_scope not in (LOCAL_ACCESS_SCOPE_LOOPBACK, LOCAL_ACCESS_SCOPE_PRIVATE_LAN):
            raise UrlPolicyError(
                "local_access_not_permitted",
                "Localhost target requires explicit local_access_scope ('loopback_only' or 'loopback_and_private_lan').",
            )
        if scheme == "http" and not eff_policy.local_http_opt_in:
            raise UrlPolicyError(
                "https_required",
                "Cleartext HTTP to localhost requires explicit local_http_opt_in=True.",
            )
    else:
        # Arbitrary DNS hostname
        if eff_policy.local_access_scope == LOCAL_ACCESS_SCOPE_LOOPBACK:
            raise UrlPolicyError(
                "loopback_only_scope_violation",
                "local_access_scope='loopback_only' permits loopback literals or localhost only.",
            )
        if scheme == "http":
            raise UrlPolicyError(
                "public_or_ambiguous_http_hostname_denied",
                "Cleartext HTTP is denied for non-localhost DNS hostnames; use HTTPS or a canonical loopback/RFC1918 IP literal with explicit opt-in.",
            )

    default_port = 443 if scheme == "https" else 80
    effective_port = default_port if explicit_port is None else explicit_port
    host_for_origin = f"[{host}]" if host_kind == "ipv6" else host
    if effective_port == default_port:
        canonical_origin = f"{scheme}://{host_for_origin}"
    else:
        canonical_origin = f"{scheme}://{host_for_origin}:{effective_port}"

    canonical_base_url = f"{canonical_origin}{norm_path}"
    return ValidatedEndpoint(
        scheme=scheme,
        host=host,
        port=effective_port,
        base_path=norm_path,
        canonical_origin=canonical_origin,
        canonical_base_url=canonical_base_url,
        host_kind=host_kind,
        ip_classification=ip_cls,
    )
