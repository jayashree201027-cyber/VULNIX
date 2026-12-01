"""Strict URL validation, IP filtering, and SSRF / DNS-rebinding protections."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import List
from urllib.parse import urlsplit, urlunsplit

from config import ALLOWED_TARGET_URL_PORTS, MAX_URL_LENGTH

PROHIBITED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

PROHIBITED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home",
    ".lan",
    ".corp",
    ".arpa",
)

PROHIBITED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # Carrier-grade NAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local / Cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),      # Private RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # Private RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved / Broadcast
    ipaddress.ip_network("::/128"),             # Unspecified IPv6
    ipaddress.ip_network("::1/128"),            # Loopback IPv6
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped IPv6
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64
    ipaddress.ip_network("100::/64"),           # Discard-Only
    ipaddress.ip_network("fc00::/7"),           # Unique local IPv6
    ipaddress.ip_network("fe80::/10"),          # Link-local IPv6
    ipaddress.ip_network("ff00::/8"),           # Multicast IPv6
)

HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class ValidationError(ValueError):
    """Raised when a target URL or resolved network destination fails safety checks."""


@dataclass(frozen=True)
class ValidatedTarget:
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    resolved_ips: List[str]
    primary_ip: str


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str represents a publicly routable IP address."""
    if "%" in ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Inspect wrapped IPv4 addresses inside IPv6 transition mechanisms
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public_ip(str(ip.ipv4_mapped))
        if ip.sixtofour is not None and not is_public_ip(str(ip.sixtofour)):
            return False
        if ip.teredo is not None:
            client, server = ip.teredo
            if not is_public_ip(str(client)) or not is_public_ip(str(server)):
                return False

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False

    for network in PROHIBITED_NETWORKS:
        if ip in network:
            return False

    return True


def _validate_hostname_syntax(hostname: str) -> str:
    """Validate hostname format and reject prohibited internal/obfuscated forms."""
    clean = hostname.strip().rstrip(".").lower()
    if not clean or len(clean) > 253:
        raise ValidationError("Invalid hostname length.")

    if "%" in clean or "\\" in clean or "@" in clean or " " in clean:
        raise ValidationError("Hostname contains disallowed characters.")

    if clean in PROHIBITED_HOSTNAMES or any(clean.endswith(sfx) for sfx in PROHIBITED_SUFFIXES):
        raise ValidationError("Scanning local, internal, or metadata hostnames is prohibited.")

    # Reject pure integer or hex-like IP representations (e.g. 2130706433, 0x7f000001)
    if clean.isdigit() or clean.startswith("0x"):
        raise ValidationError("Obfuscated IP hostnames are not permitted.")

    # Allow valid public IP literals (IPv4 or IPv6), checking public routability immediately
    try:
        ip = ipaddress.ip_address(clean)
        if not is_public_ip(str(ip)):
            raise ValidationError("Target IP address is in a prohibited or non-public range.")
        return clean
    except ValueError:
        pass

    # Reject dotted-quad with octal/hex octets such as 0177.0.0.1
    parts = clean.split(".")
    if len(parts) == 4 and all(re.match(r"^(0x[0-9a-f]+|[0-9]+)$", p) for p in parts):
        raise ValidationError("Non-standard numeric IP addresses are not permitted.")

    if "." not in clean:
        raise ValidationError("Target hostname must be a valid fully qualified domain name.")

    # Convert IDN domains cleanly via IDNA if needed
    try:
        ascii_host = clean.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValidationError("Hostname contains invalid characters.") from exc

    labels = ascii_host.split(".")
    if any(not HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise ValidationError("Hostname contains invalid DNS labels.")

    # TLD cannot be purely numeric
    if labels[-1].isdigit():
        raise ValidationError("Invalid top-level domain.")

    return ascii_host


def resolve_and_validate_ips(hostname: str, port: int) -> List[str]:
    """Resolve DNS for hostname and verify every returned IP is publicly routable."""
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValidationError("Could not resolve target domain name via DNS.") from exc

    ips: List[str] = []
    seen = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = sockaddr[0]
        if not is_public_ip(raw_ip):
            raise ValidationError(
                "Target resolved to a restricted internal, loopback, link-local, or non-public IP address."
            )
        if raw_ip not in seen:
            seen.add(raw_ip)
            ips.append(raw_ip)

    if not ips:
        raise ValidationError("DNS resolution returned no usable public IP addresses.")

    return ips


def validate_target_url(raw_url: str, resolve_dns: bool = True) -> ValidatedTarget:
    """Strictly validate a user-provided target URL and (optionally) its DNS resolution."""
    if not isinstance(raw_url, str):
        raise ValidationError("Target URL must be a text string.")

    url = raw_url.strip()
    if not url:
        raise ValidationError("Please enter a target URL to scan.")
    if len(url) > MAX_URL_LENGTH:
        raise ValidationError(f"Target URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters.")
    if CONTROL_CHARS_RE.search(url):
        raise ValidationError("Target URL contains invalid control characters.")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError("Only http:// and https:// URLs are supported.")

    if parsed.username is not None or parsed.password is not None:
        raise ValidationError("Embedded credentials in URLs are not permitted.")

    if not parsed.hostname:
        raise ValidationError("Target URL must include a valid domain name or public IP.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValidationError("Target URL contains an invalid port number.") from exc

    default_port = 443 if scheme == "https" else 80
    port = explicit_port if explicit_port is not None else default_port

    if port not in ALLOWED_TARGET_URL_PORTS:
        allowed_str = ", ".join(str(p) for p in sorted(ALLOWED_TARGET_URL_PORTS))
        raise ValidationError(
            f"Port {port} is not permitted. Allowed web ports: {allowed_str}."
        )

    ascii_host = _validate_hostname_syntax(parsed.hostname)

    # Rebuild normalized URL without fragment
    netloc = ascii_host
    if explicit_port is not None and explicit_port != default_port:
        if ":" in ascii_host:
            netloc = f"[{ascii_host}]:{port}"
        else:
            netloc = f"{ascii_host}:{port}"
    elif ":" in ascii_host:
        netloc = f"[{ascii_host}]"

    path = parsed.path or "/"
    normalized_url = urlunsplit((scheme, netloc, path, parsed.query, ""))
    path_and_query = path + (f"?{parsed.query}" if parsed.query else "")

    resolved_ips: List[str] = []
    primary_ip = ""
    if resolve_dns:
        resolved_ips = resolve_and_validate_ips(ascii_host, port)
        primary_ip = resolved_ips[0]

    return ValidatedTarget(
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=ascii_host,
        port=port,
        path_and_query=path_and_query,
        resolved_ips=resolved_ips,
        primary_ip=primary_ip,
    )
