"""Real passive-first security checks and limited software identification for VULNIX."""

from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

try:
    import certifi
except ImportError:  # pragma: no cover
    certifi = None

from config import (
    ALLOWED_PREDEFINED_PORTS,
    MAX_ROBOTS_BYTES,
    PORT_CHECK_TIMEOUT_SECONDS,
    TLS_TIMEOUT_SECONDS,
)
from vulnix.http_client import RequestBudget, SafeHttpError, SafeHttpResponse, safe_fetch
from vulnix.validation import ValidatedTarget, ValidationError, is_public_ip

SENSITIVE_ROBOTS_KEYWORDS = (
    "/admin",
    "/administrator",
    "/wp-admin",
    "/config",
    "/backup",
    "/backups",
    "/.git",
    "/.env",
    "/private",
    "/internal",
    "/secret",
    "/database",
    "/db",
    "/phpinfo",
    "/server-status",
    "/cgi-bin",
)

SESSION_COOKIE_HINTS = (
    "session",
    "sessid",
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "auth",
    "token",
    "jwt",
    "sid",
)

SOFTWARE_VERSION_PATTERNS = (
    re.compile(r"\b(nginx|apache|lighttpd|caddy|envoy|gunicorn|uvicorn|cloudflare|litespeed|openresty|microsoft-iis)/([0-9]+(?:\.[0-9]+){1,3})\b", re.I),
    re.compile(r"\b(php|express|asp\.net|django|flask|wordpress|drupal|joomla|next\.js)/?([0-9]+(?:\.[0-9]+){1,3})\b", re.I),
    re.compile(r"\b(apache|nginx|wordpress|drupal|joomla|ghost)\s+([0-9]+(?:\.[0-9]+){1,3})\b", re.I),
)

META_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']{1,120})["\']',
    re.I,
)
META_GENERATOR_ALT_RE = re.compile(
    r'<meta[^>]+content=["\']([^"\']{1,120})["\'][^>]+name=["\']generator["\']',
    re.I,
)
INSECURE_FORM_RE = re.compile(r'<form[^>]+action=["\'](http://[^"\']+)["\']', re.I)
MIXED_ACTIVE_RE = re.compile(r'<(?:script|iframe)[^>]+src=["\'](http://[^"\']+)["\']', re.I)


def make_finding(
    *,
    name: str,
    severity: str,
    status: str,
    category: str,
    description: str,
    evidence: str,
    risk: str,
    recommendation: str,
) -> Dict[str, str]:
    """Build a normalized finding dictionary."""
    return {
        "name": name,
        "severity": severity,
        "status": status,
        "category": category,
        "description": description,
        "evidence": evidence,
        "risk": risk,
        "recommendation": recommendation,
    }


def _get_header_ci(headers: Dict[str, str], name: str) -> Optional[str]:
    """Case-insensitive HTTP header lookup."""
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


def check_https_usage(initial_url: str, response: SafeHttpResponse) -> Dict[str, str]:
    """Check 1: Verify whether the target enforces HTTPS."""
    initial_scheme = urlsplit(initial_url).scheme.lower()
    final_scheme = response.final_target.scheme.lower()

    if final_scheme == "https":
        if initial_scheme == "http":
            evidence = (
                f"Initial request to {initial_url} redirected to HTTPS ({response.final_url})."
            )
        else:
            evidence = f"Target served directly over HTTPS at {response.final_url}."
        return make_finding(
            name="HTTPS Usage",
            severity="Informational",
            status="PASS",
            category="Transport & TLS",
            description="Verifies that the website communicates over encrypted HTTPS.",
            evidence=evidence,
            risk="None. Transport encryption is active for the final destination.",
            recommendation="Continue enforcing HTTPS across all pages, APIs, and subdomains.",
        )

    return make_finding(
        name="HTTPS Usage",
        severity="High",
        status="FAIL",
        category="Transport & TLS",
        description="Verifies that the website communicates over encrypted HTTPS.",
        evidence=f"Final destination {response.final_url} uses unencrypted HTTP (status {response.status_code}).",
        risk="Data, credentials, and session cookies transmitted over HTTP can be intercepted or tampered with on the network.",
        recommendation="Configure a valid TLS certificate and permanently redirect all HTTP (port 80) traffic to HTTPS (port 443).",
    )


def inspect_tls_certificate(target: ValidatedTarget) -> Tuple[List[Dict[str, str]], Dict[str, str]]:
    """Checks 2 & 3: Validate SSL/TLS certificate chain, hostname match, protocol, and expiry."""
    tls_meta: Dict[str, str] = {}
    if target.scheme != "https":
        return [
            make_finding(
                name="SSL/TLS Certificate Validity",
                severity="Informational",
                status="INFORMATIONAL",
                category="Transport & TLS",
                description="Verifies the authenticity, trust chain, and hostname match of the TLS certificate.",
                evidence="Target final URL uses HTTP rather than HTTPS; no TLS handshake performed.",
                risk="Without HTTPS, TLS certificate protection is absent.",
                recommendation="Enable HTTPS with a certificate issued by a trusted Certificate Authority.",
            ),
            make_finding(
                name="SSL Certificate Expiry",
                severity="Informational",
                status="INFORMATIONAL",
                category="Transport & TLS",
                description="Checks the certificate expiration date and remaining validity window.",
                evidence="Not applicable because the target did not serve over HTTPS.",
                risk="N/A without HTTPS.",
                recommendation="Monitor certificate renewal once HTTPS is enabled.",
            ),
        ], tls_meta

    connect_ip = target.primary_ip
    if not connect_ip or not is_public_ip(connect_ip):
        return [
            make_finding(
                name="SSL/TLS Certificate Validity",
                severity="Medium",
                status="ERROR",
                category="Transport & TLS",
                description="Verifies the authenticity, trust chain, and hostname match of the TLS certificate.",
                evidence="Could not perform TLS inspection because target IP validation did not yield a public IP.",
                risk="TLS posture could not be verified.",
                recommendation="Ensure the domain resolves to a valid public IP address.",
            )
        ], tls_meta

    cafile = certifi.where() if certifi is not None else None
    context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    findings: List[Dict[str, str]] = []
    cert: Optional[Dict[str, Any]] = None
    tls_version = ""
    cipher_name = ""

    try:
        with socket.create_connection((connect_ip, target.port), timeout=TLS_TIMEOUT_SECONDS) as raw_sock:
            peer_ip = raw_sock.getpeername()[0]
            if not is_public_ip(peer_ip):
                raise ValidationError("TLS peer IP resolved to a non-public address.")
            with context.wrap_socket(raw_sock, server_hostname=target.hostname) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version() or "Unknown"
                cipher_info = ssock.cipher()
                cipher_name = cipher_info[0] if cipher_info else "Unknown"

        tls_meta["tls_version"] = tls_version
        tls_meta["tls_cipher"] = cipher_name

        # Check protocol strength
        if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            findings.append(
                make_finding(
                    name="SSL/TLS Certificate Validity",
                    severity="High",
                    status="FAIL",
                    category="Transport & TLS",
                    description="Verifies TLS certificate trust, hostname match, and protocol version.",
                    evidence=f"Certificate trusted for {target.hostname}, but negotiated deprecated protocol {tls_version} ({cipher_name}).",
                    risk="Deprecated TLS versions (1.0/1.1) have known cryptographic weaknesses.",
                    recommendation="Disable TLS 1.0 and TLS 1.1 and enforce TLS 1.2 or TLS 1.3.",
                )
            )
        else:
            subject = dict(x[0] for x in cert.get("subject", ())) if cert else {}
            issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
            cn = subject.get("commonName", target.hostname)
            issuer_org = issuer.get("organizationName") or issuer.get("commonName") or "Trusted CA"
            tls_meta["cert_subject"] = str(cn)
            tls_meta["cert_issuer"] = str(issuer_org)

            findings.append(
                make_finding(
                    name="SSL/TLS Certificate Validity",
                    severity="Informational",
                    status="PASS",
                    category="Transport & TLS",
                    description="Verifies TLS certificate trust chain, hostname match, and protocol version.",
                    evidence=f"Valid certificate for {cn} issued by {issuer_org}. Negotiated {tls_version} ({cipher_name}).",
                    risk="None. Certificate is trusted and matches the target hostname.",
                    recommendation="Maintain automated certificate management and prefer TLS 1.3 where supported.",
                )
            )

        # Check 3: SSL Certificate Expiry
        not_after_raw = cert.get("notAfter") if cert else None
        if not_after_raw:
            expiry_ts = ssl.cert_time_to_seconds(not_after_raw)
            expiry_dt = datetime.fromtimestamp(expiry_ts, tz=timezone.utc)
            now_dt = datetime.now(timezone.utc)
            days_remaining = int((expiry_dt - now_dt).total_seconds() // 86400)
            tls_meta["cert_expires_at"] = expiry_dt.strftime("%Y-%m-%d %H:%M UTC")
            tls_meta["cert_days_remaining"] = str(days_remaining)

            if days_remaining < 0:
                findings.append(
                    make_finding(
                        name="SSL Certificate Expiry",
                        severity="Critical",
                        status="FAIL",
                        category="Transport & TLS",
                        description="Checks the certificate expiration date and remaining validity window.",
                        evidence=f"Certificate expired on {tls_meta['cert_expires_at']} ({abs(days_remaining)} day(s) ago).",
                        risk="Browsers block expired certificates with security warnings, breaking trust and availability.",
                        recommendation="Renew and deploy a valid TLS certificate immediately.",
                    )
                )
            elif days_remaining < 14:
                findings.append(
                    make_finding(
                        name="SSL Certificate Expiry",
                        severity="High",
                        status="FAIL",
                        category="Transport & TLS",
                        description="Checks the certificate expiration date and remaining validity window.",
                        evidence=f"Certificate expires on {tls_meta['cert_expires_at']} ({days_remaining} day(s) remaining).",
                        risk="Imminent certificate expiration risks service outage and browser trust errors.",
                        recommendation="Renew the TLS certificate immediately and verify automated renewal.",
                    )
                )
            elif days_remaining < 30:
                findings.append(
                    make_finding(
                        name="SSL Certificate Expiry",
                        severity="Medium",
                        status="WARNING",
                        category="Transport & TLS",
                        description="Checks the certificate expiration date and remaining validity window.",
                        evidence=f"Certificate expires on {tls_meta['cert_expires_at']} ({days_remaining} day(s) remaining).",
                        risk="Certificate is approaching expiration and should be renewed soon.",
                        recommendation="Schedule certificate renewal before the 30-day threshold.",
                    )
                )
            else:
                findings.append(
                    make_finding(
                        name="SSL Certificate Expiry",
                        severity="Informational",
                        status="PASS",
                        category="Transport & TLS",
                        description="Checks the certificate expiration date and remaining validity window.",
                        evidence=f"Certificate valid until {tls_meta['cert_expires_at']} ({days_remaining} day(s) remaining).",
                        risk="None. Certificate has adequate remaining validity.",
                        recommendation="Ensure automated certificate renewal (e.g., ACME/Certbot) remains active.",
                    )
                )
        else:
            findings.append(
                make_finding(
                    name="SSL Certificate Expiry",
                    severity="Low",
                    status="ERROR",
                    category="Transport & TLS",
                    description="Checks the certificate expiration date and remaining validity window.",
                    evidence="Certificate metadata did not include a readable notAfter timestamp.",
                    risk="Certificate expiry could not be confirmed.",
                    recommendation="Inspect the certificate validity dates manually.",
                )
            )

    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", "") or "Certificate trust or hostname verification failed"
        findings.append(
            make_finding(
                name="SSL/TLS Certificate Validity",
                severity="High",
                status="FAIL",
                category="Transport & TLS",
                description="Verifies TLS certificate trust chain and hostname match.",
                evidence=f"TLS certificate verification failed: {reason}.",
                risk="Untrusted, self-signed, expired, or mismatched certificates allow man-in-the-middle interception.",
                recommendation="Install a valid certificate from a trusted CA matching the domain name and full intermediate chain.",
            )
        )
        findings.append(
            make_finding(
                name="SSL Certificate Expiry",
                severity="Medium",
                status="ERROR",
                category="Transport & TLS",
                description="Checks the certificate expiration date and remaining validity window.",
                evidence="Expiry check skipped because TLS certificate verification failed.",
                risk="Certificate validity window could not be verified safely.",
                recommendation="Resolve the certificate verification error and re-scan.",
            )
        )
    except (ssl.SSLError, socket.timeout, TimeoutError, OSError, ValidationError):
        findings.append(
            make_finding(
                name="SSL/TLS Certificate Validity",
                severity="Medium",
                status="ERROR",
                category="Transport & TLS",
                description="Verifies TLS certificate trust chain and hostname match.",
                evidence=f"TLS handshake to {target.hostname}:{target.port} timed out or failed.",
                risk="Could not verify transport security configuration.",
                recommendation="Verify that port 443 is reachable and configured with a valid TLS listener.",
            )
        )
        findings.append(
            make_finding(
                name="SSL Certificate Expiry",
                severity="Low",
                status="ERROR",
                category="Transport & TLS",
                description="Checks the certificate expiration date and remaining validity window.",
                evidence="Expiry could not be retrieved because the TLS handshake failed.",
                risk="Certificate expiration status is unverified.",
                recommendation="Ensure TLS connectivity is available and re-run the scan.",
            )
        )

    return findings, tls_meta


def check_security_headers(response: SafeHttpResponse) -> List[Dict[str, str]]:
    """Checks 4-10: Analyze core HTTP security headers accurately by real impact."""
    headers = response.headers
    is_https = response.final_target.scheme == "https"
    findings: List[Dict[str, str]] = []

    core_header_names = (
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    )
    present_core = [h for h in core_header_names if _get_header_ci(headers, h) is not None]

    # Check 4: HTTP Security Headers Overview (informational summary to avoid double-penalty)
    findings.append(
        make_finding(
            name="HTTP Security Headers Baseline",
            severity="Informational",
            status="PASS" if len(present_core) == len(core_header_names) else "INFORMATIONAL",
            category="Security Headers",
            description="Summarizes the presence of six standard HTTP browser hardening headers.",
            evidence=(
                f"Detected {len(present_core)} of {len(core_header_names)} core security headers: "
                + (", ".join(present_core) if present_core else "None")
                + "."
            ),
            risk="Missing defense-in-depth headers reduce browser-side protection against XSS, clickjacking, and MIME sniffing.",
            recommendation="Configure missing security headers at the web server or reverse proxy layer.",
        )
    )

    # Check 5: Content-Security-Policy
    csp = _get_header_ci(headers, "Content-Security-Policy")
    if not csp:
        findings.append(
            make_finding(
                name="Content-Security-Policy (CSP)",
                severity="Medium",
                status="FAIL",
                category="Security Headers",
                description="Checks for a Content-Security-Policy header restricting script and resource origins.",
                evidence="Content-Security-Policy header is not present in the HTTP response.",
                risk="Without CSP, the browser has weaker defense-in-depth against Cross-Site Scripting (XSS) and unauthorized script loading.",
                recommendation="Define a restrictive Content-Security-Policy (e.g., default-src 'self'; object-src 'none'; base-uri 'self').",
            )
        )
    else:
        csp_lower = csp.lower()
        weak_tokens = []
        if "'unsafe-inline'" in csp_lower:
            weak_tokens.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            weak_tokens.append("'unsafe-eval'")
        if re.search(r"(?:default-src|script-src)\s+[^;]*\*", csp_lower):
            weak_tokens.append("wildcard (*)")

        if weak_tokens:
            findings.append(
                make_finding(
                    name="Content-Security-Policy (CSP)",
                    severity="Low",
                    status="WARNING",
                    category="Security Headers",
                    description="Checks for a Content-Security-Policy header restricting script and resource origins.",
                    evidence=f"CSP present ({csp[:180]}) but uses permissive directives: {', '.join(weak_tokens)}.",
                    risk="Permissive CSP directives such as 'unsafe-inline' or wildcards weaken XSS mitigation.",
                    recommendation="Replace 'unsafe-inline'/'unsafe-eval' with cryptographic nonces or hashes and avoid wildcard script sources.",
                )
            )
        else:
            findings.append(
                make_finding(
                    name="Content-Security-Policy (CSP)",
                    severity="Informational",
                    status="PASS",
                    category="Security Headers",
                    description="Checks for a Content-Security-Policy header restricting script and resource origins.",
                    evidence=f"CSP header configured: {csp[:200]}",
                    risk="None observed in header syntax.",
                    recommendation="Periodically audit CSP directives and enable report-uri/report-to monitoring.",
                )
            )

    # Check 6: Strict-Transport-Security (HSTS)
    hsts = _get_header_ci(headers, "Strict-Transport-Security")
    if not is_https:
        findings.append(
            make_finding(
                name="Strict-Transport-Security (HSTS)",
                severity="Informational",
                status="INFORMATIONAL",
                category="Security Headers",
                description="Checks whether HSTS instructs browsers to require HTTPS connections.",
                evidence="HSTS check is informational because the final response was served over HTTP.",
                risk="Browsers ignore HSTS headers sent over plain HTTP.",
                recommendation="Enable HTTPS first, then send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            )
        )
    elif not hsts:
        findings.append(
            make_finding(
                name="Strict-Transport-Security (HSTS)",
                severity="Medium",
                status="FAIL",
                category="Security Headers",
                description="Checks whether HSTS instructs browsers to require HTTPS connections.",
                evidence="Strict-Transport-Security header is missing on the HTTPS response.",
                risk="Users typing the domain without https:// or clicking http:// links could be exposed to SSL-stripping attacks on first visit.",
                recommendation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains after confirming full HTTPS support.",
            )
        )
    else:
        max_age_match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        max_age = int(max_age_match.group(1)) if max_age_match else -1
        if max_age <= 0:
            findings.append(
                make_finding(
                    name="Strict-Transport-Security (HSTS)",
                    severity="Medium",
                    status="FAIL",
                    category="Security Headers",
                    description="Checks whether HSTS instructs browsers to require HTTPS connections.",
                    evidence=f"HSTS header present ({hsts}) with invalid or zero max-age.",
                    risk="A max-age of 0 disables HSTS protection.",
                    recommendation="Set max-age to at least 31536000 (1 year).",
                )
            )
        elif max_age < 15552000:
            findings.append(
                make_finding(
                    name="Strict-Transport-Security (HSTS)",
                    severity="Low",
                    status="WARNING",
                    category="Security Headers",
                    description="Checks whether HSTS instructs browsers to require HTTPS connections.",
                    evidence=f"HSTS header present ({hsts}), but max-age={max_age} seconds is under 180 days.",
                    risk="Short HSTS caching intervals reduce long-term downgrade protection.",
                    recommendation="Increase HSTS max-age to at least 31536000 seconds.",
                )
            )
        else:
            findings.append(
                make_finding(
                    name="Strict-Transport-Security (HSTS)",
                    severity="Informational",
                    status="PASS",
                    category="Security Headers",
                    description="Checks whether HSTS instructs browsers to require HTTPS connections.",
                    evidence=f"HSTS properly configured: {hsts}",
                    risk="None.",
                    recommendation="Consider adding includeSubDomains and preload if all subdomains support HTTPS.",
                )
            )

    # Check 7: X-Content-Type-Options
    xcto = _get_header_ci(headers, "X-Content-Type-Options")
    if not xcto:
        findings.append(
            make_finding(
                name="X-Content-Type-Options",
                severity="Low",
                status="FAIL",
                category="Security Headers",
                description="Verifies that MIME-type sniffing is disabled via X-Content-Type-Options.",
                evidence="X-Content-Type-Options header is missing.",
                risk="Older or permissive browsers may MIME-sniff non-script responses into executable content.",
                recommendation="Add header: X-Content-Type-Options: nosniff.",
            )
        )
    elif xcto.strip().lower() == "nosniff":
        findings.append(
            make_finding(
                name="X-Content-Type-Options",
                severity="Informational",
                status="PASS",
                category="Security Headers",
                description="Verifies that MIME-type sniffing is disabled via X-Content-Type-Options.",
                evidence=f"X-Content-Type-Options: {xcto}",
                risk="None.",
                recommendation="Keep X-Content-Type-Options: nosniff enabled on all responses.",
            )
        )
    else:
        findings.append(
            make_finding(
                name="X-Content-Type-Options",
                severity="Low",
                status="WARNING",
                category="Security Headers",
                description="Verifies that MIME-type sniffing is disabled via X-Content-Type-Options.",
                evidence=f"Unexpected value '{xcto}' (expected 'nosniff').",
                risk="Non-standard values may be ignored by browsers.",
                recommendation="Set X-Content-Type-Options strictly to 'nosniff'.",
            )
        )

    # Check 8: X-Frame-Options (and CSP frame-ancestors)
    xfo = _get_header_ci(headers, "X-Frame-Options")
    has_frame_ancestors = bool(csp and re.search(r"\bframe-ancestors\b", csp, re.I))
    if xfo:
        xfo_upper = xfo.strip().upper()
        if xfo_upper in ("DENY", "SAMEORIGIN"):
            findings.append(
                make_finding(
                    name="X-Frame-Options",
                    severity="Informational",
                    status="PASS",
                    category="Security Headers",
                    description="Checks anti-clickjacking framing restrictions.",
                    evidence=f"X-Frame-Options set to {xfo}.",
                    risk="None.",
                    recommendation="Also consider CSP frame-ancestors for modern browser coverage.",
                )
            )
        else:
            findings.append(
                make_finding(
                    name="X-Frame-Options",
                    severity="Low",
                    status="WARNING",
                    category="Security Headers",
                    description="Checks anti-clickjacking framing restrictions.",
                    evidence=f"X-Frame-Options has non-standard or deprecated value '{xfo}'.",
                    risk="Deprecated directives such as ALLOW-FROM are ignored in modern browsers.",
                    recommendation="Use X-Frame-Options: DENY or SAMEORIGIN alongside CSP frame-ancestors.",
                )
            )
    elif has_frame_ancestors:
        findings.append(
            make_finding(
                name="X-Frame-Options",
                severity="Informational",
                status="PASS",
                category="Security Headers",
                description="Checks anti-clickjacking framing restrictions.",
                evidence="X-Frame-Options is omitted, but CSP frame-ancestors directive is present.",
                risk="None in modern browsers.",
                recommendation="Optionally include X-Frame-Options: SAMEORIGIN for legacy browser compatibility.",
            )
        )
    else:
        findings.append(
            make_finding(
                name="X-Frame-Options",
                severity="Medium",
                status="FAIL",
                category="Security Headers",
                description="Checks anti-clickjacking framing restrictions.",
                evidence="Neither X-Frame-Options nor CSP frame-ancestors was found.",
                risk="Attackers may embed the application in a hidden iframe to perform clickjacking attacks.",
                recommendation="Add X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'self'.",
            )
        )

    # Check 9: Referrer-Policy
    rp = _get_header_ci(headers, "Referrer-Policy")
    strong_rp = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "origin",
        "origin-when-cross-origin",
    }
    if not rp:
        findings.append(
            make_finding(
                name="Referrer-Policy",
                severity="Low",
                status="WARNING",
                category="Security Headers",
                description="Checks how much referrer URL information is shared with external origins.",
                evidence="Referrer-Policy header is missing.",
                risk="Without an explicit policy, browsers rely on defaults which may expose path or query details on some transitions.",
                recommendation="Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            )
        )
    elif any(tok.strip().lower() == "unsafe-url" for tok in rp.split(",")):
        findings.append(
            make_finding(
                name="Referrer-Policy",
                severity="Low",
                status="WARNING",
                category="Security Headers",
                description="Checks how much referrer URL information is shared with external origins.",
                evidence=f"Referrer-Policy set to permissive value '{rp}'.",
                risk="unsafe-url sends full URLs (including query parameters) to third-party origins.",
                recommendation="Change Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
            )
        )
    elif any(tok.strip().lower() in strong_rp for tok in rp.split(",")):
        findings.append(
            make_finding(
                name="Referrer-Policy",
                severity="Informational",
                status="PASS",
                category="Security Headers",
                description="Checks how much referrer URL information is shared with external origins.",
                evidence=f"Referrer-Policy configured: {rp}",
                risk="None.",
                recommendation="Maintain strict Referrer-Policy across all routes.",
            )
        )
    else:
        findings.append(
            make_finding(
                name="Referrer-Policy",
                severity="Low",
                status="WARNING",
                category="Security Headers",
                description="Checks how much referrer URL information is shared with external origins.",
                evidence=f"Referrer-Policy value '{rp}' may leak more referrer detail than needed.",
                risk="Cross-origin requests may receive full origin/path context depending on browser handling.",
                recommendation="Prefer strict-origin-when-cross-origin or no-referrer.",
            )
        )

    # Check 10: Permissions-Policy
    pp = _get_header_ci(headers, "Permissions-Policy") or _get_header_ci(headers, "Feature-Policy")
    if pp:
        findings.append(
            make_finding(
                name="Permissions-Policy",
                severity="Informational",
                status="PASS",
                category="Security Headers",
                description="Checks whether browser features (camera, microphone, geolocation) are restricted.",
                evidence=f"Permissions policy header present: {pp[:180]}",
                risk="None.",
                recommendation="Keep unused powerful browser APIs explicitly disabled.",
            )
        )
    else:
        findings.append(
            make_finding(
                name="Permissions-Policy",
                severity="Low",
                status="WARNING",
                category="Security Headers",
                description="Checks whether browser features (camera, microphone, geolocation) are restricted.",
                evidence="Permissions-Policy header is not set.",
                risk="Missing Permissions-Policy leaves browser feature access governed by defaults if third-party frames or scripts load.",
                recommendation="Add Permissions-Policy (e.g., geolocation=(), microphone=(), camera=()).",
            )
        )

    return findings


def check_server_disclosure_and_software(response: SafeHttpResponse) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """
    Check 11 + Section 6 Software Version Detection.
    Never invents versions; marks detected software versions as informational and unverified.
    """
    headers = response.headers
    findings: List[Dict[str, str]] = []
    detected_software: List[Dict[str, str]] = []
    seen_software = set()

    banner_headers = {}
    for hname in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
        val = _get_header_ci(headers, hname)
        if val:
            banner_headers[hname] = val

    # Extract explicit versions from banner headers
    for hname, val in banner_headers.items():
        for pattern in SOFTWARE_VERSION_PATTERNS:
            for match in pattern.finditer(val):
                sw_name = match.group(1)
                sw_ver = match.group(2)
                key = (sw_name.lower(), sw_ver)
                if key not in seen_software:
                    seen_software.add(key)
                    detected_software.append(
                        {"software": sw_name, "version": sw_ver, "source": f"{hname} header"}
                    )

    # Also check benign HTML <meta name="generator"> if HTML was returned
    content_type = (_get_header_ci(headers, "Content-Type") or "").lower()
    if "text/html" in content_type and response.body_text:
        gen_match = META_GENERATOR_RE.search(response.body_text) or META_GENERATOR_ALT_RE.search(
            response.body_text
        )
        if gen_match:
            gen_val = gen_match.group(1).strip()
            for pattern in SOFTWARE_VERSION_PATTERNS:
                for match in pattern.finditer(gen_val):
                    sw_name, sw_ver = match.group(1), match.group(2)
                    key = (sw_name.lower(), sw_ver)
                    if key not in seen_software:
                        seen_software.add(key)
                        detected_software.append(
                            {
                                "software": sw_name,
                                "version": sw_ver,
                                "source": "HTML meta generator tag",
                            }
                        )

    # Check 11: Server Header Information Disclosure
    if not banner_headers:
        findings.append(
            make_finding(
                name="Server Header Information Disclosure",
                severity="Informational",
                status="PASS",
                category="Information Disclosure",
                description="Inspects Server and technology headers for unnecessary version banners.",
                evidence="No Server, X-Powered-By, or X-Generator headers were exposed.",
                risk="None.",
                recommendation="Continue suppressing detailed technology banners in production.",
            )
        )
    elif detected_software:
        exposed_str = "; ".join(f"{k}: {v}" for k, v in banner_headers.items())
        findings.append(
            make_finding(
                name="Server Header Information Disclosure",
                severity="Low",
                status="WARNING",
                category="Information Disclosure",
                description="Inspects Server and technology headers for unnecessary version banners.",
                evidence=f"Technology version banner(s) exposed: {exposed_str}",
                risk="Exposing exact software versions helps attackers fingerprint stack components more quickly.",
                recommendation="Configure the web server/framework to omit version numbers (e.g., server_tokens off in Nginx) and remove X-Powered-By.",
            )
        )
    else:
        exposed_str = "; ".join(f"{k}: {v}" for k, v in banner_headers.items())
        findings.append(
            make_finding(
                name="Server Header Information Disclosure",
                severity="Informational",
                status="INFORMATIONAL",
                category="Information Disclosure",
                description="Inspects Server and technology headers for unnecessary version banners.",
                evidence=f"Generic header(s) observed without specific version numbers: {exposed_str}",
                risk="Minimal; product names without version strings provide limited reconnaissance value.",
                recommendation="Remove X-Powered-By if unnecessary; keeping generic Server tokens is low risk.",
            )
        )

    # Section 6: Software Version Detection (Informational, never fabricates vulnerability status)
    if detected_software:
        sw_list = "; ".join(
            f"{item['software']} {item['version']} (from {item['source']})"
            for item in detected_software
        )
        findings.append(
            make_finding(
                name="Software Version Detection",
                severity="Informational",
                status="INFORMATIONAL",
                category="Information Disclosure",
                description="Identifies publicly advertised software versions from headers or HTML metadata.",
                evidence=(
                    f"Detected: {sw_list}. Note: Banner detection may be inaccurate due to proxies, CDNs, or "
                    "customized headers. Version detected. Vulnerability status has not been verified."
                ),
                risk="Version exposure alone does not confirm a vulnerability without checking vendor advisories or patch backports.",
                recommendation="Verify installed patch levels against official vendor security advisories and suppress version banners.",
            )
        )
    else:
        findings.append(
            make_finding(
                name="Software Version Detection",
                severity="Informational",
                status="INFORMATIONAL",
                category="Information Disclosure",
                description="Identifies publicly advertised software versions from headers or HTML metadata.",
                evidence="No explicit software version strings were detected in public headers or meta generator tags.",
                risk="None observed.",
                recommendation="Keep software updated and continue suppressing explicit version numbers.",
            )
        )

    return findings, detected_software


def check_cookie_security(response: SafeHttpResponse) -> Dict[str, str]:
    """Check 12: Inspect Set-Cookie attributes (Secure, HttpOnly, SameSite)."""
    cookies = response.set_cookie_headers
    if not cookies:
        return make_finding(
            name="Cookie Security Attributes",
            severity="Informational",
            status="INFORMATIONAL",
            category="Session & Cookies",
            description="Analyzes Set-Cookie headers for Secure, HttpOnly, and SameSite flags.",
            evidence="No Set-Cookie headers were returned in the initial HTTP response.",
            risk="No cookie exposure observed on the landing request.",
            recommendation="Ensure any authenticated/session cookies issued later enforce Secure, HttpOnly, and SameSite.",
        )

    is_https = response.final_target.scheme == "https"
    missing_secure: List[str] = []
    missing_httponly_session: List[str] = []
    missing_httponly_other: List[str] = []
    missing_samesite: List[str] = []

    for raw_cookie in cookies[:15]:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts:
            continue
        name_val = parts[0]
        cookie_name = name_val.split("=", 1)[0].strip()
        attrs_lower = {p.lower(): p for p in parts[1:]}
        has_secure = "secure" in attrs_lower
        has_httponly = "httponly" in attrs_lower
        samesite_vals = [p.split("=", 1)[1].strip().lower() for p in parts[1:] if p.lower().startswith("samesite=")]

        if is_https and not has_secure:
            missing_secure.append(cookie_name)
        if not has_httponly:
            if any(hint in cookie_name.lower() for hint in SESSION_COOKIE_HINTS):
                missing_httponly_session.append(cookie_name)
            else:
                missing_httponly_other.append(cookie_name)
        if not samesite_vals or ("none" in samesite_vals and not has_secure):
            missing_samesite.append(cookie_name)

    issues: List[str] = []
    if missing_secure:
        issues.append(f"missing Secure on [{', '.join(missing_secure)}]")
    if missing_httponly_session:
        issues.append(f"missing HttpOnly on session-like cookie(s) [{', '.join(missing_httponly_session)}]")
    if missing_httponly_other:
        issues.append(f"missing HttpOnly on [{', '.join(missing_httponly_other)}]")
    if missing_samesite:
        issues.append(f"missing/invalid SameSite on [{', '.join(missing_samesite)}]")

    if missing_secure or missing_httponly_session:
        return make_finding(
            name="Cookie Security Attributes",
            severity="Medium",
            status="FAIL",
            category="Session & Cookies",
            description="Analyzes Set-Cookie headers for Secure, HttpOnly, and SameSite flags.",
            evidence=f"Inspected {len(cookies)} cookie(s); found issues: {'; '.join(issues)}.",
            risk="Cookies without Secure or HttpOnly can be leaked over plaintext channels or accessed via client-side scripts (XSS).",
            recommendation="Set Secure, HttpOnly, and SameSite=Lax (or Strict) on all session and authentication cookies.",
        )

    if missing_httponly_other or missing_samesite:
        return make_finding(
            name="Cookie Security Attributes",
            severity="Low",
            status="WARNING",
            category="Session & Cookies",
            description="Analyzes Set-Cookie headers for Secure, HttpOnly, and SameSite flags.",
            evidence=f"Inspected {len(cookies)} cookie(s); minor attribute gaps: {'; '.join(issues)}.",
            risk="Missing SameSite or HttpOnly attributes reduce defense-in-depth against CSRF and cookie theft.",
            recommendation="Add SameSite=Lax/Strict and HttpOnly where cookies do not require JavaScript access.",
        )

    return make_finding(
        name="Cookie Security Attributes",
        severity="Informational",
        status="PASS",
        category="Session & Cookies",
        description="Analyzes Set-Cookie headers for Secure, HttpOnly, and SameSite flags.",
        evidence=f"All {len(cookies)} observed cookie(s) include Secure, HttpOnly, and SameSite attributes.",
        risk="None observed.",
        recommendation="Keep strict cookie flags enforced across all application endpoints.",
    )


def check_robots_txt(target: ValidatedTarget, budget: RequestBudget) -> Dict[str, str]:
    """Check 13: Fetch and passively analyze robots.txt without crawling disallowed paths."""
    netloc = target.hostname
    default_port = 443 if target.scheme == "https" else 80
    if target.port != default_port:
        netloc = f"[{netloc}]:{target.port}" if ":" in netloc else f"{netloc}:{target.port}"
    elif ":" in netloc:
        netloc = f"[{netloc}]"

    robots_url = urlunsplit((target.scheme, netloc, "/robots.txt", "", ""))

    try:
        robots_resp = safe_fetch(
            robots_url,
            budget=budget,
            max_bytes=MAX_ROBOTS_BYTES,
            follow_redirects=True,
            verify_tls=True,
        )
    except (SafeHttpError, ValidationError) as exc:
        return make_finding(
            name="robots.txt Analysis",
            severity="Informational",
            status="INFORMATIONAL",
            category="Information Disclosure",
            description="Passively inspects /robots.txt for exposed sensitive path hints without crawling them.",
            evidence=f"Could not retrieve /robots.txt ({exc}).",
            risk="None confirmed.",
            recommendation="Ensure sensitive administrative endpoints rely on authentication rather than robots.txt obscurity.",
        )

    if robots_resp.status_code != 200:
        return make_finding(
            name="robots.txt Analysis",
            severity="Informational",
            status="INFORMATIONAL",
            category="Information Disclosure",
            description="Passively inspects /robots.txt for exposed sensitive path hints without crawling them.",
            evidence=f"/robots.txt returned HTTP {robots_resp.status_code}.",
            risk="None observed.",
            recommendation="If you use robots.txt, avoid listing sensitive administrative or backup paths inside it.",
        )

    disallow_paths = []
    sensitive_hits = []
    for line in robots_resp.body_text.splitlines():
        clean_line = line.split("#", 1)[0].strip()
        if clean_line.lower().startswith("disallow:"):
            path_val = clean_line.split(":", 1)[1].strip()
            if path_val:
                disallow_paths.append(path_val)
                lower_path = path_val.lower()
                if any(kw in lower_path for kw in SENSITIVE_ROBOTS_KEYWORDS):
                    sensitive_hits.append(path_val)

    if sensitive_hits:
        sample = ", ".join(sensitive_hits[:6])
        return make_finding(
            name="robots.txt Analysis",
            severity="Low",
            status="WARNING",
            category="Information Disclosure",
            description="Passively inspects /robots.txt for exposed sensitive path hints without crawling them.",
            evidence=f"/robots.txt is accessible (HTTP 200) with {len(disallow_paths)} Disallow rule(s). Potentially sensitive path hints: {sample}",
            risk="robots.txt is publicly readable; listing admin, config, or backup paths advertises their existence to anyone.",
            recommendation="Protect sensitive routes with authentication/IP controls and remove sensitive path names from robots.txt.",
        )

    return make_finding(
        name="robots.txt Analysis",
        severity="Informational",
        status="PASS",
        category="Information Disclosure",
        description="Passively inspects /robots.txt for exposed sensitive path hints without crawling them.",
        evidence=f"/robots.txt retrieved (HTTP 200) with {len(disallow_paths)} Disallow directive(s) and no obvious sensitive path hints.",
        risk="None observed.",
        recommendation="Continue keeping sensitive administrative paths out of robots.txt.",
    )


def check_http_response_analysis(response: SafeHttpResponse) -> Dict[str, str]:
    """Check 14: Basic HTTP response analysis (status, CORS, mixed active content, insecure forms)."""
    headers = response.headers
    is_https = response.final_target.scheme == "https"
    content_type = (_get_header_ci(headers, "Content-Type") or "").lower()

    issues: List[str] = []
    highest_severity = "Informational"
    status = "PASS"

    # CORS wildcard inspection
    acao = _get_header_ci(headers, "Access-Control-Allow-Origin")
    acac = _get_header_ci(headers, "Access-Control-Allow-Credentials")
    if acao and acao.strip() == "*":
        if acac and acac.strip().lower() == "true":
            issues.append("Access-Control-Allow-Origin: * combined with Allow-Credentials: true")
            highest_severity = "Medium"
            status = "FAIL"
        else:
            issues.append("Permissive CORS wildcard Access-Control-Allow-Origin: *")
            if status == "PASS":
                highest_severity = "Low"
                status = "WARNING"

    # Passive HTML inspection (no active probing)
    if "text/html" in content_type and response.body_text and is_https:
        insecure_forms = INSECURE_FORM_RE.findall(response.body_text)
        mixed_active = MIXED_ACTIVE_RE.findall(response.body_text)
        if insecure_forms:
            issues.append(f"{len(insecure_forms)} HTML form(s) with plain http:// action on HTTPS page")
            highest_severity = "Medium"
            status = "FAIL"
        if mixed_active:
            issues.append(f"{len(mixed_active)} active script/iframe reference(s) over plain http://")
            if status != "FAIL":
                highest_severity = "Medium"
                status = "WARNING"

    if response.status_code >= 500:
        issues.append(f"Target returned server error HTTP {response.status_code}")
        if status == "PASS":
            highest_severity = "Low"
            status = "WARNING"

    evidence_parts = [
        f"Final HTTP status: {response.status_code}",
        f"Content-Type: {content_type or 'unspecified'}",
        f"Redirects followed: {len(response.redirect_chain)}",
    ]
    if issues:
        evidence_parts.append("Observations: " + "; ".join(issues))

    if status == "FAIL":
        return make_finding(
            name="Basic HTTP Response Analysis",
            severity=highest_severity,
            status="FAIL",
            category="Response & Content",
            description="Analyzes HTTP response status, CORS configuration, and passive HTML transport safety.",
            evidence=". ".join(evidence_parts) + ".",
            risk="Insecure form actions or misconfigured CORS can expose submitted data or relax origin boundaries.",
            recommendation="Use HTTPS for all form actions and embedded scripts, and restrict CORS origins to trusted domains.",
        )
    if status == "WARNING":
        return make_finding(
            name="Basic HTTP Response Analysis",
            severity=highest_severity,
            status="WARNING",
            category="Response & Content",
            description="Analyzes HTTP response status, CORS configuration, and passive HTML transport safety.",
            evidence=". ".join(evidence_parts) + ".",
            risk="Permissive CORS or mixed-content references weaken browser origin and transport guarantees.",
            recommendation="Review CORS policies and update any http:// active subresources to https://.",
        )

    return make_finding(
        name="Basic HTTP Response Analysis",
        severity="Informational",
        status="PASS",
        category="Response & Content",
        description="Analyzes HTTP response status, CORS configuration, and passive HTML transport safety.",
        evidence=". ".join(evidence_parts) + ". No insecure forms, mixed active scripts, or wildcard CORS issues observed.",
        risk="None observed.",
        recommendation="Continue validating response headers and keeping all page subresources on HTTPS.",
    )


def _probe_single_port(ip_addr: str, port: int) -> bool:
    """Connect-only check for one predefined port."""
    try:
        with socket.create_connection((ip_addr, port), timeout=PORT_CHECK_TIMEOUT_SECONDS):
            return True
    except OSError:
        return False


def check_predefined_ports(target: ValidatedTarget) -> Tuple[Dict[str, str], List[Dict[str, object]]]:
    """
    Safely check ONLY the small predefined web port list (80, 443, 8080, 8443).
    Arbitrary ports or port ranges are never accepted.
    """
    ip_addr = target.primary_ip
    if not ip_addr or not is_public_ip(ip_addr):
        return (
            make_finding(
                name="Predefined Common Web Ports Check",
                severity="Informational",
                status="ERROR",
                category="Network Exposure",
                description="Checks TCP reachability on a small predefined set of standard web ports (80, 443, 8080, 8443).",
                evidence="Skipped because a validated public IP address was unavailable.",
                risk="Port reachability could not be verified.",
                recommendation="Verify target DNS resolution.",
            ),
            [],
        )

    ports = sorted(ALLOWED_PREDEFINED_PORTS.keys())
    open_ports: List[Dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=len(ports)) as pool:
        results = list(pool.map(lambda p: (p, _probe_single_port(ip_addr, p)), ports))

    for port, is_open in results:
        if is_open:
            open_ports.append({"port": port, "service": ALLOWED_PREDEFINED_PORTS[port]})

    if open_ports:
        summary = ", ".join(f"{p['port']}/{p['service']}" for p in open_ports)
        evidence = f"Open among predefined web ports on {ip_addr}: {summary}. (Non-web ports are intentionally not scanned.)"
    else:
        evidence = f"None of the predefined web ports ({', '.join(str(p) for p in ports)}) accepted TCP connections on {ip_addr}."

    finding = make_finding(
        name="Predefined Common Web Ports Check",
        severity="Informational",
        status="INFORMATIONAL",
        category="Network Exposure",
        description="Checks TCP reachability on a small predefined set of standard web ports (80, 443, 8080, 8443).",
        evidence=evidence,
        risk="Open web ports (80/443) are expected for websites; alternate ports (8080/8443) should only be exposed if intentionally required.",
        recommendation="Close unused alternate web ports (such as 8080/8443) at the firewall if not needed.",
    )
    return finding, open_ports
