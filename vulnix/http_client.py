"""Safe, SSRF-hardened HTTP client with redirect validation, size caps, and DNS-rebinding guards."""

from __future__ import annotations

from dataclasses import dataclass, field
import threading
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import requests
from requests.exceptions import RequestException, SSLError, Timeout, TooManyRedirects

from config import (
    CONNECT_TIMEOUT_SECONDS,
    MAX_REDIRECTS,
    MAX_REQUESTS_PER_SCAN,
    MAX_RESPONSE_BYTES,
    READ_TIMEOUT_SECONDS,
    USER_AGENT,
)
from vulnix.validation import ValidatedTarget, ValidationError, is_public_ip, validate_target_url


class SafeHttpError(Exception):
    """Sanitized HTTP transport error suitable for user-facing reporting."""

    def __init__(self, message: str, error_type: str = "http_error") -> None:
        super().__init__(message)
        self.error_type = error_type


@dataclass
class SafeHttpResponse:
    requested_url: str
    final_url: str
    final_target: ValidatedTarget
    status_code: int
    headers: Dict[str, str]
    set_cookie_headers: List[str]
    body_text: str
    truncated: bool
    redirect_chain: List[Dict[str, object]] = field(default_factory=list)
    peer_ip: str = ""


class RequestBudget:
    """Thread-safe request counter for a single scan."""

    def __init__(self, max_requests: int = MAX_REQUESTS_PER_SCAN) -> None:
        self.max_requests = max_requests
        self.count = 0
        self._lock = threading.Lock()

    def consume(self) -> None:
        with self._lock:
            if self.count >= self.max_requests:
                raise SafeHttpError(
                    f"Maximum request budget ({self.max_requests}) reached for this scan.",
                    error_type="budget_exceeded",
                )
            self.count += 1


def _extract_peer_ip(response: requests.Response) -> str:
    """Best-effort extraction of the connected remote IP address from urllib3 socket."""
    try:
        raw = getattr(response, "raw", None)
        conn = getattr(raw, "_connection", None)
        sock = getattr(conn, "sock", None)
        if sock is not None:
            peer = sock.getpeername()
            if isinstance(peer, tuple) and peer:
                return str(peer[0])
    except OSError:
        pass
    return ""


def _extract_set_cookies(response: requests.Response) -> List[str]:
    """Extract all Set-Cookie header lines without merging comma-containing Expires dates."""
    raw = getattr(response, "raw", None)
    raw_headers = getattr(raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        cookies = list(raw_headers.getlist("Set-Cookie"))
        if cookies:
            return cookies
    single = response.headers.get("Set-Cookie")
    return [single] if single else []


def safe_fetch(
    url: str,
    budget: Optional[RequestBudget] = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
    follow_redirects: bool = True,
    verify_tls: bool = True,
) -> SafeHttpResponse:
    """
    Perform a safe HTTP GET request with strict SSRF validation on initial URL and every redirect.
    """
    if budget is None:
        budget = RequestBudget()

    session = requests.Session()
    session.trust_env = False  # Ignore system proxy env vars to prevent SSRF bypasses

    current_url = url
    redirect_chain: List[Dict[str, object]] = []
    hops = 0

    try:
        while True:
            validated = validate_target_url(current_url, resolve_dns=True)
            budget.consume()

            headers = {
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Connection": "close",
            }

            try:
                resp = session.get(
                    validated.normalized_url,
                    headers=headers,
                    timeout=(CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS),
                    allow_redirects=False,
                    stream=True,
                    verify=verify_tls,
                )
            except SSLError as exc:
                raise SafeHttpError(
                    "TLS/SSL certificate validation failed while connecting to the target.",
                    error_type="ssl_error",
                ) from exc
            except Timeout as exc:
                raise SafeHttpError(
                    "Connection to the target timed out before a response was received.",
                    error_type="timeout",
                ) from exc
            except TooManyRedirects as exc:
                raise SafeHttpError(
                    "Target returned too many HTTP redirects.",
                    error_type="redirect_error",
                ) from exc
            except RequestException as exc:
                raise SafeHttpError(
                    "Unable to establish a network connection to the target website.",
                    error_type="connection_error",
                ) from exc

            try:
                peer_ip = _extract_peer_ip(resp)
                if peer_ip and not is_public_ip(peer_ip):
                    raise ValidationError(
                        "Connected peer IP resolved to a restricted non-public address."
                    )

                status_code = resp.status_code
                location = resp.headers.get("Location")

                if follow_redirects and status_code in (301, 302, 303, 307, 308) and location:
                    hops += 1
                    if hops > MAX_REDIRECTS:
                        raise SafeHttpError(
                            f"Exceeded maximum allowed redirects ({MAX_REDIRECTS}).",
                            error_type="redirect_error",
                        )
                    next_url = urljoin(validated.normalized_url, location.strip())
                    # Re-validate destination immediately so unsafe redirect targets are blocked
                    next_validated = validate_target_url(next_url, resolve_dns=True)
                    redirect_chain.append(
                        {
                            "from": validated.normalized_url,
                            "status": status_code,
                            "to": next_validated.normalized_url,
                        }
                    )
                    current_url = next_validated.normalized_url
                    resp.close()
                    continue

                # Read bounded response body
                chunks: List[bytes] = []
                total_read = 0
                truncated = False
                for chunk in resp.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    remaining = max_bytes - total_read
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total_read += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total_read += len(chunk)

                raw_bytes = b"".join(chunks)
                encoding = resp.encoding or "utf-8"
                body_text = raw_bytes.decode(encoding, errors="replace")

                # Preserve case-insensitive access via normalized dict + original keys
                norm_headers = {str(k): str(v) for k, v in resp.headers.items()}
                set_cookies = _extract_set_cookies(resp)

                return SafeHttpResponse(
                    requested_url=url,
                    final_url=validated.normalized_url,
                    final_target=validated,
                    status_code=status_code,
                    headers=norm_headers,
                    set_cookie_headers=set_cookies,
                    body_text=body_text,
                    truncated=truncated,
                    redirect_chain=redirect_chain,
                    peer_ip=peer_ip or validated.primary_ip,
                )
            finally:
                resp.close()
    finally:
        session.close()
