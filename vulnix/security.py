"""Application security controls for VULNIX: CSRF protection, rate limiting, and security headers."""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps
from typing import Callable, Deque, Dict

from flask import Response, abort, jsonify, request, session

from config import RATE_LIMIT_SCAN_MAX, RATE_LIMIT_SCAN_WINDOW_SECONDS


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def is_allowed(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


scan_rate_limiter = SlidingWindowRateLimiter(
    max_requests=RATE_LIMIT_SCAN_MAX,
    window_seconds=RATE_LIMIT_SCAN_WINDOW_SECONDS,
)


def get_or_create_csrf_token() -> str:
    """Return the active session CSRF token, creating one if absent."""
    token = session.get("_csrf_token")
    if not token or not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(submitted_token: str) -> bool:
    """Constant-time verification of submitted CSRF token against session state."""
    expected = session.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(str(expected), str(submitted_token))


def require_csrf(view_fn: Callable) -> Callable:
    """Decorator enforcing CSRF token validation for state-changing endpoints."""

    @wraps(view_fn)
    def wrapped(*args, **kwargs):
        submitted = request.headers.get("X-CSRF-Token", "")
        if not submitted and request.form:
            submitted = request.form.get("csrf_token", "")
        if not validate_csrf_token(submitted):
            if request.path.startswith("/api/"):
                return (
                    jsonify(
                        {
                            "error": "Security verification failed (invalid or expired CSRF token). Please refresh the page and try again."
                        }
                    ),
                    403,
                )
            abort(403)
        return view_fn(*args, **kwargs)

    return wrapped


def rate_limit_scan(view_fn: Callable) -> Callable:
    """Decorator enforcing sliding-window rate limits on scan triggers."""

    @wraps(view_fn)
    def wrapped(*args, **kwargs):
        client_key = request.remote_addr or "unknown"
        if not scan_rate_limiter.is_allowed(client_key):
            return (
                jsonify(
                    {
                        "error": "Too many scan requests in a short period. Please wait a minute and try again."
                    }
                ),
                429,
            )
        return view_fn(*args, **kwargs)

    return wrapped


def apply_security_headers(response: Response) -> Response:
    """Attach hardened HTTP security headers to every VULNIX response."""
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=()",
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    if request.path.startswith("/api/") or request.path.startswith("/report/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response
