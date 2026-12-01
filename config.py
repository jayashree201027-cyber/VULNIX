"""Centralized configuration for VULNIX Web Security & Vulnerability Assessment Platform."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "instance"
DB_PATH = Path(os.environ.get("VULNIX_DB_PATH", str(DATA_DIR / "vulnix.db")))

# Security: Never hardcode a production secret key; generate an ephemeral CSPRNG key
# if VULNIX_SECRET_KEY is not provided in the environment.
SECRET_KEY = os.environ.get("VULNIX_SECRET_KEY") or os.urandom(32).hex()

# Server defaults (bind to loopback for local educational use)
HOST = os.environ.get("VULNIX_HOST", "127.0.0.1")
PORT = int(os.environ.get("VULNIX_PORT", "5000"))

# Strict scanning limits (anti-SSRF, anti-DoS, passive-first safety)
CONNECT_TIMEOUT_SECONDS = 5.0
READ_TIMEOUT_SECONDS = 8.0
TLS_TIMEOUT_SECONDS = 6.0
PORT_CHECK_TIMEOUT_SECONDS = 1.5
MAX_SCAN_DURATION_SECONDS = 25.0
MAX_REDIRECTS = 5
MAX_REQUESTS_PER_SCAN = 8
MAX_RESPONSE_BYTES = 512 * 1024  # 512 KB cap for HTML/page response
MAX_ROBOTS_BYTES = 64 * 1024     # 64 KB cap for robots.txt
MAX_CONCURRENT_WORKERS = 3
MAX_URL_LENGTH = 2048

# Strictly predefined ports for optional limited web port check
ALLOWED_PREDEFINED_PORTS = {
    80: "HTTP",
    443: "HTTPS",
    8080: "HTTP Alternate",
    8443: "HTTPS Alternate",
}

# Allowed URL destination ports for HTTP/HTTPS scanning requests
ALLOWED_TARGET_URL_PORTS = {80, 443, 8000, 8080, 8443}

# Application rate limiting (in-memory sliding window per client IP)
RATE_LIMIT_SCAN_MAX = 10
RATE_LIMIT_SCAN_WINDOW_SECONDS = 60

USER_AGENT = "VULNIX-Security-Assessor/1.0 (+Educational Authorized Passive Scanner)"
