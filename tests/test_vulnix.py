"""Automated test suite for VULNIX security validation, scanner checks, DB, PDF, and Flask routes."""

from __future__ import annotations

import importlib
import json
import os
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from requests.exceptions import SSLError, Timeout

import config
from vulnix import create_app
from vulnix.checks import (
    check_cookie_security,
    check_http_response_analysis,
    check_https_usage,
    check_robots_txt,
    check_security_headers,
    check_server_disclosure_and_software,
    inspect_tls_certificate,
)
from vulnix.database import get_dashboard_stats, get_scan_by_id, init_db, list_scans, save_scan
from vulnix.http_client import RequestBudget, SafeHttpError, SafeHttpResponse, safe_fetch
from vulnix.pdf_report import generate_scan_pdf
from vulnix.scanner import ScanExecutionError, run_security_scan
from vulnix.scoring import calculate_security_score, get_risk_level
from vulnix.security import scan_rate_limiter
from vulnix.validation import ValidatedTarget, ValidationError, is_public_ip, validate_target_url


class TestValidationAndSSRF(unittest.TestCase):
    def test_public_ip_classification(self):
        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertTrue(is_public_ip("1.1.1.1"))
        self.assertTrue(is_public_ip("2606:2800:220:1:248:1893:25c8:1946"))

        prohibited = [
            "127.0.0.1",
            "127.0.1.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1%eth0",
        ]
        for ip in prohibited:
            with self.subTest(ip=ip):
                self.assertFalse(is_public_ip(ip))

    def test_reject_invalid_and_prohibited_urls(self):
        bad_urls = [
            "",
            "   ",
            "example.com",
            "ftp://example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://user:pass@example.com/",
            "http://localhost/admin",
            "https://sub.localhost/",
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://10.0.0.5/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "https://example.com:22/",
            "https://example.com:3306/",
            "https://example.com/test\r\nInjected: 1",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValidationError):
                    validate_target_url(url, resolve_dns=False)

    @patch("vulnix.validation.socket.getaddrinfo")
    def test_reject_dns_resolving_to_private_ip(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))
        ]
        with self.assertRaises(ValidationError):
            validate_target_url("https://rebind-test.example.com", resolve_dns=True)

    @patch("vulnix.validation.socket.getaddrinfo")
    def test_accept_valid_public_url(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
        ]
        validated = validate_target_url("https://Example.COM/path?a=1#frag", resolve_dns=True)
        self.assertEqual(validated.scheme, "https")
        self.assertEqual(validated.hostname, "example.com")
        self.assertEqual(validated.port, 443)
        self.assertEqual(validated.primary_ip, "93.184.216.34")
        self.assertEqual(validated.normalized_url, "https://example.com/path?a=1")


class TestHttpClientSafeguards(unittest.TestCase):
    @patch("vulnix.validation.socket.getaddrinfo")
    @patch("vulnix.http_client.requests.Session.get")
    def test_redirect_to_private_ip_blocked(self, mock_get, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
        ]
        mock_resp = MagicMock()
        mock_resp.status_code = 302
        mock_resp.headers = {"Location": "http://169.254.169.254/latest/meta-data/"}
        mock_resp.raw = None
        mock_get.return_value = mock_resp

        with self.assertRaises(ValidationError):
            safe_fetch("https://example.com/", follow_redirects=True)

    @patch("vulnix.validation.socket.getaddrinfo")
    @patch("vulnix.http_client.requests.Session.get")
    def test_timeout_handled_safely(self, mock_get, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
        ]
        mock_get.side_effect = Timeout("Timed out")
        with self.assertRaises(SafeHttpError) as ctx:
            safe_fetch("https://example.com/")
        self.assertEqual(ctx.exception.error_type, "timeout")

    @patch("vulnix.validation.socket.getaddrinfo")
    @patch("vulnix.http_client.requests.Session.get")
    def test_ssl_error_handled_safely(self, mock_get, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
        ]
        mock_get.side_effect = SSLError("Cert verify failed")
        with self.assertRaises(SafeHttpError) as ctx:
            safe_fetch("https://example.com/")
        self.assertEqual(ctx.exception.error_type, "ssl_error")


class TestChecksAndScoring(unittest.TestCase):
    def _sample_response(self, scheme="https", headers=None, cookies=None, body=""):
        target = ValidatedTarget(
            normalized_url=f"{scheme}://example.com/",
            scheme=scheme,
            hostname="example.com",
            port=443 if scheme == "https" else 80,
            path_and_query="/",
            resolved_ips=["93.184.216.34"],
            primary_ip="93.184.216.34",
        )
        return SafeHttpResponse(
            requested_url=f"{scheme}://example.com/",
            final_url=f"{scheme}://example.com/",
            final_target=target,
            status_code=200,
            headers=headers or {},
            set_cookie_headers=cookies or [],
            body_text=body,
            truncated=False,
            redirect_chain=[],
            peer_ip="93.184.216.34",
        )

    def test_missing_headers_classified_proportionally(self):
        resp = self._sample_response(headers={"Content-Type": "text/html"})
        findings = check_security_headers(resp)
        by_name = {f["name"]: f for f in findings}
        self.assertEqual(by_name["Content-Security-Policy (CSP)"]["severity"], "Medium")
        self.assertEqual(by_name["X-Content-Type-Options"]["severity"], "Low")
        self.assertNotIn("Critical", [f["severity"] for f in findings])

    def test_software_detection_never_claims_unverified_vuln(self):
        resp = self._sample_response(
            headers={"Server": "nginx/1.24.0", "Content-Type": "text/html"},
            body='<meta name="generator" content="WordPress 6.4.2">',
        )
        findings, sw = check_server_disclosure_and_software(resp)
        self.assertEqual(len(sw), 2)
        sw_finding = [f for f in findings if f["name"] == "Software Version Detection"][0]
        self.assertEqual(sw_finding["severity"], "Informational")
        self.assertEqual(sw_finding["status"], "INFORMATIONAL")
        self.assertIn("Version detected. Vulnerability status has not been verified.", sw_finding["evidence"])

    def test_cookie_and_response_analysis(self):
        resp = self._sample_response(
            headers={"Content-Type": "text/html", "Access-Control-Allow-Origin": "*"},
            cookies=["sessionid=abc123; Path=/"],
            body='<form action="http://example.com/login"></form>',
        )
        cookie_f = check_cookie_security(resp)
        self.assertEqual(cookie_f["status"], "FAIL")
        resp_f = check_http_response_analysis(resp)
        self.assertEqual(resp_f["status"], "FAIL")

    def test_deterministic_scoring_and_risk_labels(self):
        self.assertEqual(get_risk_level(95), "Excellent")
        self.assertEqual(get_risk_level(80), "Good")
        self.assertEqual(get_risk_level(60), "Needs Improvement")
        self.assertEqual(get_risk_level(35), "Poor")
        self.assertEqual(get_risk_level(10), "Critical")

        findings = [
            {"name": "A", "status": "PASS", "severity": "Informational"},
            {"name": "B", "status": "FAIL", "severity": "Medium"},
            {"name": "C", "status": "WARNING", "severity": "Low"},
        ]
        s1 = calculate_security_score(findings)
        s2 = calculate_security_score(findings)
        self.assertEqual(s1["score"], 88)
        self.assertEqual(s1["score"], s2["score"])
        self.assertEqual(s1["risk_level"], "Good")

    @patch("vulnix.checks.safe_fetch")
    def test_robots_txt_sensitive_path_warning(self, mock_fetch):
        target = ValidatedTarget(
            normalized_url="https://example.com/",
            scheme="https",
            hostname="example.com",
            port=443,
            path_and_query="/",
            resolved_ips=["93.184.216.34"],
            primary_ip="93.184.216.34",
        )
        mock_fetch.return_value = SafeHttpResponse(
            requested_url="https://example.com/robots.txt",
            final_url="https://example.com/robots.txt",
            final_target=target,
            status_code=200,
            headers={"Content-Type": "text/plain"},
            set_cookie_headers=[],
            body_text="User-agent: *\nDisallow: /admin\nDisallow: /backup\n",
            truncated=False,
        )
        finding = check_robots_txt(target, RequestBudget())
        self.assertEqual(finding["status"], "WARNING")
        self.assertIn("/admin", finding["evidence"])

    @patch("vulnix.checks.socket.create_connection")
    def test_tls_expired_certificate_detection(self, mock_conn):
        target = ValidatedTarget(
            normalized_url="https://example.com/",
            scheme="https",
            hostname="example.com",
            port=443,
            path_and_query="/",
            resolved_ips=["93.184.216.34"],
            primary_ip="93.184.216.34",
        )
        mock_raw = MagicMock()
        mock_raw.getpeername.return_value = ("93.184.216.34", 443)
        mock_conn.return_value.__enter__.return_value = mock_raw

        mock_ssock = MagicMock()
        mock_ssock.version.return_value = "TLSv1.3"
        mock_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_ssock.getpeercert.return_value = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Test CA"),),),
            "notAfter": "Jan 01 00:00:00 2020 GMT",
        }
        with patch("vulnix.checks.ssl.create_default_context") as mock_ctx_fn:
            mock_ctx = mock_ctx_fn.return_value
            mock_ctx.wrap_socket.return_value.__enter__.return_value = mock_ssock
            findings, meta = inspect_tls_certificate(target)

        by_name = {f["name"]: f for f in findings}
        self.assertEqual(by_name["SSL/TLS Certificate Validity"]["status"], "PASS")
        self.assertEqual(by_name["SSL Certificate Expiry"]["status"], "FAIL")
        self.assertEqual(by_name["SSL Certificate Expiry"]["severity"], "Critical")
        self.assertEqual(meta["tls_version"], "TLSv1.3")


class TestDatabasePdfAndRoutes(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_vulnix.db"
        scan_rate_limiter.reset()
        self.app = create_app({"TESTING": False, "DB_PATH": self.db_path})
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _sample_scan_result(self):
        findings = [
            {
                "name": "HTTPS Usage",
                "severity": "Informational",
                "status": "PASS",
                "category": "Transport & TLS",
                "description": "Checks HTTPS usage.",
                "evidence": "Served over HTTPS.",
                "risk": "None.",
                "recommendation": "Keep HTTPS.",
            },
            {
                "name": "Content-Security-Policy (CSP)",
                "severity": "Medium",
                "status": "FAIL",
                "category": "Security Headers",
                "description": "Checks CSP header.",
                "evidence": "Missing CSP & contains <script>alert(1)</script> test chars.",
                "risk": "Weakened XSS defense.",
                "recommendation": "Add CSP header.",
            },
        ]
        summary = calculate_security_score(findings)
        return {
            "target_url": "https://example.com/",
            "target_domain": "example.com",
            "resolved_ip": "93.184.216.34",
            "scan_timestamp": "2026-12-01 12:00:00 UTC",
            "scan_status": "Completed",
            "scan_duration": 1.23,
            "score": summary["score"],
            "risk_level": summary["risk_level"],
            "score_summary": summary,
            "findings": findings,
            "metadata": {
                "final_url": "https://example.com/",
                "http_status_code": 200,
                "tls_version": "TLSv1.3",
                "score_explanation": summary["explanation"],
            },
        }

    def test_database_and_pdf_generation(self):
        scan_id = save_scan(self._sample_scan_result(), db_path=self.db_path)
        loaded = get_scan_by_id(scan_id, db_path=self.db_path)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["target_domain"], "example.com")
        self.assertEqual(len(loaded["findings"]), 2)

        # Verify SQL injection attempt in search filter is safely parameterized
        rows = list_scans(search_query="'; DROP TABLE scans; --", db_path=self.db_path)
        self.assertEqual(rows, [])
        all_rows = list_scans(db_path=self.db_path)
        self.assertEqual(len(all_rows), 1)

        stats = get_dashboard_stats(db_path=self.db_path)
        self.assertEqual(stats["total_scans"], 1)

        pdf_bytes = generate_scan_pdf(loaded)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 1500)

    def test_flask_pages_security_headers_and_csrf(self):
        # Landing page + extract CSRF token
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("Content-Security-Policy", res.headers)

        html = res.get_data(as_text=True)
        marker = '<meta name="csrf-token" content="'
        start = html.index(marker) + len(marker)
        csrf_token = html[start:html.index('"', start)]

        # CSRF check blocks missing token
        no_csrf = self.client.post("/api/scan", json={"url": "https://example.com", "authorized": True})
        self.assertEqual(no_csrf.status_code, 403)

        # Missing authorization checkbox rejected
        no_auth = self.client.post(
            "/api/scan",
            headers={"X-CSRF-Token": csrf_token},
            json={"url": "https://example.com", "authorized": False},
        )
        self.assertEqual(no_auth.status_code, 400)

        # Prohibited localhost rejected even with CSRF
        ssrf_resp = self.client.post(
            "/api/scan",
            headers={"X-CSRF-Token": csrf_token},
            json={"url": "http://127.0.0.1/", "authorized": True},
        )
        self.assertEqual(ssrf_resp.status_code, 400)

        # Mocked successful scan API end-to-end
        with patch("vulnix.routes.run_security_scan", return_value=self._sample_scan_result()):
            ok_resp = self.client.post(
                "/api/scan",
                headers={"X-CSRF-Token": csrf_token},
                json={"url": "https://example.com", "authorized": True},
            )
        self.assertEqual(ok_resp.status_code, 201)
        data = ok_resp.get_json()
        scan_id = data["scan_id"]

        # Verify all pages render cleanly for saved scan
        for route in [
            "/dashboard",
            "/history",
            f"/scan/{scan_id}",
            f"/report/{scan_id}",
            "/api/dashboard-stats",
            "/api/health",
        ]:
            with self.subTest(route=route):
                r = self.client.get(route)
                self.assertEqual(r.status_code, 200)

        pdf_resp = self.client.get(f"/report/{scan_id}/pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.mimetype, "application/pdf")
        self.assertTrue(pdf_resp.data.startswith(b"%PDF-"))

        missing = self.client.get("/scan/999999")
        self.assertEqual(missing.status_code, 404)

    def test_rate_limiting_enforced(self):
        res = self.client.get("/")
        html = res.get_data(as_text=True)
        marker = '<meta name="csrf-token" content="'
        start = html.index(marker) + len(marker)
        csrf_token = html[start:html.index('"', start)]

        with patch("vulnix.routes.run_security_scan", return_value=self._sample_scan_result()):
            for _ in range(config.RATE_LIMIT_SCAN_MAX):
                ok = self.client.post(
                    "/api/scan",
                    headers={"X-CSRF-Token": csrf_token},
                    json={"url": "https://example.com", "authorized": True},
                )
                self.assertEqual(ok.status_code, 201)

            blocked = self.client.post(
                "/api/scan",
                headers={"X-CSRF-Token": csrf_token},
                json={"url": "https://example.com", "authorized": True},
            )
            self.assertEqual(blocked.status_code, 429)

    def test_static_assets_and_proxy_headers(self):
        for asset in [
            "/static/css/styles.css",
            "/static/js/app.js",
            "/static/js/dashboard.js",
            "/static/js/results.js",
            "/static/vendor/chart.umd.min.js",
        ]:
            with self.subTest(asset=asset):
                with self.client.get(asset) as resp:
                    self.assertEqual(resp.status_code, 200)

    def test_vercel_entrypoint_and_serverless_db_path(self):
        root_app_mod = importlib.import_module("app")
        self.assertTrue(hasattr(root_app_mod, "app"))

        vercel_cfg = json.loads((Path(__file__).resolve().parent.parent / "vercel.json").read_text(encoding="utf-8"))
        self.assertNotIn("rewrites", vercel_cfg)
        self.assertIn("app.py", vercel_cfg.get("functions", {}))

        home_resp = self.client.get("/")
        self.assertEqual(home_resp.status_code, 200)
        self.assertIn("Know Your Vulnerabilities Before Attackers Do.", home_resp.get_data(as_text=True))

        unknown_page = self.client.get("/nonexistent-page")
        self.assertEqual(unknown_page.status_code, 404)
        self.assertEqual(unknown_page.mimetype, "text/html")

        unknown_api = self.client.get("/api/nonexistent")
        self.assertEqual(unknown_api.status_code, 404)
        self.assertEqual(unknown_api.mimetype, "application/json")

        with patch.dict(os.environ, {"VERCEL": "1"}, clear=False):
            reloaded = importlib.reload(config)
            try:
                expected_temp = Path(tempfile.gettempdir()) / "vulnix.db"
                self.assertTrue(reloaded.IS_VERCEL)
                self.assertTrue(reloaded.IS_SERVERLESS)
                self.assertEqual(reloaded.DB_PATH, expected_temp)
            finally:
                os.environ.pop("VERCEL", None)
                importlib.reload(config)


if __name__ == "__main__":
    unittest.main()
