"""Unit tests for WebSentry modules (compatible with both pytest and unittest)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import httpx

from config.settings import ScanConfig
from reports.report_generator import export_csv, export_json
from scanner.api_security import scan_api_security
from scanner.cookies import scan_cookies
from scanner.headers import scan_headers
from scanner.http_client import is_same_origin
from scanner.models import FindingStatus, ScanResult
from scanner.scanner_engine import is_local_target, run_scan, validate_target_url
from scanner.sensitive_paths import scan_sensitive_paths
from scanner.xss_redirect import scan_xss_and_redirects


class FakeClient:
    """Deterministic mock HTTP client for offline unit testing."""

    def __init__(self, routes):
        self.routes = routes
        self.requests_sent = 0

    def get(self, url, params=None, headers=None, follow_same_origin=None, stream_headers_only=False):
        self.requests_sent += 1
        key = ("GET", url.split("?")[0])
        handler = self.routes.get(key)
        if callable(handler):
            return handler(params or {}, headers or {})
        return handler or httpx.Response(404, request=httpx.Request("GET", url))

    def head(self, url, follow_same_origin=None):
        self.requests_sent += 1
        key = ("HEAD", url.split("?")[0])
        handler = self.routes.get(key)
        if callable(handler):
            return handler({}, {})
        return handler or httpx.Response(404, request=httpx.Request("HEAD", url))

    def options(self, url, follow_same_origin=None):
        self.requests_sent += 1
        key = ("OPTIONS", url.split("?")[0])
        handler = self.routes.get(key)
        if callable(handler):
            return handler({}, {})
        return handler or httpx.Response(404, request=httpx.Request("OPTIONS", url))


class TestWebSentry(unittest.TestCase):
    def test_validate_target_url(self):
        self.assertEqual(validate_target_url("http://127.0.0.1:5000"), "http://127.0.0.1:5000")
        with self.assertRaises(ValueError):
            validate_target_url("ftp://example.com")
        with self.assertRaises(ValueError):
            validate_target_url("not-a-url")

    def test_is_local_target_and_same_origin(self):
        self.assertTrue(is_local_target("http://localhost:5000"))
        self.assertTrue(is_local_target("http://127.0.0.1:8000"))
        self.assertFalse(is_local_target("https://example.com"))
        self.assertTrue(is_same_origin("http://127.0.0.1:5000/a", "http://127.0.0.1:5000/b"))
        self.assertFalse(is_same_origin("http://127.0.0.1:5000", "https://evil.example.invalid"))

    def test_headers_detects_missing_and_weak_headers(self):
        resp = httpx.Response(
            200,
            headers={"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"},
            request=httpx.Request("GET", "https://lab.example.invalid"),
        )
        findings = scan_headers(resp, "https://lab.example.invalid")
        names = [f.vulnerability for f in findings]
        self.assertIn("Weak Content-Security-Policy Configuration", names)
        self.assertIn("Missing Strict-Transport-Security Header", names)
        self.assertIn("Missing X-Content-Type-Options Header", names)

    def test_headers_clean_when_hardened(self):
        resp = httpx.Response(
            200,
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=()",
            },
            request=httpx.Request("GET", "https://lab.example.invalid"),
        )
        self.assertEqual(scan_headers(resp, "https://lab.example.invalid"), [])

    def test_cookies_redacts_value_and_flags_missing_attributes(self):
        resp = httpx.Response(
            200,
            headers=[("Set-Cookie", "session_id=SUPER_SECRET_123")],
            request=httpx.Request("GET", "https://lab.example.invalid"),
        )
        findings = scan_cookies(resp, "https://lab.example.invalid")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Medium")
        self.assertNotIn("SUPER_SECRET_123", findings[0].evidence)
        self.assertIn("HttpOnly", findings[0].evidence)

    def test_sensitive_paths_filters_soft_404_and_flags_env(self):
        cfg = ScanConfig(
            target_url="http://127.0.0.1:5000",
            authorized=True,
            sensitive_paths=("/.env", "/.git/config"),
        )
        client = FakeClient({
            ("HEAD", "http://127.0.0.1:5000/.env"): httpx.Response(
                200,
                headers={"Content-Type": "text/plain", "Content-Length": "42"},
                request=httpx.Request("HEAD", "http://127.0.0.1:5000/.env"),
            ),
            ("HEAD", "http://127.0.0.1:5000/.git/config"): httpx.Response(
                404,
                request=httpx.Request("HEAD", "http://127.0.0.1:5000/.git/config"),
            ),
        })
        findings = scan_sensitive_paths(client, cfg)
        self.assertEqual(len(findings), 1)
        self.assertIn("/.env", findings[0].vulnerability)
        self.assertEqual(findings[0].status, FindingStatus.POTENTIAL.value)

    def test_xss_and_redirect_indicators(self):
        cfg = ScanConfig(target_url="http://127.0.0.1:5000", authorized=True)

        def root_handler(params, _headers):
            if "q" in params:
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text=f'<html><body><div data-q="{params["q"]}">{params["q"]}</div></body></html>',
                    request=httpx.Request("GET", "http://127.0.0.1:5000"),
                )
            if "next" in params:
                return httpx.Response(
                    302,
                    headers={"Location": params["next"]},
                    request=httpx.Request("GET", "http://127.0.0.1:5000"),
                )
            return httpx.Response(200, text="ok", request=httpx.Request("GET", "http://127.0.0.1:5000"))

        client = FakeClient({("GET", "http://127.0.0.1:5000"): root_handler})
        findings = scan_xss_and_redirects(client, cfg)
        titles = [f.vulnerability for f in findings]
        self.assertTrue(any("Reflected Input Indicator" in t for t in titles))
        self.assertTrue(any("Open Redirect Indicator" in t for t in titles))

    def test_api_security_detects_cors_reflection_and_sensitive_keys(self):
        cfg = ScanConfig(
            target_url="http://127.0.0.1:5000",
            authorized=True,
            api_endpoints=("/api/users",),
        )

        def users_get(_params, headers):
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "application/json",
                    "Access-Control-Allow-Origin": headers.get("Origin", ""),
                    "Access-Control-Allow-Credentials": "true",
                },
                text='[{"username": "alice", "api_key": "FAKE_VALUE"}]',
                request=httpx.Request("GET", "http://127.0.0.1:5000/api/users"),
            )

        def users_options(_params, _headers):
            return httpx.Response(
                204,
                headers={"Allow": "GET, POST, DELETE, OPTIONS"},
                request=httpx.Request("OPTIONS", "http://127.0.0.1:5000/api/users"),
            )

        client = FakeClient({
            ("GET", "http://127.0.0.1:5000/api/users"): users_get,
            ("OPTIONS", "http://127.0.0.1:5000/api/users"): users_options,
        })
        findings = scan_api_security(client, cfg)
        names = [f.vulnerability for f in findings]
        self.assertTrue(any("Arbitrary CORS Origin Reflection" in n for n in names))
        self.assertTrue(any("Unauthenticated Sensitive JSON Field Indicators" in n for n in names))
        self.assertTrue(any("Permissive HTTP Methods" in n for n in names))
        # Ensure synthetic secret value itself is never stored in evidence
        for f in findings:
            self.assertNotIn("FAKE_VALUE", f.evidence)

    def test_engine_requires_explicit_authorization(self):
        cfg = ScanConfig(target_url="http://127.0.0.1:5000", authorized=False)
        with self.assertRaises(PermissionError):
            run_scan(cfg)

    def test_export_json_and_csv(self):
        result = ScanResult(target_url="http://127.0.0.1:5000")
        resp = httpx.Response(200, request=httpx.Request("GET", "http://127.0.0.1:5000"))
        result.findings.extend(scan_headers(resp, "http://127.0.0.1:5000"))
        result.finalize()
        with tempfile.TemporaryDirectory() as tmp:
            j = export_json(result, Path(tmp) / "report.json")
            c = export_csv(result, Path(tmp) / "report.csv")
            self.assertTrue(j.exists() and j.stat().st_size > 0)
            self.assertTrue(c.exists() and c.stat().st_size > 0)


if __name__ == "__main__":
    unittest.main()
