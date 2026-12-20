import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from header_scout.audit import HeaderScoutError, audit_headers, inspect_url, validate_url


class TestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/good")
            self.end_headers()
            return
        if self.path == "/good":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=()")
            self.end_headers()
            return
        if self.path == "/api":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()

    def log_message(self, *_args):
        pass


class HeaderAuditTests(unittest.TestCase):
    def test_https_html_with_complete_headers_has_no_warnings(self):
        findings = audit_headers(200, "https://example.test/", {
            "Content-Type": "text/html",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        })
        self.assertFalse([item for item in findings if item["severity"] == "warning"])

    def test_misleading_directives_do_not_pass(self):
        for policy in ("report-uri /frame-ancestors", "frame-ancestors *", "frame-ancestors-extra 'none'"):
            findings = audit_headers(200, "https://example.test", {
                "Content-Type": "text/html", "Content-Security-Policy": policy,
                "Strict-Transport-Security": "max-age=123; max-age=0",
            })
            codes = {item["code"] for item in findings}
            self.assertIn("missing-frame-protection", codes)
            self.assertIn("weak-hsts", codes)

    def test_malformed_ipv6_url(self):
        with self.assertRaises(HeaderScoutError):
            validate_url("https://[bad")

    def test_http_does_not_claim_hsts_is_missing(self):
        findings = audit_headers(200, "http://example.test/", {"Content-Type": "text/html"})
        hsts = next(item for item in findings if item["code"] == "hsts-skipped")
        self.assertEqual(hsts["severity"], "info")

    def test_non_html_skips_csp_and_frame_checks(self):
        findings = audit_headers(200, "https://example.test/api", {"Content-Type": "application/json"})
        self.assertTrue(any(item["code"] == "html-controls-skipped" for item in findings))
        self.assertFalse(any(item["code"] == "missing-csp" for item in findings))

    def test_report_only_policy_is_not_counted_as_enforcing_csp(self):
        findings = audit_headers(200, "https://example.test/", {
            "Content-Type": "text/html",
            "Content-Security-Policy-Report-Only": "default-src 'self'",
        })
        self.assertTrue(any(item["code"] == "missing-csp" for item in findings))

    def test_url_validation_rejects_non_http_schemes_and_credentials(self):
        self.assertEqual(validate_url("example.com"), "https://example.com")
        with self.assertRaises(HeaderScoutError):
            validate_url("file:///etc/passwd")
        with self.assertRaises(HeaderScoutError):
            validate_url("https://user:pass@example.com/")


class HttpIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_follows_and_records_redirects(self):
        report = inspect_url(self.base + "/redirect")
        self.assertEqual(report["status"], 200)
        self.assertEqual(report["finalUrl"], self.base + "/good")
        self.assertEqual(len(report["redirects"]), 1)
        self.assertEqual(report["redirects"][0]["status"], 302)

    def test_http_error_is_reported_as_an_http_response(self):
        report = inspect_url(self.base + "/missing")
        self.assertEqual(report["status"], 404)
        self.assertTrue(any(item["code"] == "http-error" for item in report["findings"]))

    def test_json_response_does_not_get_html_only_warnings(self):
        report = inspect_url(self.base + "/api")
        codes = [item["code"] for item in report["findings"]]
        self.assertIn("html-controls-skipped", codes)
        self.assertNotIn("missing-csp", codes)


if __name__ == "__main__":
    unittest.main()
