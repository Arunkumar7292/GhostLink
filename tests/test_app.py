import unittest

from app import app, scan_url


class GhostLinkScanUnitTests(unittest.TestCase):
    def test_safe_https_url(self):
        result, error = scan_url("https://example.com")
        self.assertIsNone(error)
        self.assertEqual(result["status"], "SAFE")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["reasons"], ["No obvious suspicious patterns detected"])

    def test_prepends_https_when_scheme_omitted(self):
        result, error = scan_url("example.com")
        self.assertIsNone(error)
        self.assertEqual(result["url"], "https://example.com")
        self.assertEqual(result["status"], "SAFE")

    def test_uppercase_scheme_normalized(self):
        result, error = scan_url("HTTP://EXAMPLE.COM")
        self.assertIsNone(error)
        self.assertEqual(result["url"], "http://EXAMPLE.COM")
        self.assertEqual(result["score"], 20)
        self.assertIn("HTTPS is not enabled", result["reasons"])

    def test_dangerous_phishing_url(self):
        result, error = scan_url("http://example-login-verify.com/update")
        self.assertIsNone(error)
        self.assertEqual(result["status"], "DANGEROUS")
        self.assertEqual(result["score"], 60)
        self.assertIn("HTTPS is not enabled", result["reasons"])
        self.assertIn("Suspicious keyword: login", result["reasons"])
        self.assertIn("Suspicious keyword: verify", result["reasons"])
        self.assertIn("Suspicious keyword: update", result["reasons"])
        self.assertIn("Multiple hyphens in domain", result["reasons"])

    def test_ip_address_and_at_symbol(self):
        result, error = scan_url("http://user@192.168.1.1/login")
        self.assertIsNone(error)
        self.assertEqual(result["status"], "DANGEROUS")
        self.assertEqual(result["score"], 85)
        self.assertIn("IP address used instead of domain", result["reasons"])
        self.assertIn("Suspicious @ symbol found", result["reasons"])

    def test_ipv6_url_supported(self):
        result, error = scan_url("http://[::1]:8080/login")
        self.assertIsNone(error)
        self.assertIn("IP address used instead of domain", result["reasons"])
        self.assertIn("Non-standard port used: 8080", result["reasons"])

    def test_punycode_and_excessive_subdomains(self):
        result, error = scan_url("https://a.b.c.xn--pple-43d.com")
        self.assertIsNone(error)
        self.assertIn("Excessive subdomains in domain", result["reasons"])
        self.assertIn("Punycode (IDN) domain detected", result["reasons"])
        self.assertIn("Multiple hyphens in domain", result["reasons"])
        self.assertEqual(result["score"], 35)
        self.assertEqual(result["status"], "SUSPICIOUS")

    def test_long_url_capped_at_100(self):
        long_url = (
            "http://user@192.168.1.1:8080/"
            "login/verify/password/banking/free/winner/update/" + ("a" * 100)
        )
        result, error = scan_url(long_url)
        self.assertIsNone(error)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["status"], "DANGEROUS")

    def test_rejects_non_http_schemes(self):
        for bad in (
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "ftp://example.com",
            "file:///etc/passwd",
            "vbscript:msgbox(1)",
        ):
            with self.subTest(bad=bad):
                result, error = scan_url(bad)
                self.assertIsNone(result)
                self.assertIsNotNone(error)

    def test_rejects_malformed_urls_and_ports(self):
        for bad in (
            "",
            "   ",
            "http://",
            "https://",
            "//example.com",
            "http:example.com",
            "not a url",
            "localhost-only",
            "http://example.com:abc",
            "http://example.com:99999",
            "http://[invalid",
            "https://-bad.com",
            "https://example..com",
            "https://example.com\nheader",
            "https://" + ("a" * 2049) + ".com",
        ):
            with self.subTest(bad=bad):
                result, error = scan_url(bad)
                self.assertIsNone(result)
                self.assertIsNotNone(error)

    def test_allows_localhost(self):
        result, error = scan_url("http://localhost:5000")
        self.assertIsNone(error)
        self.assertEqual(result["status"], "SUSPICIOUS")
        self.assertEqual(result["score"], 30)  # HTTP (+20) + non-standard port (+10)

    def test_rejects_non_string(self):
        for bad in (None, 123, ["https://example.com"], {"url": "https://example.com"}):
            with self.subTest(bad=bad):
                result, error = scan_url(bad)  # type: ignore[arg-type]
                self.assertIsNone(result)
                self.assertIsNotNone(error)


class GhostLinkApiTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_home_route_and_security_headers(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"GhostLink Security Scanner", resp.data)
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("Content-Security-Policy", resp.headers)

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {"status": "ok"})

    def test_scan_valid_url(self):
        resp = self.client.post("/scan", json={"url": "https://example.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "SAFE")
        self.assertEqual(data["score"], 0)

    def test_scan_handles_malformed_json_shapes_without_500(self):
        for payload in (
            None,
            [],
            "https://example.com",
            123,
            {},
            {"url": None},
            {"url": 42},
            {"url": ["https://example.com"]},
            {"url": ""},
        ):
            with self.subTest(payload=payload):
                resp = self.client.post("/scan", json=payload)
                self.assertEqual(resp.status_code, 400)
                self.assertIn("error", resp.get_json())

    def test_scan_rejects_invalid_content_type_or_body(self):
        resp = self.client.post("/scan", data="not json", content_type="text/plain")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.get_json())

    def test_scan_wrong_method_returns_json_405(self):
        resp = self.client.get("/scan")
        self.assertEqual(resp.status_code, 405)
        self.assertIn("error", resp.get_json())

    def test_scan_xss_payload_rejected_safely(self):
        resp = self.client.post("/scan", json={"url": "javascript:alert(1)"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Only http:// and https://", resp.get_json()["error"])

    def test_oversized_payload_returns_413(self):
        resp = self.client.post(
            "/scan",
            data='{"url":"' + ("a" * 70000) + '"}',
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 413)
        self.assertIn("error", resp.get_json())


if __name__ == "__main__":
    unittest.main()
