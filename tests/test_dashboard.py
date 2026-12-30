import http.client
import ipaddress
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

import osint_admin_tool as app


class DashboardHTTPTests(unittest.TestCase):
    def setUp(self):
        self.token = "integration-test-token"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler(self.token))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)

    def tearDown(self):
        self.connection.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, method, path, body=None, headers=None):
        self.connection.request(method, path, body=body, headers=headers or {})
        response = self.connection.getresponse()
        result = (response.status, response.getheaders(), response.read())
        return result

    def test_dashboard_bind_host_is_loopback_only(self):
        self.assertTrue(ipaddress.ip_address(app.DASHBOARD_BIND_HOST).is_loopback)

    def test_dashboard_page_sets_security_headers(self):
        status, headers, body = self.request("GET", "/")
        values = {name.lower(): value for name, value in headers}
        self.assertEqual(status, 200)
        self.assertIn(b"OSINT Admin", body)
        self.assertEqual(values["cache-control"], "no-store")
        self.assertEqual(values["x-content-type-options"], "nosniff")
        self.assertEqual(values["x-frame-options"], "DENY")
        self.assertEqual(values["referrer-policy"], "no-referrer")

    def test_scan_rejects_missing_or_invalid_token(self):
        status, _, body = self.request(
            "POST", "/scan", body=b'{}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 401)
        self.assertIn(b"invalid dashboard token", body)

    def test_scan_rejects_oversized_body(self):
        status, _, _ = self.request(
            "POST", "/scan", body=b"x" * (app.MAX_REQUEST_BODY_BYTES + 1),
            headers={
                "Content-Type": "application/json",
                "X-Dashboard-Token": self.token,
            },
        )
        self.assertEqual(status, 413)

    def test_scan_rejects_non_json_content_type(self):
        status, _, _ = self.request(
            "POST", "/scan", body=b"domain=example.com",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Dashboard-Token": self.token,
            },
        )
        self.assertEqual(status, 415)

    def test_scan_rejects_malformed_json_without_calling_scan(self):
        with mock.patch("osint_admin_tool.build_report_data") as build:
            status, _, _ = self.request(
                "POST", "/scan", body=b"{not-json",
                headers={
                    "Content-Type": "application/json",
                    "X-Dashboard-Token": self.token,
                },
            )
        self.assertEqual(status, 400)
        build.assert_not_called()

    def test_scan_accepts_authenticated_json_and_returns_report(self):
        payload = json.dumps({"domain": "example.com", "email_domain": ""})
        with mock.patch("osint_admin_tool.build_report_data", return_value={"domain": "example.com"}) as build, mock.patch(
            "osint_admin_tool.render_markdown", return_value="# Test report"
        ):
            status, headers, body = self.request(
                "POST", "/scan", body=payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Dashboard-Token": self.token,
                },
            )
        self.assertEqual(status, 200)
        self.assertIn(b"# Test report", body)
        build.assert_called_once_with("example.com", "")


    def test_scan_rejects_url_as_domain_before_external_lookups(self):
        payload = json.dumps({"domain": "https://example.com", "email_domain": ""})
        with mock.patch("osint_admin_tool.get_subdomains") as lookup:
            status, _, body = self.request(
                "POST", "/scan", body=payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Dashboard-Token": self.token,
                },
            )
        self.assertEqual(status, 400)
        self.assertIn(b"valid fully qualified domain", body)
        lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
