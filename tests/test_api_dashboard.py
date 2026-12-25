"""Flask API, landing page, dashboard, headers, and error-handling tests."""

from __future__ import annotations

import unittest

from app.app import create_app
from app.security.events import event_store
from app.security.ids_ips import ids_ips_engine


class TestAPIDashboard(unittest.TestCase):
    def setUp(self):
        event_store.clear()
        ids_ips_engine.clear()
        self.app = create_app()
        self.client = self.app.test_client()

    def test_homepage_and_security_headers(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Understand.", res.data)
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Content-Security-Policy", res.headers)

    def test_dashboard_page_renders(self):
        res = self.client.get("/dashboard?section=ssrf")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"NETSHIELD", res.data)

    def test_status_and_overview_endpoints(self):
        s = self.client.get("/api/status")
        self.assertEqual(s.status_code, 200)
        self.assertEqual(s.get_json()["application"], "online")

        o = self.client.get("/api/overview")
        self.assertEqual(o.status_code, 200)
        self.assertIn("metrics", o.get_json())

    def test_ssrf_invalid_mode_returns_400(self):
        res = self.client.post("/api/ssrf-test", json={"mode": "invalid"})
        self.assertEqual(res.status_code, 400)

    def test_ssrf_protected_blocks_internal_api(self):
        res = self.client.post(
            "/api/ssrf-test",
            json={"mode": "protected", "url": "http://internal-api:8000/api/info"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["status"], "blocked")

    def test_lfi_protected_blocks_traversal_with_403(self):
        res = self.client.post(
            "/api/lfi-test",
            json={"mode": "protected", "file": "../restricted/demo_secrets.txt"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.get_json()["status"], "blocked")

    def test_lfi_protected_allows_public_file(self):
        res = self.client.post(
            "/api/lfi-test",
            json={"mode": "protected", "file": "welcome.txt"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["status"], "success")

    def test_firewall_rejects_arbitrary_port(self):
        res = self.client.post("/api/firewall/test", json={"port": 22})
        self.assertEqual(res.status_code, 400)

    def test_docs_endpoint_allowlisted(self):
        res = self.client.get("/api/docs")
        self.assertEqual(res.status_code, 200)
        bad = self.client.get("/api/docs/../../etc/passwd")
        self.assertIn(bad.status_code, (404,))


if __name__ == "__main__":
    unittest.main()
