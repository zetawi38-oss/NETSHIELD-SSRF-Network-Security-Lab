"""Automated tests for SSRF vulnerable & protected engines."""

from __future__ import annotations

import socket
import unittest

from app.security.ssrf import (
    execute_ssrf_protected,
    execute_ssrf_vulnerable,
    is_ip_blocked,
)


def _fake_resolver(mapping):
    def _resolve(host: str, port: int):
        if host not in mapping:
            raise socket.gaierror(f"No mock DNS record for {host}")
        return mapping[host]
    return _resolve


class TestSSRFProtection(unittest.TestCase):
    def test_blocks_loopback_ip(self):
        blocked, _ = is_ip_blocked("127.0.0.1")
        self.assertTrue(blocked)

    def test_blocks_ipv4_mapped_loopback(self):
        blocked, _ = is_ip_blocked("::ffff:127.0.0.1")
        self.assertTrue(blocked)

    def test_blocks_private_rfc1918(self):
        for ip in ("10.0.0.5", "172.23.0.2", "192.168.1.1"):
            blocked, _ = is_ip_blocked(ip)
            self.assertTrue(blocked, f"Expected {ip} to be blocked")

    def test_blocks_cloud_metadata_ip(self):
        blocked, _ = is_ip_blocked("169.254.169.254")
        self.assertTrue(blocked)

    def test_blocks_cgnat_ip(self):
        blocked, _ = is_ip_blocked("100.64.1.10")
        self.assertTrue(blocked)

    def test_allows_public_ip(self):
        blocked, _ = is_ip_blocked("93.184.216.34")
        self.assertFalse(blocked)

    def test_protected_blocks_internal_api(self):
        res = execute_ssrf_protected(
            "http://internal-api:8000/api/info",
            resolver=_fake_resolver({"internal-api": ["172.23.0.2"]}),
        )
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["security_decision"], "BLOCKED")

    def test_protected_blocks_disallowed_scheme(self):
        res = execute_ssrf_protected("file:///etc/passwd")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "DISALLOWED_SCHEME")

    def test_protected_blocks_localhost_hostname(self):
        res = execute_ssrf_protected(
            "http://localhost/",
            enforce_allowlist=False,
        )
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "LOOPBACK_HOST")

    def test_protected_blocks_embedded_credentials(self):
        res = execute_ssrf_protected("http://user:pass@example.com/")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "CREDENTIALS_NOT_ALLOWED")

    def test_protected_blocks_private_dns_resolution(self):
        res = execute_ssrf_protected(
            "https://evil-internal.example.com/",
            allowed_hosts=frozenset({"evil-internal.example.com"}),
            resolver=_fake_resolver({"evil-internal.example.com": ["10.10.10.10"]}),
        )
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "FORBIDDEN_IP")

    def test_protected_pins_validated_ip_against_dns_rebinding(self):
        calls = {"count": 0}
        seen_pinned = []

        def rebinding_resolver(host, port):
            calls["count"] += 1
            # First lookup returns safe public IP; second would return loopback!
            return ["93.184.216.34"] if calls["count"] == 1 else ["127.0.0.1"]

        def mock_executor(target):
            seen_pinned.append(target["pinned_ip"])
            return 200, {"content-type": "text/plain"}, "safe public body"

        res = execute_ssrf_protected(
            "https://example.com/",
            resolver=rebinding_resolver,
            http_executor=mock_executor,
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(calls["count"], 1)  # Resolved ONCE and pinned
        self.assertEqual(seen_pinned, ["93.184.216.34"])

    def test_protected_revalidates_redirect_to_internal(self):
        def mock_executor(target):
            return 302, {"location": "http://127.0.0.1:5000/api/status"}, ""

        res = execute_ssrf_protected(
            "https://example.com/start",
            resolver=_fake_resolver({"example.com": ["93.184.216.34"]}),
            http_executor=mock_executor,
        )
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(len(res["redirect_chain"]), 1)

    def test_protected_handles_timeout_safely(self):
        def timeout_executor(target):
            raise TimeoutError("simulated timeout")

        res = execute_ssrf_protected(
            "https://example.com/",
            resolver=_fake_resolver({"example.com": ["93.184.216.34"]}),
            http_executor=timeout_executor,
        )
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["code"], "REQUEST_TIMEOUT")

    def test_vulnerable_refuses_file_scheme_for_host_safety(self):
        res = execute_ssrf_vulnerable("file:///etc/passwd")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "FILE_SCHEME_DISABLED")


if __name__ == "__main__":
    unittest.main()
