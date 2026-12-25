"""Automated tests for IDS detection and controlled IPS prevention."""

from __future__ import annotations

import unittest

from app.security.events import event_store
from app.security.ids_ips import ids_ips_engine


class TestIDSIPS(unittest.TestCase):
    def setUp(self):
        event_store.clear()
        ids_ips_engine.clear()

    def test_ids_detects_ssrf_and_port_8001(self):
        res = ids_ips_engine.inspect(
            source_ip="10.0.0.99",
            destination="http://internal-api:8001/secret",
            port=8001,
        )
        rule_ids = {a["rule_id"] for a in res["alerts"]}
        self.assertIn("NS-IDS-101", rule_ids)
        self.assertIn("NS-IDS-301", rule_ids)
        self.assertEqual(res["ids_decision"], "ALERT")
        self.assertTrue(res["prevented"])

    def test_ids_detects_lfi_traversal_and_null_byte(self):
        res = ids_ips_engine.inspect(
            source_ip="10.0.0.50",
            destination="/api/lfi-test",
            payload="%2e%2e%2frestricted/demo_secrets.txt%00.png",
        )
        rule_ids = {a["rule_id"] for a in res["alerts"]}
        self.assertIn("NS-IDS-201", rule_ids)
        self.assertIn("NS-IDS-202", rule_ids)

    def test_ids_only_mode_alerts_without_blocking(self):
        ids_ips_engine.set_ips_enabled(False)
        res = ids_ips_engine.inspect(
            source_ip="10.0.0.51",
            destination="http://internal-api:8001/",
            port=8001,
        )
        self.assertEqual(res["ids_decision"], "ALERT")
        self.assertEqual(res["ips_decision"], "ALLOWED")
        self.assertFalse(res["prevented"])

    def test_behavioral_port_scan_detection(self):
        last = None
        for p in (8000, 8001, 8002):
            last = ids_ips_engine.inspect(
                source_ip="scanner-ip",
                destination=f"http://example.com:{p}",
                port=p,
            )
        rule_ids = {a["rule_id"] for a in last["alerts"]}
        self.assertIn("NS-IDS-502", rule_ids)

    def test_ips_five_step_demo(self):
        demo = ids_ips_engine.run_ips_demo_scenario()
        self.assertEqual(len(demo["steps"]), 5)
        self.assertTrue(demo["simulated"])
        self.assertEqual(demo["steps"][0]["ips_result"], "ALLOWED")
        self.assertEqual(demo["steps"][3]["ips_result"], "PREVENTED")


if __name__ == "__main__":
    unittest.main()
