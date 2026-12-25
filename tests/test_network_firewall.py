"""Automated tests for controlled network and firewall modules."""

from __future__ import annotations

import socket
import unittest

from app.security.network import (
    get_firewall_overview,
    get_network_topology,
    run_controlled_firewall_test,
)


def _internal_api_resolvable() -> bool:
    try:
        socket.gethostbyname("internal-api")
        return True
    except OSError:
        return False


class TestNetworkFirewall(unittest.TestCase):
    def test_disallowed_port_rejected(self):
        res = run_controlled_firewall_test(22)
        self.assertEqual(res["status"], "error")

    def test_firewall_overview_contains_8001_and_8002(self):
        ov = get_firewall_overview()
        ports = {r["port"] for r in ov["rules"]}
        self.assertIn(8001, ports)
        self.assertIn(8002, ports)

    def test_topology_structure(self):
        topo = get_network_topology()
        self.assertIn("networks", topo)
        self.assertIn("containers", topo)
        self.assertIn("ports", topo)
        self.assertIn("8000", topo["ports"])
        self.assertIn("8001", topo["ports"])
        self.assertIn("8002", topo["ports"])

    @unittest.skipUnless(_internal_api_resolvable(), "internal-api not resolvable outside Docker Compose network")
    def test_live_internal_api_port_8000_reachable(self):
        res = run_controlled_firewall_test(8000)
        self.assertEqual(res["decision"], "ALLOWED")

    @unittest.skipUnless(_internal_api_resolvable(), "internal-api not resolvable outside Docker Compose network")
    def test_live_firewall_port_8002_allowed(self):
        res = run_controlled_firewall_test(8002)
        self.assertEqual(res["decision"], "ALLOWED")


if __name__ == "__main__":
    unittest.main()
