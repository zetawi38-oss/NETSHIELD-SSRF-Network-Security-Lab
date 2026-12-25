"""Lightweight rule-based IDS and controlled IPS demonstration engine.

Architecture & Honesty Note:
- The IDS performs real signature and behavioral inspection on actual lab
  requests and probe events. It ONLY detects and alerts; it never blocks traffic.
- The IPS provides a controlled application-layer prevention engine (plus
  policy rule management) that actively blocks matching requests inside the lab
  application. It clearly labels itself as application-layer enforcement
  rather than inline kernel/Suricata network IPS.
"""

from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from threading import Lock
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import unquote

from app.security.events import event_store

# Detection rules (documented IDS signatures)
IDS_RULES: List[Dict[str, Any]] = [
    {
        "id": "NS-IDS-101",
        "name": "SSRF Internal Host Probe",
        "severity": "high",
        "category": "ssrf",
        "description": "Detects HTTP requests targeting internal Docker service names, loopback, RFC1918 private IPs, or cloud metadata addresses.",
        "pattern": re.compile(
            r"(internal-api|localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254|"
            r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|\[?::1\]?)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "NS-IDS-102",
        "name": "Disallowed URL Scheme Attempt",
        "severity": "high",
        "category": "ssrf",
        "description": "Detects non-HTTP(S) schemes such as file://, gopher://, dict://, ftp://, or ldap://.",
        "pattern": re.compile(r"^(file|gopher|dict|ftp|ftps|ldap|ldaps|jar|php)://", re.IGNORECASE),
    },
    {
        "id": "NS-IDS-201",
        "name": "LFI Path Traversal Pattern",
        "severity": "high",
        "category": "lfi",
        "description": "Detects directory traversal sequences (../, ..\\, /etc/passwd, Windows paths) including URL-encoded variants.",
        "pattern": re.compile(
            r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|restricted/|%2e%2e|%252e)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "NS-IDS-202",
        "name": "Null Byte Injection Attempt",
        "severity": "warning",
        "category": "lfi",
        "description": "Detects raw or encoded null bytes (%00) commonly used to truncate file extension checks.",
        "pattern": re.compile(r"(\x00|%00)", re.IGNORECASE),
    },
    {
        "id": "NS-IDS-301",
        "name": "Restricted Internal Port Probe (8001)",
        "severity": "high",
        "category": "firewall",
        "description": "Detects access attempts targeting restricted internal port 8001 (blocked by DOCKER-USER policy).",
        "pattern": re.compile(r":8001(?:/|$|\b)"),
    },
    {
        "id": "NS-IDS-401",
        "name": "Suspicious Scanner User-Agent",
        "severity": "warning",
        "category": "recon",
        "description": "Detects automated reconnaissance/scanning tool signatures in request User-Agent headers.",
        "pattern": re.compile(r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|hydra)", re.IGNORECASE),
    },
]


class IDSIPSEngine:
    """Thread-safe IDS alerting and controlled IPS prevention engine."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._ips_enabled = True
        self._rate_window_seconds = 15
        self._rate_threshold = 5
        self._port_scan_threshold = 3
        self._request_history: Dict[str, Deque[float]] = defaultdict(deque)
        self._port_history: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self._blocked_rules: Dict[str, bool] = {
            "NS-IDS-101": True,
            "NS-IDS-102": True,
            "NS-IDS-201": True,
            "NS-IDS-202": True,
            "NS-IDS-301": True,
            "NS-IDS-401": False,  # Alert-only by default
        }
        self._ips_action_log: List[Dict[str, Any]] = []
        self._ids_alert_log: List[Dict[str, Any]] = []

    def get_rules(self) -> List[Dict[str, Any]]:
        """Return documented IDS/IPS rules with current prevention flags."""
        with self._lock:
            return [
                {
                    "id": rule["id"],
                    "name": rule["name"],
                    "severity": rule["severity"],
                    "category": rule["category"],
                    "description": rule["description"],
                    "ids_alert": True,
                    "ips_prevent": self._blocked_rules.get(rule["id"], False),
                }
                for rule in IDS_RULES
            ]

    def set_ips_enabled(self, enabled: bool) -> Dict[str, Any]:
        """Toggle controlled application-layer IPS enforcement mode."""
        with self._lock:
            self._ips_enabled = bool(enabled)
            return {
                "ips_enabled": self._ips_enabled,
                "mode": "active-prevention" if self._ips_enabled else "detect-only",
            }

    def set_rule_prevention(self, rule_id: str, prevent: bool) -> bool:
        """Toggle prevention action for a specific rule ID."""
        with self._lock:
            if rule_id not in self._blocked_rules:
                return False
            self._blocked_rules[rule_id] = bool(prevent)
            return True

    def inspect(
        self,
        *,
        source_ip: str,
        destination: str,
        payload: str = "",
        port: Optional[int] = None,
        user_agent: str = "",
        protocol: str = "HTTP",
        simulated: bool = False,
    ) -> Dict[str, Any]:
        """Inspect a request/event against IDS signatures and behavioral rules.

        Returns matched alerts and the controlled IPS decision (ALLOW vs PREVENT).
        Note: IDS always alerts only; IPS prevents only when enabled and rule matches.
        """
        now = time.time()
        combined = f"{destination} {payload}".strip()
        decoded_combined = unquote(unquote(combined))
        matched: List[Dict[str, Any]] = []

        for rule in IDS_RULES:
            haystack = user_agent if rule["id"] == "NS-IDS-401" else decoded_combined
            raw_haystack = user_agent if rule["id"] == "NS-IDS-401" else combined
            if rule["pattern"].search(raw_haystack) or rule["pattern"].search(haystack):
                matched.append({
                    "rule_id": rule["id"],
                    "name": rule["name"],
                    "severity": rule["severity"],
                    "category": rule["category"],
                    "description": rule["description"],
                })

        # Behavioral checks: repeated attempts & multi-port scan detection
        with self._lock:
            req_times = self._request_history[source_ip]
            req_times.append(now)
            cutoff = now - self._rate_window_seconds
            while req_times and req_times[0] < cutoff:
                req_times.popleft()
            if len(req_times) >= self._rate_threshold:
                matched.append({
                    "rule_id": "NS-IDS-501",
                    "name": "Repeated Connection Attempts",
                    "severity": "warning",
                    "category": "behavior",
                    "description": (
                        f"{len(req_times)} requests from {source_ip} within "
                        f"{self._rate_window_seconds}s exceeded threshold ({self._rate_threshold})."
                    ),
                })

            if port is not None:
                port_events = self._port_history[source_ip]
                port_events.append((now, port))
                while port_events and port_events[0][0] < cutoff:
                    port_events.popleft()
                distinct_ports = {p for _, p in port_events}
                if len(distinct_ports) >= self._port_scan_threshold:
                    matched.append({
                        "rule_id": "NS-IDS-502",
                        "name": "Port Scanning Pattern Detected",
                        "severity": "high",
                        "category": "recon",
                        "description": (
                            f"Source {source_ip} probed {len(distinct_ports)} distinct ports "
                            f"({sorted(distinct_ports)}) within {self._rate_window_seconds}s."
                        ),
                    })

            prevent_reasons: List[str] = []
            for alert in matched:
                alert_event = event_store.add_event(
                    category="ids",
                    mode="ids-monitor",
                    result="ALERT",
                    severity=alert["severity"],
                    source_ip=source_ip,
                    destination=destination,
                    port=port,
                    protocol=protocol,
                    simulated=simulated,
                    details=f"[{alert['rule_id']}] {alert['name']}: {alert['description']}",
                    metadata={"rule_id": alert["rule_id"], "ids_action": "ALERT_ONLY"},
                )
                self._ids_alert_log.insert(0, alert_event)
                if len(self._ids_alert_log) > 100:
                    del self._ids_alert_log[100:]

                if self._ips_enabled and self._blocked_rules.get(alert["rule_id"], False):
                    prevent_reasons.append(f"{alert['rule_id']} ({alert['name']})")

            ips_prevented = bool(prevent_reasons)
            ips_action = "PREVENTED" if ips_prevented else "ALLOWED"

            if ips_prevented:
                ips_event = event_store.add_event(
                    category="ips",
                    mode="controlled-app-ips",
                    result="PREVENTED",
                    severity="high",
                    source_ip=source_ip,
                    destination=destination,
                    port=port,
                    protocol=protocol,
                    simulated=simulated,
                    details=f"Controlled IPS prevented request matching: {', '.join(prevent_reasons)}.",
                    metadata={
                        "enforcement": "application-layer-policy",
                        "rules": prevent_reasons,
                    },
                )
                self._ips_action_log.insert(0, ips_event)
                if len(self._ips_action_log) > 100:
                    del self._ips_action_log[100:]

            return {
                "alerts": matched,
                "alert_count": len(matched),
                "ids_decision": "ALERT" if matched else "CLEAN",
                "ips_enabled": self._ips_enabled,
                "ips_decision": ips_action,
                "prevented": ips_prevented,
                "prevent_reasons": prevent_reasons,
                "enforcement_type": "controlled-application-ips (not inline Suricata)",
                "simulated": simulated,
            }

    def run_ips_demo_scenario(self, source_ip: str = "demo-client") -> Dict[str, Any]:
        """Run a safe 5-step IDS vs IPS demonstration flow."""
        steps: List[Dict[str, Any]] = []

        # Step 1: Permitted connection
        benign = self.inspect(
            source_ip=source_ip,
            destination="https://example.com/status",
            payload="GET /status",
            port=443,
            simulated=True,
        )
        steps.append({
            "step": 1,
            "label": "Permitted Test Connection",
            "target": "https://example.com/status",
            "ids_result": benign["ids_decision"],
            "ips_result": benign["ips_decision"],
            "explanation": "Normal public HTTPS traffic matches no signatures and passes through.",
        })

        # Step 2-5: Suspicious connection targeting restricted port 8001 / internal API
        suspicious = self.inspect(
            source_ip=source_ip,
            destination="http://internal-api:8001/restricted",
            payload="../restricted/demo_secrets.txt",
            port=8001,
            simulated=True,
        )
        steps.append({
            "step": 2,
            "label": "Suspicious Test Connection",
            "target": "http://internal-api:8001/restricted",
            "ids_result": suspicious["ids_decision"],
            "ips_result": "PENDING_POLICY",
            "explanation": "Request combines an internal host target, restricted port 8001, and traversal payload.",
        })
        steps.append({
            "step": 3,
            "label": "IDS Detection (Alert Only)",
            "target": "Multiple Signatures",
            "ids_result": f"{suspicious['alert_count']} ALERT(S)",
            "ips_result": "NO_BLOCK_BY_IDS",
            "explanation": "IDS logs alerts for matched rules but does not drop traffic on its own.",
        })
        steps.append({
            "step": 4,
            "label": "Controlled IPS Action",
            "target": "Policy Enforcement",
            "ids_result": suspicious["ids_decision"],
            "ips_result": suspicious["ips_decision"],
            "explanation": (
                f"Active prevention blocked the request due to: {', '.join(suspicious['prevent_reasons'])}."
                if suspicious["prevented"]
                else "IPS is currently in detect-only mode, so the suspicious request was NOT blocked."
            ),
        })
        steps.append({
            "step": 5,
            "label": "Security Audit Logged",
            "target": "Centralized Event Store",
            "ids_result": "RECORDED",
            "ips_result": "RECORDED",
            "explanation": "Both IDS alerts and controlled IPS actions were recorded in the event timeline.",
        })

        return {
            "ips_enabled": self._ips_enabled,
            "enforcement_type": "controlled-application-ips",
            "note": (
                "This scenario runs inside NETSHIELD's controlled application-layer IPS policy engine. "
                "For kernel-level network blocking, apply the Docker iptables DOCKER-USER rules."
            ),
            "simulated": True,
            "steps": steps,
            "matched_alerts": suspicious["alerts"],
        }

    def get_summary(self) -> Dict[str, Any]:
        """Return IDS alerts, IPS actions, and engine configuration."""
        with self._lock:
            return {
                "ids": {
                    "engine": "NETSHIELD Lightweight Rule Engine",
                    "mode": "detect-and-alert-only",
                    "suricata_compatible_note": "Suricata deployment is optional on Linux/Docker hosts; this engine analyzes real app traffic.",
                    "total_alerts": len(self._ids_alert_log),
                    "recent_alerts": list(self._ids_alert_log[:40]),
                },
                "ips": {
                    "engine": "NETSHIELD Controlled App-Layer IPS",
                    "enabled": self._ips_enabled,
                    "mode": "active-prevention" if self._ips_enabled else "detect-only",
                    "enforcement_scope": "application-layer-policy (labeled; not inline kernel IPS)",
                    "total_actions": len(self._ips_action_log),
                    "recent_actions": list(self._ips_action_log[:40]),
                },
                "rules": [
                    {
                        "id": rule["id"],
                        "name": rule["name"],
                        "severity": rule["severity"],
                        "category": rule["category"],
                        "description": rule["description"],
                        "ips_prevent": self._blocked_rules.get(rule["id"], False),
                    }
                    for rule in IDS_RULES
                ],
            }

    def clear(self) -> None:
        """Reset in-memory engine state (used by automated tests)."""
        with self._lock:
            self._request_history.clear()
            self._port_history.clear()
            self._ids_alert_log.clear()
            self._ips_action_log.clear()
            self._ips_enabled = True


ids_ips_engine = IDSIPSEngine()
