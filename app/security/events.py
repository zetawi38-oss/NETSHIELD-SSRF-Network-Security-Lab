"""Thread-safe centralized event store for NETSHIELD."""

from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Optional

MAX_EVENTS = 200


class EventStore:
    """Stores structured security, lab, firewall, IDS, IPS, and traffic events."""

    def __init__(self, max_events: int = MAX_EVENTS) -> None:
        self._lock = Lock()
        self._max_events = max_events
        self._events: List[Dict[str, Any]] = []
        self._traffic: List[Dict[str, Any]] = []
        self._next_id = 1

    def add_event(
        self,
        *,
        category: str,
        mode: str,
        result: str,
        details: str,
        severity: str = "info",
        source_ip: str = "client",
        destination: str = "-",
        port: Optional[int] = None,
        protocol: str = "HTTP",
        simulated: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Record a security event and return the created record."""
        now = datetime.now(timezone.utc)
        with self._lock:
            record = {
                "id": self._next_id,
                "timestamp": now.isoformat().replace("+00:00", "Z"),
                "time": now.strftime("%H:%M:%S"),
                "category": category,
                "mode": mode,
                "result": result,
                "severity": severity,
                "source_ip": source_ip,
                "destination": destination,
                "port": port,
                "protocol": protocol,
                "details": details,
                "simulated": simulated,
                "metadata": metadata or {},
            }
            self._next_id += 1
            self._events.insert(0, record)
            if len(self._events) > self._max_events:
                del self._events[self._max_events:]
            return record

    def add_traffic(
        self,
        *,
        protocol: str,
        source: str,
        destination: str,
        port: Optional[int],
        state: str,
        packet_count: int = 1,
        suspicious: bool = False,
        note: str = "",
        source_type: str = "application-metadata",
    ) -> Dict[str, Any]:
        """Record connection-level traffic metadata."""
        now = datetime.now(timezone.utc)
        with self._lock:
            entry = {
                "timestamp": now.isoformat().replace("+00:00", "Z"),
                "time": now.strftime("%H:%M:%S"),
                "protocol": protocol,
                "source": source,
                "destination": destination,
                "port": port,
                "packets": packet_count,
                "state": state,
                "suspicious": suspicious,
                "note": note,
                "source_type": source_type,
            }
            self._traffic.insert(0, entry)
            if len(self._traffic) > self._max_events:
                del self._traffic[self._max_events:]
            return entry

    def get_events(
        self,
        category: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Return recent events, optionally filtered by category."""
        safe_limit = max(1, min(limit, self._max_events))
        with self._lock:
            if category:
                filtered = [e for e in self._events if e["category"] == category]
                return list(filtered[:safe_limit])
            return list(self._events[:safe_limit])

    def get_traffic(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Return recent traffic metadata entries."""
        safe_limit = max(1, min(limit, self._max_events))
        with self._lock:
            return list(self._traffic[:safe_limit])

    def get_metrics(self) -> Dict[str, int]:
        """Aggregate summary counters from actual recorded events."""
        with self._lock:
            allowed = sum(1 for e in self._events if e["result"] in ("ALLOWED", "SUCCESS"))
            blocked = sum(1 for e in self._events if e["result"] in ("BLOCKED", "PREVENTED"))
            alerts = sum(1 for e in self._events if e["category"] == "ids" and e["severity"] in ("warning", "high", "critical"))
            ips_actions = sum(1 for e in self._events if e["category"] == "ips" and e["result"] == "PREVENTED")
            ssrf_tests = sum(1 for e in self._events if e["category"] == "ssrf")
            lfi_tests = sum(1 for e in self._events if e["category"] == "lfi")
            firewall_tests = sum(1 for e in self._events if e["category"] == "firewall")
            return {
                "total_events": len(self._events),
                "allowed_count": allowed,
                "blocked_count": blocked,
                "ids_alerts": alerts,
                "ips_actions": ips_actions,
                "ssrf_tests": ssrf_tests,
                "lfi_tests": lfi_tests,
                "firewall_tests": firewall_tests,
                "traffic_records": len(self._traffic),
            }

    def clear(self) -> None:
        """Reset in-memory events (used primarily by automated tests)."""
        with self._lock:
            self._events.clear()
            self._traffic.clear()
            self._next_id = 1


event_store = EventStore()
