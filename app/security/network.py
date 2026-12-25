"""Network topology inspector, controlled firewall tester, and monitoring metadata.

Security Rules:
- NEVER execute arbitrary shell commands or iptables commands from the web app.
- Port probes are restricted strictly to internal-api and allowlisted lab ports
  (8000, 8001, 8002).
- When /var/run/docker.sock is mounted read-only inside the container, real
  Docker container/network metadata is retrieved via read-only HTTP GET calls.
  Otherwise, the module performs live DNS/socket checks and clearly labels
  metadata fields as unavailable or illustrative.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import time
from typing import Any, Dict, List, Optional

from app.security.events import event_store

DOCKER_SOCKET_PATH = "/var/run/docker.sock"
INTERNAL_HOST = os.environ.get("NETSHIELD_INTERNAL_HOST", "internal-api")
ALLOWED_PROBE_PORTS = frozenset({8000, 8001, 8002})

PORT_ROLES: Dict[int, Dict[str, str]] = {
    8000: {
        "service": "Internal Lab API",
        "expected_policy": "CONTROLLED_DEMO",
        "description": "Primary internal Flask API (/api/info, /health) used for the SSRF demonstration.",
    },
    8001: {
        "service": "Restricted Internal Service",
        "expected_policy": "BLOCKED",
        "description": "Historical firewall rule drops TCP port 8001 in DOCKER-USER chain.",
    },
    8002: {
        "service": "Permitted Internal Service",
        "expected_policy": "ALLOWED",
        "description": "Historical firewall rule permits TCP port 8002 across the internal backend network.",
    },
}

HISTORICAL_FIREWALL_RULES: List[Dict[str, Any]] = [
    {
        "id": "FW-01",
        "chain": "DOCKER-USER",
        "order": 1,
        "source": "netshield-app (dynamic IP; historically 172.23.0.3)",
        "destination": "netshield-internal-api (dynamic IP; historically 172.23.0.2)",
        "port": 8001,
        "protocol": "TCP",
        "action": "DROP",
        "reason": "Block unauthorized access from web application container to restricted internal port 8001.",
        "managed_by": "network/firewall/apply.sh",
    },
    {
        "id": "FW-02",
        "chain": "DOCKER-USER",
        "order": 2,
        "source": "netshield-app (dynamic IP; historically 172.23.0.3)",
        "destination": "netshield-internal-api (dynamic IP; historically 172.23.0.2)",
        "port": 8002,
        "protocol": "TCP",
        "action": "ACCEPT (Default Docker Bridge Allow)",
        "reason": "Allow authorized communication to internal service listening on port 8002.",
        "managed_by": "Docker backend network",
    },
    {
        "id": "FW-03",
        "chain": "Docker Network Policy",
        "order": 3,
        "source": "External Host / Internet",
        "destination": "netshield-internal-api",
        "port": 8000,
        "protocol": "TCP",
        "action": "ISOLATED (internal: true)",
        "reason": "Backend bridge network has internal: true and publishes no host ports.",
        "managed_by": "docker-compose.yml",
    },
]


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal read-only HTTP client over a UNIX domain socket (no external deps)."""

    def __init__(self, socket_path: str, timeout: float = 2.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _docker_api_get(path: str) -> Optional[Any]:
    """Perform a read-only GET against the Docker Engine API socket if available."""
    if not hasattr(socket, "AF_UNIX") or not os.path.exists(DOCKER_SOCKET_PATH):
        return None
    conn: Optional[_UnixHTTPConnection] = None
    try:
        conn = _UnixHTTPConnection(DOCKER_SOCKET_PATH, timeout=2.0)
        conn.request("GET", path)
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        return json.loads(resp.read().decode("utf-8"))
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        if conn is not None:
            conn.close()


def _resolve_ip(hostname: str) -> Optional[str]:
    try:
        return socket.gethostbyname(hostname)
    except OSError:
        return None


def probe_tcp_port(host: str, port: int, timeout: float = 1.5) -> Dict[str, Any]:
    """Perform a controlled TCP connect probe and return real outcome metadata."""
    started = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        code = sock.connect_ex((host, port))
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        if code == 0:
            return {
                "reachable": True,
                "state": "OPEN",
                "decision": "ALLOWED",
                "reason": "TCP three-way handshake succeeded.",
                "elapsed_ms": elapsed_ms,
            }
        return {
            "reachable": False,
            "state": "REFUSED_OR_CLOSED",
            "decision": "BLOCKED",
            "reason": f"Connection refused or unreachable (errno {code}).",
            "elapsed_ms": elapsed_ms,
        }
    except socket.timeout:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "reachable": False,
            "state": "TIMEOUT",
            "decision": "BLOCKED",
            "reason": "Connection timed out (consistent with iptables DROP rule or unreachable service).",
            "elapsed_ms": elapsed_ms,
        }
    except OSError:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "reachable": False,
            "state": "UNREACHABLE",
            "decision": "BLOCKED",
            "reason": "Destination host or network is unreachable.",
            "elapsed_ms": elapsed_ms,
        }
    finally:
        sock.close()


def get_local_app_ip() -> str:
    """Best-effort detection of current app container IP without hardcoding."""
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "unknown"


def get_network_topology() -> Dict[str, Any]:
    """Inspect actual Docker topology when socket is mounted, else live probes + metadata."""
    containers_raw = _docker_api_get("/containers/json?all=1")
    networks_raw = _docker_api_get("/networks")

    live_docker = containers_raw is not None and networks_raw is not None
    containers: List[Dict[str, Any]] = []
    networks: List[Dict[str, Any]] = []

    if live_docker:
        for net in networks_raw:
            name = net.get("Name", "")
            if "netshield" in name.lower() or "frontend" in name.lower() or "backend" in name.lower():
                ipam_configs = (net.get("IPAM") or {}).get("Config") or []
                subnet = ipam_configs[0].get("Subnet", "auto") if ipam_configs else "auto"
                gateway = ipam_configs[0].get("Gateway", "auto") if ipam_configs else "auto"
                networks.append({
                    "name": name,
                    "driver": net.get("Driver", "bridge"),
                    "internal": bool(net.get("Internal", False)),
                    "subnet": subnet,
                    "gateway": gateway,
                    "source": "live-docker-api",
                })
        for c in containers_raw:
            names = [n.lstrip("/") for n in c.get("Names", [])]
            if not any("netshield" in n.lower() for n in names):
                continue
            net_map = {}
            for net_name, info in ((c.get("NetworkSettings") or {}).get("Networks") or {}).items():
                net_map[net_name] = {
                    "ip": info.get("IPAddress") or "none",
                    "gateway": info.get("Gateway") or "none",
                }
            containers.append({
                "name": names[0] if names else c.get("Id", "")[:12],
                "id": c.get("Id", "")[:12],
                "state": c.get("State", "unknown"),
                "status": c.get("Status", "unknown"),
                "image": c.get("Image", "unknown"),
                "networks": net_map,
                "source": "live-docker-api",
            })

    app_ip = get_local_app_ip()
    internal_ip = _resolve_ip(INTERNAL_HOST)
    port_checks = {}
    for port in (8000, 8001, 8002):
        if internal_ip:
            res = probe_tcp_port(internal_ip, port, timeout=0.6)
        else:
            res = {
                "reachable": False,
                "state": "UNRESOLVED",
                "decision": "UNAVAILABLE",
                "reason": f"Hostname '{INTERNAL_HOST}' did not resolve in this environment.",
                "elapsed_ms": 0.0,
            }
        port_checks[str(port)] = {
            "port": port,
            "service": PORT_ROLES[port]["service"],
            "expected_policy": PORT_ROLES[port]["expected_policy"],
            **res,
        }

    # If Docker socket is absent, construct an honest fallback topology view
    if not live_docker:
        networks = [
            {
                "name": "frontend",
                "driver": "bridge",
                "internal": False,
                "subnet": "Docker-assigned (socket not mounted)",
                "gateway": "Docker-assigned",
                "source": "compose-metadata",
            },
            {
                "name": "backend",
                "driver": "bridge",
                "internal": True,
                "subnet": "Docker-assigned (historically 172.23.0.0/16)",
                "gateway": "Docker-assigned (historically 172.23.0.1)",
                "source": "compose-metadata",
            },
        ]
        containers = [
            {
                "name": "netshield-app",
                "id": "self",
                "state": "running",
                "status": "Active Flask process",
                "image": "netshield-app",
                "networks": {
                    "frontend": {"ip": "host:5001 -> 5000", "gateway": "bridge"},
                    "backend": {"ip": app_ip, "gateway": "auto"},
                },
                "source": "live-runtime",
            },
            {
                "name": "netshield-internal-api",
                "id": "internal-api",
                "state": "running" if port_checks["8000"]["reachable"] else "unreachable",
                "status": "Reachable on :8000" if port_checks["8000"]["reachable"] else "Not reachable from this host",
                "image": "netshield-internal-api",
                "networks": {
                    "backend": {"ip": internal_ip or "unresolved", "gateway": "auto"},
                },
                "source": "live-dns-probe",
            },
        ]

    connections = [
        {
            "from": "Browser / Client",
            "to": "netshield-app",
            "network": "frontend",
            "port": 5001,
            "protocol": "HTTP/TCP",
            "status": "ALLOWED",
            "live": True,
            "label": "Published UI & API (5001 -> 5000)",
        },
        {
            "from": "netshield-app",
            "to": "netshield-internal-api",
            "network": "backend",
            "port": 8000,
            "protocol": "HTTP/TCP",
            "status": "REACHABLE" if port_checks["8000"]["reachable"] else "UNREACHABLE",
            "live": port_checks["8000"]["reachable"],
            "label": "SSRF Demo Target (:8000)",
        },
        {
            "from": "netshield-app",
            "to": "netshield-internal-api",
            "network": "backend",
            "port": 8001,
            "protocol": "TCP",
            "status": "ALLOWED" if port_checks["8001"]["reachable"] else "BLOCKED",
            "live": True,
            "label": "Firewall Test Port (:8001 -> Expected BLOCKED)",
        },
        {
            "from": "netshield-app",
            "to": "netshield-internal-api",
            "network": "backend",
            "port": 8002,
            "protocol": "TCP",
            "status": "ALLOWED" if port_checks["8002"]["reachable"] else "UNREACHABLE",
            "live": port_checks["8002"]["reachable"],
            "label": "Firewall Test Port (:8002 -> Expected ALLOWED)",
        },
    ]

    return {
        "data_source": "live-docker-api" if live_docker else "live-probe+compose-metadata",
        "docker_socket_available": live_docker,
        "honesty_note": (
            "Topology read directly from Docker Engine API (read-only socket)."
            if live_docker
            else "Docker socket is not mounted inside this container; showing live DNS/TCP probe status alongside docker-compose.yml metadata."
        ),
        "app_ip": app_ip,
        "internal_api_host": INTERNAL_HOST,
        "internal_api_ip": internal_ip or "unresolved",
        "networks": networks,
        "containers": containers,
        "ports": port_checks,
        "connections": connections,
    }


def run_controlled_firewall_test(port: int, source_ip: str = "netshield-app") -> Dict[str, Any]:
    """Execute a safe TCP connect probe against an allowlisted lab port only.

    Never executes shell commands or modifies iptables rules.
    """
    if port not in ALLOWED_PROBE_PORTS:
        return {
            "status": "error",
            "message": f"Port {port} is not in the controlled lab test list ({sorted(ALLOWED_PROBE_PORTS)}).",
        }

    app_ip = get_local_app_ip()
    dest_ip = _resolve_ip(INTERNAL_HOST)
    role = PORT_ROLES[port]

    if not dest_ip:
        result = {
            "status": "unavailable",
            "source_ip": app_ip,
            "destination_host": INTERNAL_HOST,
            "destination_ip": "unresolved",
            "port": port,
            "protocol": "TCP",
            "service": role["service"],
            "expected_policy": role["expected_policy"],
            "decision": "UNAVAILABLE",
            "state": "UNRESOLVED",
            "reason": f"Could not resolve '{INTERNAL_HOST}'. Run inside Docker Compose network to test live iptables rules.",
            "elapsed_ms": 0.0,
            "simulated": False,
        }
    else:
        probe = probe_tcp_port(dest_ip, port, timeout=1.8)
        result = {
            "status": "completed",
            "source_ip": app_ip,
            "destination_host": INTERNAL_HOST,
            "destination_ip": dest_ip,
            "port": port,
            "protocol": "TCP",
            "service": role["service"],
            "expected_policy": role["expected_policy"],
            "decision": probe["decision"],
            "state": probe["state"],
            "reason": probe["reason"],
            "matches_expected": (
                (role["expected_policy"] == "BLOCKED" and probe["decision"] == "BLOCKED")
                or (role["expected_policy"] == "ALLOWED" and probe["decision"] == "ALLOWED")
                or role["expected_policy"] == "CONTROLLED_DEMO"
            ),
            "elapsed_ms": probe["elapsed_ms"],
            "simulated": False,
        }

    event_store.add_event(
        category="firewall",
        mode="controlled-tcp-probe",
        result=result["decision"],
        severity="warning" if (port == 8001 and result["decision"] == "ALLOWED") else "info",
        source_ip=app_ip,
        destination=f"{INTERNAL_HOST}:{port}",
        port=port,
        protocol="TCP",
        simulated=False,
        details=f"Port {port} ({role['service']}): {result['decision']} - {result['reason']}",
    )
    event_store.add_traffic(
        protocol="TCP",
        source=app_ip,
        destination=dest_ip or INTERNAL_HOST,
        port=port,
        state=result["state"],
        packet_count=1,
        suspicious=(port == 8001),
        note=f"Firewall lab probe ({result['decision']})",
        source_type="live-tcp-probe",
    )
    return result


def get_firewall_overview() -> Dict[str, Any]:
    """Return documented firewall rules, host script instructions, and recent logs."""
    return {
        "rules": HISTORICAL_FIREWALL_RULES,
        "allowed_probe_ports": sorted(ALLOWED_PROBE_PORTS),
        "docker_user_note": (
            "Host iptables DOCKER-USER rules cannot be modified from the web UI for security. "
            "Apply or verify them on the Linux/Docker host using network/firewall/apply.sh, "
            "status.sh, and verify.sh."
        ),
        "scripts": {
            "apply": "sudo bash network/firewall/apply.sh",
            "status": "sudo bash network/firewall/status.sh",
            "verify": "bash network/firewall/verify.sh",
            "remove": "sudo bash network/firewall/remove.sh",
        },
        "recent_logs": event_store.get_events(category="firewall", limit=30),
    }


def get_traffic_overview() -> Dict[str, Any]:
    """Return recorded connection-level metadata and PCAP capture instructions."""
    traffic = event_store.get_traffic(limit=80)
    suspicious_count = sum(1 for t in traffic if t.get("suspicious"))
    return {
        "mode": "connection-metadata",
        "honesty_note": (
            "This live view displays application- and TCP-probe-level connection metadata. "
            "It does not perform deep packet inspection inside the browser; for full Wireshark "
            "PCAP capture on the Docker bridge, run network/monitoring/capture.sh on the Linux host."
        ),
        "pcap_capture_command": "sudo bash network/monitoring/capture.sh",
        "total_records": len(traffic),
        "suspicious_records": suspicious_count,
        "records": traffic,
    }
