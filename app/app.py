"""NETSHIELD – Interactive SSRF & LFI Network Security Lab.

Preserves original routes (/, /api/ssrf-test, /api/logs, /api/status) and adds
complete endpoints for LFI, Network Topology, Controlled Firewall Testing,
IDS/IPS, Traffic Monitoring, Test Results, and Documentation.
"""

from __future__ import annotations

import hmac
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

# Ensure repository root is importable when executed as `python app/app.py`
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from flask import Flask, Response, jsonify, render_template, request  # noqa: E402

from app.security.docs_data import list_docs, read_doc  # noqa: E402
from app.security.events import event_store  # noqa: E402
from app.security.ids_ips import ids_ips_engine  # noqa: E402
from app.security.lfi import (  # noqa: E402
    execute_lfi_protected,
    execute_lfi_vulnerable,
    list_lab_files,
)
from app.security.network import (  # noqa: E402
    ALLOWED_PROBE_PORTS,
    get_firewall_overview,
    get_network_topology,
    get_traffic_overview,
    run_controlled_firewall_test,
)
from app.security.ssrf import (  # noqa: E402
    DEFAULT_ALLOWED_HOSTS,
    INTERNAL_API_DEFAULT,
    execute_ssrf_protected,
    execute_ssrf_vulnerable,
)

TEST_REPORT_PATH = REPO_ROOT / "tests" / "last_run.json"


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def _parse_allowed_hosts(raw_hosts: Any) -> frozenset[str]:
    """Build a sanitized allowlist set from optional request input."""
    if not raw_hosts:
        return DEFAULT_ALLOWED_HOSTS
    items: List[str] = []
    if isinstance(raw_hosts, str):
        items = [h.strip().lower().rstrip(".") for h in raw_hosts.split(",") if h.strip()]
    elif isinstance(raw_hosts, list):
        items = [str(h).strip().lower().rstrip(".") for h in raw_hosts if str(h).strip()]
    # Only allow clean hostnames up to 253 chars
    cleaned = [h for h in items if len(h) <= 253 and " " not in h and "/" not in h]
    return frozenset(cleaned) if cleaned else DEFAULT_ALLOWED_HOSTS


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )

    access_user = os.environ.get("NETSHIELD_ACCESS_USER", "").strip()
    access_password = os.environ.get("NETSHIELD_ACCESS_PASSWORD", "").strip()
    public_demo = os.environ.get("NETSHIELD_PUBLIC_DEMO", "").strip().lower() in ("1", "true", "yes")

    @app.before_request
    def enforce_optional_basic_auth():
        # Enabled only when NETSHIELD_ACCESS_PASSWORD is configured (e.g. cloud deployment).
        if not access_password or request.path == "/healthz":
            return None
        auth = request.authorization
        user_ok = True if not access_user else (auth is not None and hmac.compare_digest(auth.username or "", access_user))
        pass_ok = auth is not None and hmac.compare_digest(auth.password or "", access_password)
        if not (user_ok and pass_ok):
            return Response(
                "Authentication required to access NETSHIELD cloud demo.",
                401,
                {"WWW-Authenticate": 'Basic realm="NETSHIELD Lab"'},
            )
        return None

    @app.route("/healthz")
    def healthz():
        return jsonify({"status": "ok"}), 200

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self'"
        )
        return response

    # ------------------------------------------------------------------
    # Page routes
    # ------------------------------------------------------------------
    @app.route("/")
    def home():
        return render_template("home.html")

    @app.route("/dashboard")
    def dashboard():
        initial_section = request.args.get("section", "overview").strip().lower()
        return render_template("dashboard.html", initial_section=initial_section)

    # ------------------------------------------------------------------
    # Core status & logs (backward compatible)
    # ------------------------------------------------------------------
    @app.route("/api/status")
    def status():
        topology = get_network_topology()
        internal_reachable = topology["ports"]["8000"]["reachable"]
        return jsonify({
            "application": "online",
            "internal_api": "online" if internal_reachable else "unreachable",
            "lab": "isolated",
            "docker_socket_available": topology["docker_socket_available"],
            "data_source": topology["data_source"],
            "metrics": event_store.get_metrics(),
            "ips_enabled": ids_ips_engine.get_summary()["ips"]["enabled"],
        })

    @app.route("/api/logs")
    def get_logs():
        category = request.args.get("category")
        limit_raw = request.args.get("limit", "50")
        try:
            limit = max(1, min(int(limit_raw), 200))
        except ValueError:
            limit = 50
        return jsonify(event_store.get_events(category=category, limit=limit))

    @app.route("/api/overview")
    def overview():
        topology = get_network_topology()
        ids_ips = ids_ips_engine.get_summary()
        return jsonify({
            "status": {
                "application": "online",
                "internal_api": "online" if topology["ports"]["8000"]["reachable"] else "unreachable",
                "lab": "isolated",
                "data_source": topology["data_source"],
            },
            "metrics": event_store.get_metrics(),
            "topology_summary": {
                "app_ip": topology["app_ip"],
                "internal_api_ip": topology["internal_api_ip"],
                "network_count": len(topology["networks"]),
                "container_count": len(topology["containers"]),
                "ports": topology["ports"],
            },
            "ids_alerts": ids_ips["ids"]["total_alerts"],
            "ips_enabled": ids_ips["ips"]["enabled"],
            "ips_actions": ids_ips["ips"]["total_actions"],
            "recent_events": event_store.get_events(limit=12),
        })

    # ------------------------------------------------------------------
    # SSRF Lab (preserves POST /api/ssrf-test contract)
    # ------------------------------------------------------------------
    @app.route("/api/ssrf-config")
    def ssrf_config():
        return jsonify({
            "default_vulnerable_target": INTERNAL_API_DEFAULT,
            "default_allowed_hosts": sorted(DEFAULT_ALLOWED_HOSTS),
            "sample_targets": [
                {"label": "Internal API (:8000)", "url": INTERNAL_API_DEFAULT, "type": "internal"},
                {"label": "Restricted Port (:8001)", "url": "http://internal-api:8001/", "type": "internal"},
                {"label": "Permitted Service (:8002)", "url": "http://internal-api:8002/", "type": "internal"},
                {"label": "Loopback (127.0.0.1)", "url": "http://127.0.0.1:5000/api/status", "type": "loopback"},
                {"label": "Cloud Metadata (169.254.169.254)", "url": "http://169.254.169.254/latest/meta-data/", "type": "metadata"},
                {"label": "Disallowed Scheme (file://)", "url": "file:///etc/passwd", "type": "scheme"},
                {"label": "Public Allowlisted (example.com)", "url": "https://example.com/", "type": "public"},
            ],
        })

    @app.route("/api/ssrf-test", methods=["POST"])
    def ssrf_test():
        data: Dict[str, Any] = request.get_json(silent=True) or {}
        mode = str(data.get("mode", "")).strip().lower()
        target_url = data.get("url")
        policy = str(data.get("policy", "allowlist")).strip().lower()
        enforce_allowlist = policy != "block_internal_only"

        if mode not in ("vulnerable", "protected"):
            return jsonify({"status": "error", "error": "Invalid test mode. Use 'vulnerable' or 'protected'."}), 400

        effective_url = (str(target_url).strip() if target_url else INTERNAL_API_DEFAULT)
        ids_result = ids_ips_engine.inspect(
            source_ip=_client_ip(),
            destination=effective_url,
            payload=f"ssrf mode={mode}",
            user_agent=request.headers.get("User-Agent", ""),
            protocol="HTTP",
        )

        if mode == "protected":
            allowed_hosts = _parse_allowed_hosts(data.get("allowed_hosts"))
            outcome = execute_ssrf_protected(
                effective_url,
                allowed_hosts=allowed_hosts,
                enforce_allowlist=enforce_allowlist,
            )
            outcome["ids_inspection"] = ids_result
            event_store.add_event(
                category="ssrf",
                mode=mode,
                result="ALLOWED" if outcome["status"] == "success" else ("BLOCKED" if outcome["status"] == "blocked" else "ERROR"),
                severity="info" if outcome["status"] == "blocked" else "warning",
                source_ip=_client_ip(),
                destination=effective_url,
                protocol="HTTP",
                details=outcome["message"],
                metadata={"code": outcome.get("code"), "http_status": outcome.get("http_status")},
            )
            event_store.add_traffic(
                protocol="HTTP",
                source=_client_ip(),
                destination=effective_url,
                port=None,
                state=outcome.get("security_decision", "UNKNOWN"),
                suspicious=(outcome["status"] == "blocked"),
                note=f"SSRF protected test ({outcome.get('code')})",
            )
            return jsonify(outcome), (200 if outcome["status"] in ("success", "blocked") else 502)

        # Vulnerable isolated mode (safely simulated when running as a public cloud demo)
        if public_demo:
            is_internal = effective_url.startswith("http://internal-api:8000")
            outcome = {
                "status": "blocked" if not is_internal else "success",
                "mode": "vulnerable",
                "security_decision": "PUBLIC_DEMO_SAFE_MODE",
                "code": "PUBLIC_DEMO_ISOLATED",
                "message": (
                    "Public Cloud Demo Mode: outbound SSRF execution is disabled on the shared "
                    "internet host for safety. Run NETSHIELD locally via Docker Compose for live "
                    "internal-api SSRF requests."
                ),
                "target": "Internal API (simulated on cloud host)" if is_internal else effective_url,
                "http_status": None,
                "response": (
                    json.dumps({
                        "server": "internal-api-01 (simulated)",
                        "role": "Internal Network Service",
                        "note": "Public cloud hosts do not expose Docker Compose backend containers.",
                    })
                    if is_internal
                    else None
                ),
                "simulated": True,
            }
        else:
            outcome = execute_ssrf_vulnerable(effective_url)
        outcome["ids_inspection"] = ids_result
        event_store.add_event(
            category="ssrf",
            mode=mode,
            result="ALLOWED" if outcome["status"] == "success" else ("BLOCKED" if outcome["status"] == "blocked" else "ERROR"),
            severity="high" if outcome["status"] == "success" else "warning",
            source_ip=_client_ip(),
            destination=effective_url,
            protocol="HTTP",
            details=outcome["message"],
            metadata={"code": outcome.get("code"), "http_status": outcome.get("http_status")},
        )
        event_store.add_traffic(
            protocol="HTTP",
            source=_client_ip(),
            destination=effective_url,
            port=None,
            state=outcome.get("security_decision", "UNKNOWN"),
            suspicious=True,
            note=f"SSRF vulnerable test ({outcome.get('code')})",
        )
        http_code = 200 if outcome["status"] in ("success", "blocked") else 502
        return jsonify(outcome), http_code

    # ------------------------------------------------------------------
    # LFI Lab
    # ------------------------------------------------------------------
    @app.route("/api/lfi-files")
    def lfi_files():
        return jsonify({
            "files": list_lab_files(),
            "sample_payloads": [
                {"label": "Authorized: welcome.txt", "file": "welcome.txt", "type": "authorized"},
                {"label": "Authorized: lab_guide.txt", "file": "lab_guide.txt", "type": "authorized"},
                {"label": "Traversal: ../restricted/demo_secrets.txt", "file": "../restricted/demo_secrets.txt", "type": "traversal"},
                {"label": "Traversal: ../restricted/mock_config.ini", "file": "../restricted/mock_config.ini", "type": "traversal"},
                {"label": "Encoded: %2e%2e%2frestricted%2fdemo_secrets.txt", "file": "%2e%2e%2frestricted%2fdemo_secrets.txt", "type": "encoded"},
                {"label": "Double-Encoded: %252e%252e%252frestricted%252fdemo_secrets.txt", "file": "%252e%252e%252frestricted%252fdemo_secrets.txt", "type": "encoded"},
                {"label": "Null Byte: welcome.txt%00.png", "file": "welcome.txt%00.png", "type": "nullbyte"},
                {"label": "Host OS Attempt: /etc/passwd", "file": "/etc/passwd", "type": "host_os"},
                {"label": "Missing File: nonexistent.txt", "file": "nonexistent.txt", "type": "missing"},
            ],
        })

    @app.route("/api/lfi-test", methods=["POST"])
    def lfi_test():
        data: Dict[str, Any] = request.get_json(silent=True) or {}
        mode = str(data.get("mode", "")).strip().lower()
        filename = data.get("file", "")

        if mode not in ("vulnerable", "protected"):
            return jsonify({"status": "error", "error": "Invalid test mode. Use 'vulnerable' or 'protected'."}), 400
        if not isinstance(filename, str):
            return jsonify({"status": "error", "error": "Filename must be a string."}), 400

        ids_result = ids_ips_engine.inspect(
            source_ip=_client_ip(),
            destination="/api/lfi-test",
            payload=filename,
            user_agent=request.headers.get("User-Agent", ""),
            protocol="HTTP",
        )

        outcome = execute_lfi_protected(filename) if mode == "protected" else execute_lfi_vulnerable(filename)
        outcome["ids_inspection"] = ids_result

        event_store.add_event(
            category="lfi",
            mode=mode,
            result="ALLOWED" if outcome["status"] == "success" else ("BLOCKED" if outcome["status"] == "blocked" else "ERROR"),
            severity="high" if outcome.get("code") == "LFI_EXPLOIT_SUCCEEDED" else "info",
            source_ip=_client_ip(),
            destination=f"lab_files/{filename[:80]}",
            protocol="LOCAL_FS",
            details=outcome["message"],
            metadata={"code": outcome.get("code")},
        )
        status_code = 200
        if outcome["status"] == "blocked" and mode == "protected":
            status_code = 403
        elif outcome.get("code") == "FILE_NOT_FOUND":
            status_code = 404
        return jsonify(outcome), status_code

    # ------------------------------------------------------------------
    # Network Topology, Firewall & Monitoring
    # ------------------------------------------------------------------
    @app.route("/api/network/topology")
    def network_topology():
        return jsonify(get_network_topology())

    @app.route("/api/firewall/overview")
    def firewall_overview():
        return jsonify(get_firewall_overview())

    @app.route("/api/firewall/test", methods=["POST"])
    def firewall_test():
        data: Dict[str, Any] = request.get_json(silent=True) or {}
        try:
            port = int(data.get("port", 0))
        except (TypeError, ValueError):
            return jsonify({"status": "error", "message": "Port must be an integer."}), 400

        if port not in ALLOWED_PROBE_PORTS:
            return jsonify({
                "status": "error",
                "message": f"Only controlled lab ports {sorted(ALLOWED_PROBE_PORTS)} can be tested.",
            }), 400

        ids_result = ids_ips_engine.inspect(
            source_ip=_client_ip(),
            destination=f"internal-api:{port}",
            port=port,
            protocol="TCP",
        )
        result = run_controlled_firewall_test(port)
        result["ids_inspection"] = ids_result
        return jsonify(result)

    @app.route("/api/monitoring/traffic")
    def monitoring_traffic():
        return jsonify(get_traffic_overview())

    # ------------------------------------------------------------------
    # IDS & IPS
    # ------------------------------------------------------------------
    @app.route("/api/ids-ips/summary")
    def ids_ips_summary():
        return jsonify(ids_ips_engine.get_summary())

    @app.route("/api/ids-ips/toggle", methods=["POST"])
    def ids_ips_toggle():
        data: Dict[str, Any] = request.get_json(silent=True) or {}
        if "enabled" in data:
            state = ids_ips_engine.set_ips_enabled(bool(data["enabled"]))
            event_store.add_event(
                category="ips",
                mode="policy-config",
                result="UPDATED",
                severity="info",
                source_ip=_client_ip(),
                destination="ips-engine",
                details=f"Controlled IPS mode switched to {state['mode']}.",
            )
            return jsonify(state)
        if "rule_id" in data and "prevent" in data:
            ok = ids_ips_engine.set_rule_prevention(str(data["rule_id"]), bool(data["prevent"]))
            if not ok:
                return jsonify({"status": "error", "message": "Unknown rule ID."}), 404
            return jsonify({"status": "updated", "rule_id": data["rule_id"], "prevent": bool(data["prevent"])})
        return jsonify({"status": "error", "message": "Provide 'enabled' or ('rule_id' and 'prevent')."}), 400

    @app.route("/api/ids-ips/inspect", methods=["POST"])
    def ids_ips_inspect():
        data: Dict[str, Any] = request.get_json(silent=True) or {}
        destination = str(data.get("destination", "")).strip()
        payload = str(data.get("payload", "")).strip()
        user_agent = str(data.get("user_agent", request.headers.get("User-Agent", ""))).strip()
        port_raw = data.get("port")
        port = None
        if port_raw not in (None, ""):
            try:
                port = int(port_raw)
            except (TypeError, ValueError):
                return jsonify({"status": "error", "message": "Port must be an integer."}), 400
        if not destination and not payload:
            return jsonify({"status": "error", "message": "Provide a destination or payload to inspect."}), 400
        result = ids_ips_engine.inspect(
            source_ip=_client_ip(),
            destination=destination or "lab-inspector",
            payload=payload,
            port=port,
            user_agent=user_agent,
            protocol="HTTP",
            simulated=bool(data.get("simulated", False)),
        )
        return jsonify(result)

    @app.route("/api/ids-ips/demo", methods=["POST"])
    def ids_ips_demo():
        return jsonify(ids_ips_engine.run_ips_demo_scenario(source_ip=_client_ip()))

    # ------------------------------------------------------------------
    # Test results & Documentation
    # ------------------------------------------------------------------
    @app.route("/api/tests/results")
    def test_results():
        if not TEST_REPORT_PATH.is_file():
            return jsonify({
                "status": "not_executed",
                "message": (
                    "Automated test suite has not been executed in this environment yet. "
                    "Run `python tests/run_all.py` on a Python/Docker host to generate live results."
                ),
                "summary": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
                "tests": [],
            })
        try:
            data = json.loads(TEST_REPORT_PATH.read_text(encoding="utf-8"))
            return jsonify(data)
        except (OSError, ValueError):
            return jsonify({"status": "error", "message": "Failed to read test report file."}), 500

    @app.route("/api/docs")
    def docs_list():
        return jsonify({"docs": list_docs()})

    @app.route("/api/docs/<doc_id>")
    def docs_detail(doc_id: str):
        doc = read_doc(doc_id)
        if not doc:
            return jsonify({"status": "error", "message": "Documentation page not found."}), 404
        return jsonify(doc)

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
