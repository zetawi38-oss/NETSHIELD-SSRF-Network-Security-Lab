"""NETSHIELD Internal Lab Services.

Preserves the original Flask API on port 8000 (/, /api/info, /health).
Also runs two lightweight isolated HTTP listeners on:
  - port 8001: Restricted demo service (expected BLOCKED by DOCKER-USER firewall rule)
  - port 8002: Permitted demo service (expected ALLOWED by backend network policy)
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/")
def home():
    return jsonify({
        "service": "NETSHIELD Internal API",
        "status": "online",
        "environment": "isolated-lab",
        "ports": {
            "8000": "Internal API (SSRF demo target)",
            "8001": "Restricted service (expected BLOCKED by iptables)",
            "8002": "Permitted service (expected ALLOWED by policy)",
        },
    })


@app.route("/api/info")
def info():
    return jsonify({
        "server": "internal-api-01",
        "role": "Internal Network Service",
        "access": "demo-data-only",
        "message": "You reached the internal network service!",
    })


@app.route("/health")
def health():
    return jsonify({"status": "healthy"})


def _make_handler(port: int, role: str, policy: str, note: str):
    class _PortHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            payload = {
                "service": f"NETSHIELD Internal Listener ({port})",
                "port": port,
                "role": role,
                "expected_firewall_policy": policy,
                "note": note,
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format, *args):  # noqa: A002
            return

    return _PortHandler


def _start_auxiliary_listener(port: int, role: str, policy: str, note: str) -> None:
    handler = _make_handler(port, role, policy, note)
    server = ThreadingHTTPServer(("0.0.0.0", port), handler)
    server.serve_forever()


def start_auxiliary_ports() -> None:
    listeners = [
        (
            8001,
            "Restricted Internal Demo Service",
            "BLOCKED",
            "If you can reach this port, the DOCKER-USER DROP rule for 8001 is NOT active.",
        ),
        (
            8002,
            "Permitted Internal Demo Service",
            "ALLOWED",
            "Authorized internal service endpoint permitted under the lab firewall policy.",
        ),
    ]
    for cfg in listeners:
        t = threading.Thread(target=_start_auxiliary_listener, args=cfg, daemon=True)
        t.start()


if __name__ == "__main__":
    start_auxiliary_ports()
    app.run(host="0.0.0.0", port=8000, debug=False)
