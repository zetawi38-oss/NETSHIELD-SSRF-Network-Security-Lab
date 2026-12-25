#!/usr/bin/env bash
set -euo pipefail

echo "=========================================="
echo "  NETSHIELD Security Lab - Startup Script "
echo "=========================================="

if ! command -v docker >/dev/null 2>&1; then
    echo "[ERROR] Docker is not installed or not in PATH."
    exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
    echo "[ERROR] Docker Compose plugin ('docker compose') is not available."
    exit 1
fi

echo "[1/4] Building and starting containers..."
docker compose up -d --build

echo "[2/4] Waiting for netshield-app on http://localhost:5001/api/status..."
HEALTHY=0
for i in $(seq 1 25); do
    if command -v curl >/dev/null 2>&1; then
        if curl -fsS http://localhost:5001/api/status >/dev/null 2>&1; then
            HEALTHY=1
            break
        fi
    elif command -v python3 >/dev/null 2>&1; then
        if python3 -c "import urllib.request; urllib.request.urlopen('http://localhost:5001/api/status', timeout=2)" >/dev/null 2>&1; then
            HEALTHY=1
            break
        fi
    fi
    sleep 1
done

if [[ "$HEALTHY" -eq 1 ]]; then
    echo "[OK] NETSHIELD is online at http://localhost:5001"
else
    echo "[WARNING] Timed out waiting for http://localhost:5001/api/status."
    echo "          Inspect logs with: docker compose logs --tail=50 netshield"
fi

echo "[3/4] Active container network addresses:"
docker inspect -f '{{.Name}} -> {{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' netshield-app netshield-internal-api

echo "[4/4] Next steps:"
echo "  - Open browser: http://localhost:5001"
echo "  - Apply firewall rule (Linux host): sudo bash network/firewall/apply.sh"
echo "  - Verify firewall ports:            bash network/firewall/verify.sh"
echo "  - Run automated tests:              docker exec netshield-app python tests/run_all.py"
