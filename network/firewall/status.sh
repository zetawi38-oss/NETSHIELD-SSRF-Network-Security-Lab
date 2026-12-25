#!/usr/bin/env bash
set -euo pipefail

echo "===== NETSHIELD FIREWALL STATUS ====="
sudo iptables -L DOCKER-USER -n -v --line-numbers

if command -v docker >/dev/null 2>&1; then
    echo ""
    echo "===== ACTIVE CONTAINER IPS ====="
    docker inspect -f '{{.Name}}: {{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' \
        netshield-app netshield-internal-api 2>/dev/null || echo "[INFO] Containers not running."
fi
