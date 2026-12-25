#!/usr/bin/env bash
set -euo pipefail

# Dynamically discover container IPs on the shared backend network.
# Supports overrides via environment variables for historical/custom setups:
#   SOURCE_IP=... DEST_IP=... PORT=8001 sudo -E bash network/firewall/apply.sh

PORT="${PORT:-8001}"
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    echo "[ERROR] Invalid PORT value '${PORT}'. Must be an integer between 1 and 65535."
    exit 1
fi
RULE_COMMENT="NETSHIELD_BLOCK_PORT_${PORT}"

if ! command -v iptables >/dev/null 2>&1; then
    echo "[ERROR] iptables is not installed on this host. Run: sudo apt-get install -y iptables"
    exit 1
fi

if ! sudo iptables -L DOCKER-USER >/dev/null 2>&1; then
    echo "[ERROR] DOCKER-USER chain not found. Ensure Docker service is running first (sudo systemctl start docker)."
    exit 1
fi

discover_ip() {
    local container="$1"
    local ip=""
    if command -v docker >/dev/null 2>&1; then
        ip="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if eq $v.IPAddress ""}}{{else}}{{$k}}={{$v.IPAddress}}{{"\n"}}{{end}}{{end}}' "$container" 2>/dev/null \
            | grep -E 'backend=' | head -n1 | cut -d= -f2 || true)"
        if [[ -z "$ip" ]]; then
            ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{"\n"}}{{end}}' "$container" 2>/dev/null \
                | grep -E '^[0-9]' | tail -n1 || true)"
        fi
    fi
    echo "$ip"
}

SOURCE="${SOURCE_IP:-$(discover_ip netshield-app)}"
DESTINATION="${DEST_IP:-$(discover_ip netshield-internal-api)}"

if [[ -z "$SOURCE" || -z "$DESTINATION" ]]; then
    echo "[ERROR] Could not automatically determine container IPs."
    echo "        Ensure netshield-app and netshield-internal-api are running, or pass:"
    echo "        SOURCE_IP=<app_ip> DEST_IP=<api_ip> sudo -E bash network/firewall/apply.sh"
    exit 1
fi

echo "[INFO] Detected source (netshield-app):        ${SOURCE}"
echo "[INFO] Detected destination (internal-api):    ${DESTINATION}"
echo "[INFO] Blocking TCP destination port:          ${PORT} (leaving 8002 allowed)"

RULE=(-s "${SOURCE}/32" -d "${DESTINATION}/32" -p tcp --dport "${PORT}" -m comment --comment "${RULE_COMMENT}" -j DROP)

if sudo iptables -C DOCKER-USER "${RULE[@]}" 2>/dev/null; then
    echo "[INFO] NETSHIELD firewall rule already exists."
else
    sudo iptables -I DOCKER-USER 1 "${RULE[@]}"
    echo "[SUCCESS] NETSHIELD firewall rule inserted at top of DOCKER-USER."
fi

sudo iptables -L DOCKER-USER -n -v --line-numbers
echo ""
echo "[ROLLBACK] To safely remove only NETSHIELD rules later, run:"
echo "           sudo bash network/firewall/remove.sh"
