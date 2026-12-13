#!/bin/bash
set -e

SOURCE="172.23.0.3"
DESTINATION="172.23.0.2"
PORT="8001"

RULE=(-s "$SOURCE/32" -d "$DESTINATION/32" -p tcp --dport "$PORT" -j DROP)

if sudo iptables -C DOCKER-USER "${RULE[@]}" 2>/dev/null; then
    echo "[INFO] Firewall rule already exists."
else
    sudo iptables -I DOCKER-USER 1 "${RULE[@]}"
    echo "[SUCCESS] Firewall rule applied."
fi

sudo iptables -L DOCKER-USER -n -v --line-numbers
