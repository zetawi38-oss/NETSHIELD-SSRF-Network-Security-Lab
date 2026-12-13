#!/bin/bash
set -e

RULE=(-s 172.23.0.3/32 -d 172.23.0.2/32 -p tcp --dport 8001 -j DROP)

while sudo iptables -C DOCKER-USER "${RULE[@]}" 2>/dev/null; do
    sudo iptables -D DOCKER-USER "${RULE[@]}"
done

echo "[SUCCESS] Firewall rule removed."
