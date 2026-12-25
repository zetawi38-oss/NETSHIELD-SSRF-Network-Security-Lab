#!/usr/bin/env bash
set -euo pipefail

if ! command -v iptables >/dev/null 2>&1; then
    echo "[ERROR] iptables is not installed on this host."
    exit 1
fi

if ! sudo iptables -L DOCKER-USER >/dev/null 2>&1; then
    echo "[INFO] DOCKER-USER chain does not exist; nothing to remove."
    exit 0
fi

echo "[INFO] Removing only NETSHIELD-managed rules from DOCKER-USER..."

# Remove any rules tagged with NETSHIELD_BLOCK_PORT_ comment
LINE_NUMS="$(sudo iptables -L DOCKER-USER --line-numbers -n 2>/dev/null \
    | grep 'NETSHIELD_BLOCK_PORT_' | awk '{print $1}' | sort -rn || true)"

if [[ -n "$LINE_NUMS" ]]; then
    while read -r num; do
        [[ -n "$num" ]] && sudo iptables -D DOCKER-USER "$num"
    done <<< "$LINE_NUMS"
fi

# Also clean up legacy untagged historical rule if present
LEGACY=(-s 172.23.0.3/32 -d 172.23.0.2/32 -p tcp --dport 8001 -j DROP)
while sudo iptables -C DOCKER-USER "${LEGACY[@]}" 2>/dev/null; do
    sudo iptables -D DOCKER-USER "${LEGACY[@]}"
done

echo "[SUCCESS] NETSHIELD firewall rule(s) removed."
sudo iptables -L DOCKER-USER -n -v --line-numbers
