#!/usr/bin/env bash
set -euo pipefail

# Captures isolated Docker backend bridge traffic to a Wireshark-compatible PCAP.
# Usage: sudo bash network/monitoring/capture.sh [duration_seconds] [output_pcap]

DURATION="${1:-30}"
OUTPUT="${2:-netshield_lab_capture.pcap}"

if ! command -v tcpdump >/dev/null 2>&1; then
    echo "[ERROR] tcpdump is not installed on this host."
    exit 1
fi

BACKEND_NET="$(docker network ls --format '{{.Name}}' | grep -E 'backend$' | head -n1 || true)"
if [[ -z "$BACKEND_NET" ]]; then
    echo "[ERROR] Could not locate Docker backend network."
    exit 1
fi

NET_ID="$(docker network inspect -f '{{.Id}}' "$BACKEND_NET" | cut -c1-12)"
BRIDGE="br-${NET_ID}"

echo "[INFO] Capturing traffic on Docker bridge ${BRIDGE} (${BACKEND_NET}) for ${DURATION}s -> ${OUTPUT}"
sudo timeout "${DURATION}" tcpdump -i "${BRIDGE}" -nn -w "${OUTPUT}" || true
echo "[SUCCESS] Capture saved to ${OUTPUT}. Open with Wireshark or inspect via: tcpdump -r ${OUTPUT} -nn"
