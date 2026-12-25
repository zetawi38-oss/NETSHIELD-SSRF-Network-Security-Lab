#!/usr/bin/env bash
set -euo pipefail

echo "===== NETSHIELD FIREWALL CONNECTIVITY VERIFICATION ====="
echo "Testing TCP connectivity from netshield-app -> netshield-internal-api"

docker exec -i netshield-app python - <<'PY'
import socket

target = "internal-api"
ip = socket.gethostbyname(target)
print(f"Resolved {target} -> {ip}\n")

for port, expected in [(8000, "REACHABLE"), (8001, "BLOCKED"), (8002, "ALLOWED")]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2.0)
    try:
        rc = sock.connect_ex((ip, port))
        actual = "ALLOWED" if rc == 0 else f"BLOCKED (errno={rc})"
    except socket.timeout:
        actual = "BLOCKED (timeout / DROP)"
    finally:
        sock.close()
    print(f"  TCP {ip}:{port} -> {actual}  [expected: {expected}]")
PY
