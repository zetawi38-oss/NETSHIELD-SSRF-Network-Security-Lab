# Firewall Documentation – NETSHIELD (`iptables DOCKER-USER`)

## 1. Purpose

Host firewall rules in the Linux `DOCKER-USER` chain provide a network-level defense layer independent of the Flask application. Even if an attacker compromises or exploits SSRF in `netshield-app`, packets targeting restricted internal ports are dropped by the kernel.

## 2. Historical Experiment Specification

| Source Container | Destination Container | Port | Protocol | Expected Result |
|---|---|---|---|---|
| `netshield-app` (historically `172.23.0.3`) | `netshield-internal-api` (historically `172.23.0.2`) | `8001` | TCP | **BLOCKED (`DROP`)** |
| `netshield-app` (historically `172.23.0.3`) | `netshield-internal-api` (historically `172.23.0.2`) | `8002` | TCP | **ALLOWED (`ACCEPT`)** |
| `netshield-app` | `netshield-internal-api` | `8000` | TCP | Controlled SSRF Demo Target |

In the updated `internal-services/internal-api/server.py`, lightweight HTTP listeners now run on both `8001` and `8002` in addition to the Flask API on `8000`, so the port filtering experiment can be reproduced end-to-end.

## 3. Why `DOCKER-USER` Matters

Docker inserts its own bridge rules directly into `FORWARD` and `DOCKER`. Placing rules inside `DOCKER-USER` ensures they are evaluated **before** Docker's allow rules and persist across container restarts as long as the rule matches active container IPs.

## 4. Dynamic Scripts (`network/firewall/`)

### `apply.sh`
- Automatically discovers current `netshield-app` and `netshield-internal-api` IPs on the `backend` network using `docker inspect`.
- Supports explicit overrides (`SOURCE_IP=... DEST_IP=... PORT=8001 sudo -E bash network/firewall/apply.sh`).
- Tags rules with `-m comment --comment NETSHIELD_BLOCK_PORT_8001` so removal never touches unrelated host rules.
- Inserts at rule position `1` of `DOCKER-USER` if not already present (idempotent).

### `status.sh`
Displays `sudo iptables -L DOCKER-USER -n -v --line-numbers` along with current live container IPs.

### `verify.sh`
Executes a safe Python TCP connect probe from inside `netshield-app` to `internal-api` ports `8000`, `8001`, and `8002` and prints actual vs expected outcomes.

### `remove.sh`
Deletes **only** NETSHIELD-tagged rules (plus the legacy untagged `172.23.0.3 -> 172.23.0.2:8001` rule if present). Never flushes the `DOCKER-USER` chain.

## 5. Safe Web Interface Integration

The dashboard **Firewall Lab** calls `POST /api/firewall/test` with a strict integer allowlist (`{8000, 8001, 8002}`). Arbitrary ports, hostnames, shell commands, and `iptables` mutations are **never** exposed to the web interface.

## 6. Windows Host Limitation

`iptables` and the `DOCKER-USER` chain exist only on Linux kernels (including WSL2 / Docker VM / Ubuntu VMs). When developing on Windows without Docker/WSL, `apply.sh`, `status.sh`, and `remove.sh` must be executed on the Linux/Docker host where the containers run.
