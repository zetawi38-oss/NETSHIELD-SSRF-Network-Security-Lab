# System Architecture – NETSHIELD

## 1. High-Level Overview

NETSHIELD uses a two-container Docker Compose deployment separated across two bridge networks (`frontend` and `backend`) to model a DMZ/application tier communicating with an isolated internal microservice.

```mermaid
flowchart LR
    Client["Browser / User (Host :5001)"] -->|"HTTP :5001 -> :5000"| App["netshield-app (Flask, SSRF/LFI, IDS/IPS)"]
    subgraph Frontend["frontend bridge network"]
        Client
        App
    end
    subgraph Firewall["Host Linux Kernel Boundary"]
        FW["iptables DOCKER-USER Chain (8001 DROP / 8002 ALLOW)"]
    end
    subgraph Backend["backend bridge network (internal: true)"]
        App --> FW
        FW -->|":8000 API / :8002 OK"| API["netshield-internal-api"]
        FW -.->|":8001 DROPPED"| API
    end
```

---

## 2. Docker Containers

### `netshield-app`
- **Build Context:** Root `Dockerfile` (`python:3.12-slim`)
- **Published Port:** `5001:5000` (accessible on host `localhost:5001`)
- **Networks:** `frontend`, `backend`
- **Responsibilities:**
  - Public landing page (`app/templates/home.html`) and Security Center dashboard (`app/templates/dashboard.html`)
  - Real SSRF vulnerable/protected engine (`app/security/ssrf.py`)
  - Sandboxed LFI vulnerable/protected engine (`app/security/lfi.py`)
  - Signature/behavioral IDS & controlled app-layer IPS (`app/security/ids_ips.py`)
  - Topology inspection, controlled port probing, traffic metadata (`app/security/network.py`)
  - Centralized thread-safe event store (`app/security/events.py`)
  - Read-only allowlisted docs & test report APIs

### `netshield-internal-api`
- **Build Context:** `internal-services/internal-api/Dockerfile` (`python:3.12-slim`)
- **Published Ports:** **None** (isolated inside `backend`)
- **Internal Exposed Ports:**
  - `8000`: Primary Flask API (`/`, `/api/info`, `/health`) — SSRF demonstration target
  - `8001`: Restricted demo HTTP listener — expected `BLOCKED` by `DOCKER-USER`
  - `8002`: Permitted demo HTTP listener — expected `ALLOWED` by policy

---

## 3. Network Topology & Historical Addressing

| Zone | Docker Network | Driver | `internal` Flag | Historical Values (Non-Static) |
|---|---|---|---|---|
| DMZ / Web | `frontend` | `bridge` | `false` | Assigned dynamically by Docker |
| Internal Services | `backend` | `bridge` | `true` | Subnet `172.23.0.0/16`, Gateway `172.23.0.1`, App `172.23.0.3`, API `172.23.0.2` |

> **Important:** Because `docker-compose.yml` lets Docker assign bridge subnets dynamically, `network/firewall/apply.sh` and `app/security/network.py` discover current container IPs at runtime rather than assuming historical addresses remain fixed.

---

## 4. Security Boundaries

1. **Host ↔ Container Boundary:** Only port `5001` of `netshield-app` is published. `netshield-internal-api` has zero host port bindings.
2. **Backend Isolation (`internal: true`):** Containers on `backend` cannot route externally through Docker NAT.
3. **East-West Firewall Boundary (`DOCKER-USER`):** Host `iptables` drops TCP `8001` traffic from `netshield-app` to `netshield-internal-api` while keeping `8002` accessible.
4. **Application Validation Boundary:**
   - Protected SSRF mode enforces allowlisting, DNS validation, IP classification, pinned-IP sockets, and redirect checks.
   - Protected LFI mode enforces canonical `realpath` inside `app/lab_files/public/` and a strict filename allowlist.
   - Even Vulnerable LFI mode is sandboxed to `app/lab_files/` to protect host OS files.
5. **Control-Plane Safety Boundary:** The web UI never runs arbitrary shell or `iptables` commands.
6. **Browser Hardening:** Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, strict `Content-Security-Policy: script-src 'self'`) and safe DOM rendering (`textContent`) prevent XSS.

---

## 5. Repository Layout

```text
NETSHIELD-SSRF-Network-Security-Lab/
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── start.sh
├── app/
│   ├── app.py
│   ├── security/
│   │   ├── ssrf.py
│   │   ├── lfi.py
│   │   ├── events.py
│   │   ├── ids_ips.py
│   │   ├── network.py
│   │   └── docs_data.py
│   ├── lab_files/
│   │   ├── public/
│   │   └── restricted/
│   ├── static/css/netshield.css
│   ├── static/js/home.js
│   ├── static/js/dashboard.js
│   └── templates/
│       ├── home.html
│       └── dashboard.html
├── internal-services/internal-api/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── server.py
├── network/
│   ├── firewall/ (apply.sh, remove.sh, status.sh, verify.sh)
│   └── monitoring/ (capture.sh)
└── tests/ (test_ssrf.py, test_lfi.py, test_ids_ips.py, test_network_firewall.py, test_api_dashboard.py, run_all.py)
```
