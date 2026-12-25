# PROJECT AUDIT – NETSHIELD SSRF & LFI Network Security Lab

**Audit Date:** 2026-12-25  
**Repository:** `https://github.com/zetawi38-oss/NETSHIELD-SSRF-Network-Security-Lab.git`  
**Baseline Commit:** `966a061` (`Initial commit: NETSHIELD SSRF Network Security Lab`)

---

## 1. Existing Architecture

The baseline repository contains a minimal Docker Compose setup with two containers and two bridge networks:

- **`netshield-app`** (`Dockerfile`, `python:3.12-slim`)
  - Runs `app/app.py` (Flask 3.1.1) on internal port `5000`, mapped to host port `5001:5000`.
  - Connected to `frontend` and `backend` networks.
  - Dependencies: `Flask==3.1.1`, `requests==2.32.4` (`requests` was installed but not yet used in `app.py`).
- **`netshield-internal-api`** (`internal-services/internal-api/Dockerfile`, `python:3.12-slim`)
  - Runs `server.py` (Flask 3.1.1) on internal port `8000` (not published to host).
  - Connected only to `backend` (`internal: true`).
  - Routes: `/`, `/api/info`, `/health`.
- **Docker Networks** (`docker-compose.yml`)
  - `frontend`: standard bridge network.
  - `backend`: bridge network with `internal: true`.
  - No explicit IPAM subnet or static IP assignments were declared in `docker-compose.yml`, even though historical notes observed `172.23.0.0/16` with `netshield-app` at `172.23.0.3` and `netshield-internal-api` at `172.23.0.2`.
- **Firewall Scripts** (`network/firewall/`)
  - `apply.sh`: Inserts `iptables -I DOCKER-USER 1 -s 172.23.0.3/32 -d 172.23.0.2/32 -p tcp --dport 8001 -j DROP`.
  - `remove.sh`: Removes the same hardcoded rule.
  - `status.sh`: Lists `DOCKER-USER` chain rules.

---

## 2. Feature Comparison Matrix (Baseline vs Requirements)

| Component | Baseline Status | Gap / Finding |
|---|---|---|
| Docker Compose & `netshield-app` / `internal-api` | **Complete (Basic)** | Missing explicit port `8001`/`8002` listeners for firewall experiment; no IPAM subnet documentation/dynamic IP resolution. |
| SSRF Vulnerable Mode (`/api/ssrf-test`) | **Partial** | Hardcodes `INTERNAL_API = "http://internal-api:8000/api/info"`; does not accept a user-controlled destination. Uses `urllib.request` without scheme/redirect controls. |
| SSRF Protected Mode (`/api/ssrf-test`) | **Simulated Only (Critical Gap)** | Literally executes `if mode == "protected": return blocked`. No URL parsing, allowlisting, DNS resolution, IP classification, DNS rebinding defense, or redirect validation. |
| LFI Lab (Vulnerable & Protected) | **Missing** | No endpoints, no harmless sample files, no traversal protections, no UI. |
| Network Topology Visualization | **UI Placeholder Only** | Sidebar link `#topology` scrolls to a static card with no backend data or visual map. |
| Firewall Management & Testing | **Partial (Scripts Only)** | Hardcoded IPs (`172.23.0.3`/`172.23.0.2`) break if Docker assigns different IPs; no backend API or UI; no port `8002` allow verification. |
| IDS (Intrusion Detection System) | **Missing** | Only an in-memory 50-item event list (`events`) with no detection rules, severity levels, or alert dashboard. |
| IPS (Intrusion Prevention System) | **Missing** | Not implemented. |
| Network Traffic Monitoring | **UI Placeholder Only** | `#logs` displays raw SSRF test events only; no protocol/port/connection monitoring or PCAP capture tooling. |
| Public Homepage & Dashboard Redesign | **Incomplete** | Single `index.html` with static `--` cards, no landing page, no dedicated views for labs, comparison, or documentation. |
| Automated Test Suite | **Missing** | No `tests/` directory, no `pytest` or test runner. |
| Documentation | **Missing** | No `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `TEST_RESULTS.md`, `FINAL_REPORT.md`, or topic guides. |
| `start.sh` | **Missing** | No startup/verification helper script. |

---

## 3. Security Weaknesses Identified in Baseline Code

1. **Simulated SSRF Protection (`app/app.py:41-51`)**: Returns a hardcoded `blocked` JSON message instead of executing real server-side validation. Does not protect against SSRF.
2. **Stored/Reflected XSS Risk in UI (`app/templates/index.html:210-239`)**: Uses `innerHTML` directly with server-returned `data.message`, `log.mode`, `log.result`, and `log.details` without HTML escaping.
3. **JSON Error Handling (`app/templates/index.html:214`)**: `JSON.parse(data.response)` crashes if the remote endpoint returns non-JSON (e.g., HTML or plain text).
4. **Error Information Leakage (`app/app.py:76`)**: Logs raw exception strings directly without structured sanitization.
5. **Hardcoded Firewall IPs (`network/firewall/apply.sh:4-5`)**: Uses static `172.23.0.3` and `172.23.0.2`, risking silent mismatch if Docker recreates the `backend` network.
6. **Missing Request Validation & Rate/Duplicate Guard**: No input validation for URLs/filenames, no UI button disabling while requests are in flight.
7. **Unbound `debug`/Server Hardening**: Uses Flask dev server without explicit security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, basic CSP).

---

## 4. Prioritized Implementation Checklist

1. **[P1]** Build harmless sandboxed LFI sample files under `app/lab_files/` (`public/` and `restricted/`).
2. **[P1]** Implement real `app/security/ssrf.py` (isolated vulnerable mode + hardened protected mode with allowlist, DNS resolution, private/loopback/link-local/reserved blocking, pinned-IP DNS rebinding defense, manual redirect revalidation, timeouts, safe errors).
3. **[P1]** Implement `app/security/lfi.py` (sandboxed vulnerable mode + strict protected mode with fixed base dir, `realpath` canonicalization, allowlist, multi-pass URL decoding traversal blocking).
4. **[P1]** Implement `app/security/events.py` (structured thread-safe event logging + metrics).
5. **[P2]** Implement `app/security/ids_ips.py` (real behavioral/signature IDS engine + clearly labeled controlled IPS enforcement engine).
6. **[P2]** Implement `app/security/network.py` (live socket probing, optional Docker socket inspection with clean fallback, controlled firewall rule simulation/status inspection — zero arbitrary shell execution, traffic monitoring metadata).
7. **[P2]** Update `internal-services/internal-api/server.py` to also listen on ports `8001` (restricted demo service) and `8002` (allowed demo service) inside the container, preserving port `8000` endpoints untouched.
8. **[P2]** Update `network/firewall/*.sh` to dynamically discover current container IPs (while supporting historical defaults) and add `verify.sh`, `network/monitoring/capture.sh`, and `start.sh`.
9. **[P3]** Refactor `app/app.py` to preserve `/`, `/api/ssrf-test`, `/api/logs`, `/api/status` while exposing complete REST APIs for SSRF, LFI, Topology, Firewall, IDS, IPS, Monitoring, Tests, and Docs.
10. **[P4]** Redesign UI: dedicated Landing Page (`home.html`) + complete SaaS-style Dashboard (`dashboard.html`) with NETSHIELD palette (`#101B35`, `#15223C`, `#E879A8`, `#A3C98B`, `#F4F6FC`, `#A8B3C9`), interactive SVG network topology, all lab views, zero XSS (`textContent`/escaping).
11. **[P5]** Build comprehensive automated test suite under `tests/` with `PASS` / `FAIL` / `SKIP` runner (`tests/run_all.py`).
12. **[P6]** Write complete university-grade documentation (`README.md`, `ARCHITECTURE.md`, `NETWORK_SECURITY.md`, `SSRF_DOCUMENTATION.md`, `LFI_DOCUMENTATION.md`, `FIREWALL_DOCUMENTATION.md`, `IDS_IPS_DOCUMENTATION.md`, `TEST_RESULTS.md`, `FINAL_REPORT.md`).

---

## 5. Host Environment Note

During inspection on the current Windows host (`2026-12-25`), the following runtime dependencies were **not installed**: Docker, WSL, and a working Python binary. Therefore, Linux-specific commands (`docker compose`, `iptables DOCKER-USER`, `tcpdump`) and live Python execution must be run in a Linux/Docker host environment. All code, scripts, and tests are designed to execute cleanly there, and no unexecuted test will be reported as `PASS`.
