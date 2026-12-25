# Test Results – NETSHIELD

> **Integrity Statement:** No test result in this file is fabricated. Every entry explicitly distinguishes **historically reported baseline results** from **newly written automated tests that have NOT yet been executed on this Windows host** due to missing Python, Docker, and WSL runtimes.

---

## 1. Historically Reported Baseline Results (Prior to This Upgrade)

These results were provided in the project history for commit `966a061` (not re-executed in this session):

| Test | Endpoint / Rule | Expected | Historically Reported |
|---|---|---|---|
| SSRF Vulnerable Mode | `POST http://localhost:5001/api/ssrf-test` (`vulnerable`) | Reach internal API | `Internal service reached successfully.` (`status: success`) |
| Firewall Port 8001 | `172.23.0.3 -> 172.23.0.2:8001` (`DOCKER-USER DROP`) | BLOCKED | BLOCKED |
| Firewall Port 8002 | `172.23.0.3 -> 172.23.0.2:8002` | ALLOWED | ALLOWED |
| Baseline Protected Mode | `POST http://localhost:5001/api/ssrf-test` (`protected`) | Real SSRF protection | **Simulated only** (hardcoded return in baseline `app.py`) |

---

## 2. Current Environment Status (`2026-12-25`)

Checks executed on the current Windows host:

- `git` — Available (`C:\Program Files\Git\cmd\git.exe`)
- `python` — **Not installed** (only Microsoft Store stub present)
- `docker` — **Not installed**
- `wsl` — **Not installed**
- `iptables` — Linux-only (unavailable natively on Windows)

Therefore, the automated Python test suite and live Docker/`iptables` integration tests are marked **PENDING (NOT EXECUTED)** below.

---

## 3. Automated Test Suite (Ready to Execute)

Run on a Python 3.12+ / Docker Linux host:

```bash
# Build & start Docker lab
docker compose up -d --build

# Run full Python automated test suite (writes tests/last_run.json)
docker exec netshield-app python tests/run_all.py

# Apply & verify iptables DOCKER-USER firewall rules
sudo bash network/firewall/apply.sh
sudo bash network/firewall/status.sh
bash network/firewall/verify.sh
```

| Test Suite | File | Test Cases | Status |
|---|---|---|---|
| SSRF Unit & Policy | `tests/test_ssrf.py` | 15 tests (loopback, IPv4-mapped IPv6, RFC1918, metadata, CGNAT, public IP, internal API, scheme, localhost, credentials, private DNS, DNS rebinding pinned IP, redirect revalidation, timeout, `file://` refusal) | **PENDING** |
| LFI Sandbox & Policy | `tests/test_lfi.py` | 9 tests (authorized read, vulnerable restricted read, `../`, single-encoded, double-encoded, null byte, unlisted filename, host OS `/etc/passwd`, missing file) | **PENDING** |
| IDS & Controlled IPS | `tests/test_ids_ips.py` | 5 tests (SSRF+8001 alert, LFI+null byte alert, IDS-only non-blocking, behavioral port-scan detection, 5-step IPS demo) | **PENDING** |
| Network & Firewall | `tests/test_network_firewall.py` | 5 tests (reject port 22, 8001/8002 rules present, topology structure, live 8000 reachability, live 8002 allow) | **PENDING** |
| API & Dashboard | `tests/test_api_dashboard.py` | 9 tests (homepage & CSP/security headers, dashboard render, status/overview, invalid mode 400, SSRF protected block, LFI 403/200, firewall 400, docs allowlist) | **PENDING** |

---

## 4. Manual Verification & Screenshot Checklist (For Presentation)

Once running on Linux/Docker (`http://localhost:5001`), capture screenshots for:

1. Public landing page (`/`) showing **"Understand. Simulate. Defend."** and architecture preview.
2. Dashboard Overview (`/dashboard`) with live KPIs and internal port snapshot.
3. SSRF Vulnerable result reaching `http://internal-api:8000/api/info`.
4. SSRF Protected result blocking `http://internal-api:8000/api/info` and `http://169.254.169.254/`.
5. LFI Vulnerable result exposing `../restricted/demo_secrets.txt` inside the lab sandbox.
6. LFI Protected result returning `403 BLOCKED` for `../` and `%252e%252e%252f`.
7. Firewall terminal output of `sudo bash network/firewall/status.sh` and `bash network/firewall/verify.sh` (`8001 BLOCKED`, `8002 ALLOWED`).
8. IDS Alerts & IPS 5-Step Demo showing alert-only vs active prevention.
9. Dashboard **Test Results** tab displaying actual `PASS` / `FAIL` counts after `python tests/run_all.py`.
