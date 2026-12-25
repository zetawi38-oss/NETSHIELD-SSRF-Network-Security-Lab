# NETSHIELD – Interactive SSRF & LFI Network Security Lab

**Subtitle:** Interactive Network Security & Web Vulnerability Lab  
**Tagline:** *Understand. Simulate. Defend.*

NETSHIELD is an educational cybersecurity laboratory built with Python, Flask, Docker, and Linux `iptables`. It demonstrates Server-Side Request Forgery (SSRF), Local File Inclusion (LFI), Docker network segmentation, firewall filtering (`DOCKER-USER`), signature/behavioral Intrusion Detection (IDS), controlled application-layer Intrusion Prevention (IPS), and connection monitoring—all inside an isolated environment.

---

## Project Objectives

1. Demonstrate how unvalidated server-side requests (SSRF) expose internal network services.
2. Demonstrate how missing path validation (LFI) exposes unauthorized files using harmless sandboxed samples.
3. Implement real, multi-layer application security controls (not simulated "blocked" responses).
4. Enforce network segmentation and host firewall rules (`8001 BLOCKED` / `8002 ALLOWED`).
5. Contrast alert-only IDS detection against active controlled IPS prevention.
6. Provide clear, honest test reporting that separates live execution from simulations and unexecuted checks.

---

## Key Features

- **Public Landing Page (`/`)**: NETSHIELD brand identity, interactive SVG architecture preview, six lab cards, vulnerable-vs-protected comparison table, technologies, and footer.
- **Security Center Dashboard (`/dashboard`)**: Live metrics, SSRF Lab, LFI Lab, Network Topology, Firewall Lab, IDS Alerts, IPS Engine, Traffic Monitoring, Test Results viewer, and Documentation Library.
- **Real SSRF Protection (`app/security/ssrf.py`)**: Scheme allowlist (`http/https`), credential rejection, port allowlist (`80/443`), hostname allowlist, DNS resolution check, RFC1918/loopback/link-local/CGNAT/metadata (`169.254.169.254`) blocking, IPv4-mapped IPv6 unwrapping, pinned-IP socket connections (DNS rebinding defense), manual redirect revalidation, timeouts, and safe error handling.
- **Sandboxed LFI Lab (`app/security/lfi.py`)**: Harmless sample files under `app/lab_files/public/` and `app/lab_files/restricted/`. Protected mode enforces multi-pass URL decoding, traversal/null-byte blocking, strict filename allowlisting, symlink rejection, and canonical `realpath` checks.
- **Network Topology & Controlled Firewall Lab (`app/security/network.py`)**: Optional read-only Docker socket inspection, live TCP probes limited to ports `8000`, `8001`, and `8002` (no arbitrary shell or `iptables` execution via web UI).
- **IDS & Controlled IPS (`app/security/ids_ips.py`)**: Real signature/behavioral IDS alerting (`NS-IDS-101` through `NS-IDS-502`) plus a clearly labeled application-layer IPS policy engine and 5-step demo.
- **Automated Test Suite (`tests/`)**: `unittest` + `run_all.py` producing structured `PASS` / `FAIL` / `SKIP` reports consumed directly by `/dashboard?section=tests`.

---

## Architecture Summary

| Container | Role | Networks | Ports |
|---|---|---|---|
| `netshield-app` | Flask web UI, APIs, SSRF/LFI labs, IDS/IPS | `frontend`, `backend` | `5001:5000` (host) |
| `netshield-internal-api` | Isolated internal API & firewall test services | `backend` (`internal: true`) | `8000`, `8001`, `8002` (internal only) |

See [ARCHITECTURE.md](ARCHITECTURE.md) and [NETWORK_SECURITY.md](NETWORK_SECURITY.md) for topology details.

---

## Technologies Used

- Python `3.12`
- Flask `3.1.1`
- Requests `2.32.4`
- Docker & Docker Compose
- Linux `iptables` (`DOCKER-USER` chain)
- `tcpdump` (PCAP capture helper script for Linux hosts)
- `unittest` / `pytest` `8.3.5`
- Vanilla HTML5, CSS3, and CSP-safe JavaScript (zero inline scripts)

---

## Installation & Quick Start (Linux / Docker Host)

```bash
git clone https://github.com/zetawi38-oss/NETSHIELD-SSRF-Network-Security-Lab.git
cd NETSHIELD-SSRF-Network-Security-Lab
bash start.sh
```

Or manually:

```bash
docker compose up -d --build
```

Open your browser to:

- Landing Page: `http://localhost:5001/`
- Interactive Dashboard: `http://localhost:5001/dashboard`

### Optional: Live Docker Topology Discovery

To let `netshield-app` read live container IPs and networks directly from Docker (read-only), uncomment the `/var/run/docker.sock:/var/run/docker.sock:ro` volume block in `docker-compose.yml` on a trusted local lab host. Without it, NETSHIELD safely falls back to live DNS/TCP probes plus Compose metadata.

---

## Firewall Experiment (`DOCKER-USER`)

```bash
sudo bash network/firewall/apply.sh    # Blocks netshield-app -> internal-api:8001
sudo bash network/firewall/status.sh   # Shows DOCKER-USER rules & live container IPs
bash network/firewall/verify.sh        # Verifies 8000/8001/8002 TCP connectivity
sudo bash network/firewall/remove.sh   # Removes only NETSHIELD-managed rules
```

## Packet Capture (Optional Linux Host)

```bash
sudo bash network/monitoring/capture.sh 30 netshield_lab_capture.pcap
```

---

## Running the Automated Test Suite

Inside Docker:

```bash
docker exec netshield-app python tests/run_all.py
```

Or locally with Python 3.12+:

```bash
pip install -r requirements.txt
python tests/run_all.py
```

Results are written to `tests/last_run.json` and automatically displayed in **Dashboard → Test Results**.

---

## API Reference

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Public landing page |
| `GET` | `/dashboard` | Internal security dashboard (`?section=...`) |
| `GET` | `/api/status` | Application & internal API health (backward compatible) |
| `GET` | `/api/overview` | Unified dashboard KPIs, port status, recent events |
| `GET` | `/api/logs` | Centralized event log (`?category=&limit=`) |
| `GET` | `/api/ssrf-config` | SSRF presets and default allowlist |
| `POST` | `/api/ssrf-test` | Execute SSRF test (`mode`: `vulnerable` \| `protected`, `url`, `policy`, `allowed_hosts`) |
| `GET` | `/api/lfi-files` | Authorized sample filenames and LFI test presets |
| `POST` | `/api/lfi-test` | Execute sandboxed LFI test (`mode`: `vulnerable` \| `protected`, `file`) |
| `GET` | `/api/network/topology` | Network topology (live Docker API or DNS/TCP probe fallback) |
| `GET` | `/api/firewall/overview` | Documented `DOCKER-USER` rules, scripts, recent logs |
| `POST` | `/api/firewall/test` | Controlled TCP probe (`port`: `8000` \| `8001` \| `8002`) |
| `GET` | `/api/monitoring/traffic` | Connection metadata and PCAP capture command |
| `GET` | `/api/ids-ips/summary` | Rules, IDS alerts, IPS actions, mode |
| `POST` | `/api/ids-ips/inspect` | Inspect custom destination/payload/port with IDS |
| `POST` | `/api/ids-ips/toggle` | Toggle controlled IPS active prevention or per-rule flag |
| `POST` | `/api/ids-ips/demo` | Run 5-step IDS vs IPS demonstration |
| `GET` | `/api/tests/results` | Read actual `tests/last_run.json` report |
| `GET` | `/api/docs` / `/api/docs/<id>` | Allowlisted markdown documentation reader |

---

## Documentation Index

- [PROJECT_AUDIT.md](PROJECT_AUDIT.md)
- [ARCHITECTURE.md](ARCHITECTURE.md)
- [NETWORK_SECURITY.md](NETWORK_SECURITY.md)
- [SSRF_DOCUMENTATION.md](SSRF_DOCUMENTATION.md)
- [LFI_DOCUMENTATION.md](LFI_DOCUMENTATION.md)
- [FIREWALL_DOCUMENTATION.md](FIREWALL_DOCUMENTATION.md)
- [IDS_IPS_DOCUMENTATION.md](IDS_IPS_DOCUMENTATION.md)
- [TEST_RESULTS.md](TEST_RESULTS.md)
- [FINAL_REPORT.md](FINAL_REPORT.md)
