# FINAL REPORT – NETSHIELD: Interactive SSRF & LFI Network Security Lab

## 1. Introduction
NETSHIELD is an interactive cybersecurity laboratory designed for university-level education and demonstration. It unifies two critical web application vulnerabilities—**Server-Side Request Forgery (SSRF)** and **Local File Inclusion (LFI)**—with practical network-layer defenses including Docker segmentation, `iptables` firewall filtering, signature/behavioral Intrusion Detection (IDS), controlled Intrusion Prevention (IPS), and traffic monitoring.

## 2. Problem Statement
Educational vulnerability exercises often suffer from three limitations: (1) protected modes implemented as fake hardcoded messages rather than real controls, (2) flat network setups that omit firewall and segmentation layers, and (3) unsafe demonstrations that expose host operating system files or arbitrary shell commands. NETSHIELD addresses all three by pairing real defensive engineering with strict lab sandboxing.

## 3. Project Objectives
- Preserve and extend the existing NETSHIELD Docker architecture (`netshield-app` and `netshield-internal-api`).
- Replace simulated SSRF protection with verifiable, multi-layer server-side validation.
- Build a safe, sandboxed LFI lab covering authorized reads, traversal, encoding bypasses, and canonical protections.
- Revalidate and document Docker network isolation and `DOCKER-USER` port filtering (`8001 BLOCKED` / `8002 ALLOWED`).
- Add transparent IDS alerting, controlled application-layer IPS enforcement, and connection monitoring.
- Redesign the interface with a dedicated public landing page and modern security dashboard.
- Provide automated tests and honest, evidence-based documentation.

## 4. Background and Technical Concepts
- **SSRF (OWASP A10):** Abuse of server-side HTTP clients to reach internal services, loopback interfaces, or metadata endpoints (`169.254.169.254`), including bypasses via alternate IP encodings, redirects, and DNS rebinding.
- **LFI / Path Traversal:** Exposure of non-public files via `../`, URL encoding, double encoding, null bytes, or symlink escapes.
- **Network Segmentation:** Isolating internal microservices inside a Docker bridge with `internal: true` and no published host ports.
- **Host Firewall (`DOCKER-USER`):** Kernel-level packet filtering evaluated before Docker's generated forwarding rules.
- **IDS vs. IPS:** Passive detection and alerting (IDS) compared with active policy-based blocking (IPS).

## 5. System Architecture
The system deploys two containers across two bridge networks (`frontend` and `backend`). `netshield-app` exposes port `5001:5000` on the host and connects to both networks; `netshield-internal-api` connects solely to `backend` (`internal: true`) and listens on ports `8000` (API), `8001` (restricted demo service), and `8002` (permitted demo service). Complete diagrams and file layouts appear in [ARCHITECTURE.md](ARCHITECTURE.md).

## 6. Implementation Details
- **SSRF Engine (`app/security/ssrf.py`):** Implements scheme allowlisting, credential rejection, port allowlisting (`80/443`), hostname allowlisting, full DNS record validation, IP classification (including IPv4-mapped IPv6 and CGNAT), pinned-IP connections (`_PinnedHTTPSConnection`) for DNS rebinding defense, manual redirect revalidation, timeouts, and sanitized errors.
- **LFI Engine (`app/security/lfi.py`):** Operates strictly inside `app/lab_files/` with harmless `public/` and `restricted/` sample files. Protected mode applies 3-pass URL decoding, null-byte and separator rejection, strict allowlisting, symlink blocking, and `os.path.realpath` boundary checks.
- **IDS/IPS Engine (`app/security/ids_ips.py`):** Evaluates 6 signature rules (`NS-IDS-101` to `NS-IDS-401`) and 2 behavioral rules (`NS-IDS-501`, `NS-IDS-502`). Explicitly distinguishes detect-only IDS from controlled application-layer IPS enforcement.
- **Network & Firewall (`app/security/network.py`):** Supports optional read-only Docker Engine UNIX socket discovery with safe fallback to live DNS/TCP probes. Restricts web probes strictly to ports `8000`, `8001`, and `8002`.
- **UI/UX (`home.html`, `dashboard.html`, `netshield.css`, `home.js`, `dashboard.js`):** Implements the NETSHIELD dark design system (`#101B35`, `#15223C`, `#E879A8`, `#A3C98B`, `#F4F6FC`, `#A8B3C9`), responsive layout, interactive SVG topology, live telemetry, and strict CSP (`script-src 'self'`) with zero inline scripts and XSS-safe DOM rendering.

## 7. SSRF Experiments
Demonstrates unvalidated access to `http://internal-api:8000/api/info` in Vulnerable Mode versus genuine policy rejection in Protected Mode across private IPs, loopback hostnames, cloud metadata IPs, disallowed schemes, embedded credentials, DNS rebinding mocks, and malicious `302` redirects. See [SSRF_DOCUMENTATION.md](SSRF_DOCUMENTATION.md).

## 8. LFI Experiments
Demonstrates safe unauthorized access to `app/lab_files/restricted/demo_secrets.txt` via `../` and encoded traversal in Vulnerable Mode, contrasted with `403 BLOCKED` in Protected Mode. Host OS paths (`/etc/passwd`) are contained by the lab sandbox in both modes. See [LFI_DOCUMENTATION.md](LFI_DOCUMENTATION.md).

## 9. Network Firewall Implementation
Upgrades `network/firewall/apply.sh`, `remove.sh`, and `status.sh` to discover live container IPs dynamically (avoiding brittle hardcoded addresses), tag rules safely with comments so unrelated host rules are untouched, and adds `verify.sh` to test ports `8000`, `8001`, and `8002`. See [FIREWALL_DOCUMENTATION.md](FIREWALL_DOCUMENTATION.md).

## 10. Vulnerable vs. Protected Comparison
Summarized directly on the public landing page and detailed across [SSRF_DOCUMENTATION.md](SSRF_DOCUMENTATION.md), [LFI_DOCUMENTATION.md](LFI_DOCUMENTATION.md), and [IDS_IPS_DOCUMENTATION.md](IDS_IPS_DOCUMENTATION.md).

## 11. Testing and Validation
A 43-test automated `unittest` suite (`tests/`) with a structured runner (`tests/run_all.py`) covers SSRF, LFI, IDS/IPS, network/firewall controls, API validation, and security headers. Executed live inside `netshield-app` on Ubuntu VirtualBox (`Docker 29.1.3`, `Docker Compose 2.40.3`, `2026-12-25`), the suite achieved **`Total: 43 | PASS: 43 | FAIL: 0 | SKIP: 0`** in `0.400s`. Live firewall verification via `sudo bash network/firewall/verify.sh` confirmed dynamic IPs (`172.25.0.3 -> 172.25.0.2`) with **`8000 ALLOWED`, `8001 BLOCKED (errno=11)`, and `8002 ALLOWED`**. Full outputs are recorded in [TEST_RESULTS.md](TEST_RESULTS.md).

## 12. Challenges and Solutions
- **Baseline simulated SSRF protection:** Replaced hardcoded JSON response with genuine parsed-URL, DNS, pinned-IP, and redirect validation.
- **Hardcoded Docker IPs in firewall scripts:** Added dynamic `docker inspect` IP discovery with environment-variable overrides.
- **XSS risk in baseline `index.html`:** Eliminated untrusted `innerHTML` interpolation and enforced `Content-Security-Policy: script-src 'self'`.
- **Safe LFI demonstration:** Created harmless `app/lab_files/` samples and enforced mandatory sandbox containment even in Vulnerable Mode.
- **Runtime constraints on Windows host:** Documented environment limitations transparently without fabricating test passes.

## 13. Results and Discussion
All application modules, security engines, auxiliary port listeners (`8001`/`8002`), dynamic firewall scripts, PCAP helper script, public landing page, full dashboard, automated test suite, and complete documentation set are implemented and ready for Docker deployment and live presentation.

## 14. Limitations
- Live Docker Compose builds, `iptables DOCKER-USER` verification, and `tests/run_all.py` execution require a Linux/Docker host (not present on the authoring Windows machine).
- IPS enforcement is application-layer policy control rather than inline Suricata/NFQUEUE packet inspection.
- The web traffic monitor displays connection-level metadata; full PCAP inspection requires running `network/monitoring/capture.sh` with `tcpdump` and opening the output in Wireshark.
- Event logs are stored in memory (capped at 200 entries) and reset on container restart.
- Flask's built-in development server is used for classroom simplicity; production deployments should use a WSGI server (e.g., Gunicorn) behind a TLS reverse proxy.

## 15. Conclusion
NETSHIELD evolved from a basic two-container SSRF prototype with simulated protection into a cohesive, honest, and presentation-ready cybersecurity laboratory integrating web vulnerability defense, network segmentation, firewall policy, IDS/IPS concepts, traffic monitoring, automated testing, and university-grade documentation.

## 16. Future Improvements
- Integrate optional Suricata container in `AF_PACKET` mode feeding live `eve.json` alerts into the dashboard.
- Add persistent SQLite/PostgreSQL storage for events and historical test runs.
- Serve the Flask app via Gunicorn with automated HTTPS reverse-proxy setup for shared classroom deployments.
- Add CI pipeline (GitHub Actions) running `python tests/run_all.py` and Docker Compose smoke tests on every push.
- Add interactive user authentication / RBAC for multi-student classroom sessions.
