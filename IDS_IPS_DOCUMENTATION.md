# IDS & IPS Documentation – NETSHIELD

## 1. IDS vs. IPS: Key Distinction

| Feature | IDS (Intrusion Detection System) | IPS (Intrusion Prevention System) |
|---|---|---|
| Role | Passive monitoring & alerting | Active policy enforcement & blocking |
| Drops Traffic? | **No** (detect-and-alert only) | **Yes** (when active mode & rule enabled) |
| NETSHIELD Implementation | Lightweight signature & behavioral engine analyzing real app requests | Controlled **application-layer IPS policy engine** (not inline kernel Suricata) |
| Network-Layer Companion | Optional `tcpdump` PCAP script (`network/monitoring/capture.sh`) | `iptables DOCKER-USER` firewall rules on Linux host |

> **Transparency Note:** NETSHIELD explicitly labels its IPS engine as **controlled application-layer enforcement** inside Flask rather than claiming inline Suricata/NFQUEUE packet dropping.

## 2. Documented IDS Detection Rules (`app/security/ids_ips.py`)

| Rule ID | Name | Severity | Category | Trigger Summary |
|---|---|---|---|---|
| `NS-IDS-101` | SSRF Internal Host Probe | `high` | `ssrf` | Targets `internal-api`, `localhost`, `127.0.0.1`, RFC1918 IPs, `169.254.169.254`, `::1` |
| `NS-IDS-102` | Disallowed URL Scheme Attempt | `high` | `ssrf` | `file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`, etc. |
| `NS-IDS-201` | LFI Path Traversal Pattern | `high` | `lfi` | `../`, `..\`, `/etc/passwd`, `restricted/`, `%2e%2e`, `%252e` |
| `NS-IDS-202` | Null Byte Injection Attempt | `warning` | `lfi` | Raw `\x00` or `%00` |
| `NS-IDS-301` | Restricted Internal Port Probe | `high` | `firewall` | Probes targeting port `:8001` |
| `NS-IDS-401` | Suspicious Scanner User-Agent | `warning` | `recon` | `sqlmap`, `nikto`, `nmap`, `masscan`, `gobuster`, `dirbuster`, `hydra` |
| `NS-IDS-501` | Repeated Connection Attempts | `warning` | `behavior` | ≥ 5 requests from same source IP within 15 seconds |
| `NS-IDS-502` | Port Scanning Pattern | `high` | `recon` | ≥ 3 distinct ports probed from same source IP within 15 seconds |

## 3. Five-Step IPS Demonstration Flow

Triggered via `POST /api/ids-ips/demo` or **Dashboard → IPS Prevention → Run 5-Step IDS vs. IPS Demonstration**:

1. **Permitted Test Connection:** Sends benign `https://example.com/status` → IDS `CLEAN`, IPS `ALLOWED`.
2. **Suspicious Test Connection:** Evaluates `http://internal-api:8001/restricted` with traversal payload `../restricted/demo_secrets.txt`.
3. **IDS Detection (Alert Only):** Logs matched alerts without dropping the request.
4. **Controlled IPS Action:** Blocks (`PREVENTED`) when Active Prevention mode is enabled; allows (`ALLOWED`) when switched to Detect-Only mode.
5. **Security Audit Logged:** Persists both IDS alerts and IPS actions into the centralized event store.

## 4. Optional Suricata Upgrade Path (Linux / Docker Host)

To deploy full inline/network Suricata alongside NETSHIELD on a Linux host, attach Suricata in `AF_PACKET` mode to the Docker `backend` bridge interface (`br-<network-id>`) and forward `eve.json` alerts. Because Suricata requires Linux host capabilities (`NET_ADMIN`, `NET_RAW`), it is documented as an optional extension rather than falsely claimed as running in the base two-container Compose file.
