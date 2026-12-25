# Network Security – NETSHIELD

This document covers the network-layer security mechanisms integrated into NETSHIELD: segmentation, firewall filtering, intrusion detection, controlled intrusion prevention, and traffic monitoring.

## 1. Network Segmentation

NETSHIELD isolates internal infrastructure across two Docker bridge networks defined in `docker-compose.yml`:

- **`frontend`**: Connects `netshield-app` to the published host port `5001:5000`.
- **`backend` (`internal: true`)**: Connects `netshield-app` and `netshield-internal-api`. No ports from `netshield-internal-api` are published to the host machine, and external internet egress from `backend` is disabled.

Because `netshield-app` is dual-homed (attached to both networks), a server-side vulnerability such as SSRF inside `netshield-app` can pivot into `backend`—illustrating why network segmentation **must** be reinforced with both host firewall rules and application-level validation.

## 2. Topology Discovery & Honesty Guarantee

In `app/security/network.py`, NETSHIELD gathers topology data in two tiers:

1. **Live Docker Engine API** (when `/var/run/docker.sock` is mounted read-only): Queries `GET /containers/json?all=1` and `GET /networks` over the UNIX socket to display actual container IDs, states, bridge names, subnets, gateways, and container IPs.
2. **Safe Fallback Mode** (default Compose config without mounting the Docker socket): Uses DNS resolution (`socket.gethostbyname("internal-api")`) and live TCP connect probes to ports `8000`, `8001`, and `8002`, combined with clearly labeled Compose metadata.

The dashboard always prints its exact `data_source` badge so live data is never confused with illustrative diagrams.

## 3. Firewall Filtering (`DOCKER-USER`)

Docker routes container-to-container forwarded traffic through the `DOCKER-USER` chain before its auto-generated rules. See [FIREWALL_DOCUMENTATION.md](FIREWALL_DOCUMENTATION.md) for rule ordering, scripts, and safe verification procedures.

## 4. Intrusion Detection & Prevention (IDS / IPS)

See [IDS_IPS_DOCUMENTATION.md](IDS_IPS_DOCUMENTATION.md) for rule signatures, behavioral detection thresholds, and the operational distinction between alert-only IDS and active IPS.

## 5. Traffic Monitoring & PCAP Capture

- **Live Web View (`/dashboard?section=monitoring`)**: Records application-level and TCP-probe connection metadata (`time`, `protocol`, `source`, `destination`, `port`, `state`, `suspicious`, `note`). It explicitly notes that full packet payload inspection is **not** performed inside the browser.
- **Full Packet Capture (`network/monitoring/capture.sh`)**: On a Linux/Docker host with `tcpdump`, captures the actual Docker bridge (`br-<network-id>`) into a Wireshark-compatible `.pcap` file:

```bash
sudo bash network/monitoring/capture.sh 30 netshield_lab_capture.pcap
tcpdump -r netshield_lab_capture.pcap -nn
```

## 6. Defense-in-Depth Matrix

| Layer | Control | Threat Mitigated |
|---|---|---|
| Browser / HTTP | CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, safe DOM API | XSS, clickjacking, MIME sniffing |
| Application (SSRF) | Allowlist, DNS check, IP classification, pinned IP, redirect revalidation | SSRF pivot, DNS rebinding, metadata theft |
| Application (LFI) | Multi-pass URL decode, filename allowlist, `realpath` base dir | Directory traversal, null-byte bypass |
| Application (IPS) | Controlled policy toggle blocking matched IDS signatures | Repeated suspicious requests |
| Monitoring (IDS) | Signature & behavioral alerting (`NS-IDS-*`) | Unnoticed probing & port scanning |
| Container Network | `internal: true` backend bridge, zero published API ports | Direct external exposure |
| Host Firewall | `iptables DOCKER-USER` dropping TCP `8001` | Unauthorized east-west port access |
