# SSRF Lab Documentation – NETSHIELD

## 1. What is SSRF?

**Server-Side Request Forgery (SSRF)** occurs when an application fetches a remote resource using a user-controlled URL without validating the destination. Because the server executes the request from inside its own network position, attackers can reach internal APIs, loopback services, or cloud metadata endpoints (`169.254.169.254`) that are unreachable from the internet.

## 2. Historical Context (Legacy vs. Current Lab)

- **Original exercise (`cyber1x2.1.00/pro_02`):** Python 2.7 Flask on port `5000` using `requests.get()` and demonstrating `file:///` local reads.
- **Baseline Docker version (`966a061`):** Added `netshield-internal-api` on port `8000`, but `protected` mode was a hardcoded simulated response (`if mode == "protected": return blocked`).
- **Completed NETSHIELD implementation (`app/security/ssrf.py`):** Replaces the simulation with genuine multi-layer server-side validation while preserving `POST /api/ssrf-test` backward compatibility.

## 3. Vulnerable Mode (`execute_ssrf_vulnerable`)

- Accepts a user-supplied `url` (defaults to `http://internal-api:8000/api/info`).
- Executes an actual server-side `requests.get(..., timeout=(3, 3), allow_redirects=True)` with **no allowlist** and **no private IP filtering**.
- Returns the actual HTTP status code, elapsed time, final URL, and response body (capped at `16 KB`).
- **Host Safety Exception:** `file://` URLs are refused with an educational explanation directing learners to the sandboxed LFI Lab so host OS files are never exposed.

## 4. Protected Mode (`execute_ssrf_protected`)

Protected mode enforces **9 real security layers**:

1. **Length & Syntax Check:** Rejects empty URLs, URLs > 2048 chars, control characters, and backslashes (`\`).
2. **Scheme Allowlist:** Permits strictly `http` and `https`; blocks `file://`, `gopher://`, `dict://`, `ftp://`, etc.
3. **Credential Rejection:** Rejects embedded credentials (`user:pass@host`) commonly used in parser-confusion SSRF bypasses.
4. **Port Allowlist:** Permits only `80` and `443`.
5. **Loopback Hostname Block:** Immediately blocks `localhost`, `*.localhost`, `ip6-localhost`, `ip6-loopback`.
6. **Strict Hostname Allowlist:** Default policy (`allowlist`) verifies the normalized hostname against authorized hosts (e.g., `example.com`). Optional `block_internal_only` policy tests IP/DNS blocking without restricting public hosts.
7. **DNS Resolution & IP Classification:** Resolves **all** A/AAAA records via `socket.getaddrinfo`, unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and blocks:
   - Loopback (`127.0.0.0/8`, `::1`)
   - Private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`)
   - Link-local (`169.254.0.0/16`, `fe80::/10`)
   - Cloud Metadata (`169.254.169.254`)
   - CGNAT (`100.64.0.0/10`)
   - Multicast, reserved, and unspecified (`0.0.0.0`, `::`)
8. **DNS Rebinding Protection (Pinned IP):** Opens the TCP/TLS connection directly to the validated IP using `http.client.HTTPConnection` / `_PinnedHTTPSConnection` while preserving the `Host` header and TLS SNI certificate verification. DNS is resolved **once**, eliminating the TOCTOU gap.
9. **Redirect Revalidation & Limits:** Never auto-follows redirects; on `301/302/303/307/308`, resolves `Location` and re-runs the full validator up to `MAX_REDIRECTS = 3`. Applies strict 3-second timeouts and sanitized error responses.

## 5. Sample API Requests

```bash
# Vulnerable access to internal API (Docker environment)
curl -X POST http://localhost:5001/api/ssrf-test \
  -H "Content-Type: application/json" \
  -d '{"mode":"vulnerable","url":"http://internal-api:8000/api/info"}'

# Protected rejection of the same internal API
curl -X POST http://localhost:5001/api/ssrf-test \
  -H "Content-Type: application/json" \
  -d '{"mode":"protected","url":"http://internal-api:8000/api/info"}'
```

## 6. Why String Matching Alone Fails

Simple checks like `"localhost" in url` or `url.startswith("http://172.")` are trivially bypassed with:
- Decimal/hex/octal IPs (`http://2130706433/`, `http://0x7f000001/`)
- IPv4-mapped IPv6 (`http://[::ffff:127.0.0.1]/`)
- DNS records pointing to private IPs
- HTTP `302` redirects from a public host to `169.254.169.254`
- DNS rebinding (TTL=0 switching between public and private IPs between check and fetch)

NETSHIELD's protected engine addresses all of these classes by validating **parsed structure**, **resolved IPs**, **every redirect hop**, and **pinning the connected IP**.
