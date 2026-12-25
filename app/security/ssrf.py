"""SSRF lab engine with isolated vulnerable mode and hardened protected mode.

Protected mode enforces:
1. Strict URL parsing and scheme allowlisting (http/https only).
2. Rejection of embedded credentials, control characters, and backslashes.
3. Explicit hostname allowlist verification (configurable).
4. DNS resolution validation via socket.getaddrinfo (checks IPv4, IPv6, and IPv4-mapped IPv6).
5. Blocking of loopback, private, link-local, multicast, reserved, unspecified,
   CGNAT (100.64.0.0/10), and cloud metadata (169.254.169.254) IP ranges.
6. DNS rebinding defense via pinned-IP HTTP/HTTPS connection with proper Host header
   and TLS SNI / certificate verification.
7. Manual redirect handling that revalidates every redirect destination.
8. Strict timeouts and response-size limits.
9. Sanitized error messages that never expose internal stack traces.
"""

from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import requests

INTERNAL_API_DEFAULT = os.environ.get(
    "NETSHIELD_INTERNAL_API",
    "http://internal-api:8000/api/info",
)

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
DEFAULT_ALLOWED_HOSTS = frozenset({"example.com", "www.example.com"})
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
CLOUD_METADATA_IP = ipaddress.ip_address("169.254.169.254")

MAX_REDIRECTS = 3
CONNECT_TIMEOUT_SECONDS = 3
READ_TIMEOUT_SECONDS = 3
MAX_RESPONSE_BYTES = 16384


@dataclass
class SSRFValidationError(Exception):
    """Raised when a URL fails protected SSRF policy checks."""

    reason: str
    code: str = "POLICY_BLOCKED"
    resolved_ips: Tuple[str, ...] = ()

    def __str__(self) -> str:
        return self.reason


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that connects directly to a validated IP while verifying TLS SNI."""

    def __init__(
        self,
        pinned_ip: str,
        server_hostname: str,
        port: int = 443,
        timeout: float = CONNECT_TIMEOUT_SECONDS,
    ) -> None:
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname
        context = ssl.create_default_context()
        super().__init__(host=server_hostname, port=port, timeout=timeout, context=context)

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)


def _normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP string and unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)."""
    ip = ipaddress.ip_address(raw_ip)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_ip_blocked(raw_ip: str) -> Tuple[bool, str]:
    """Return (blocked, reason) for an IP address under SSRF protection policy."""
    try:
        ip = _normalize_ip(raw_ip)
    except ValueError:
        return True, "Invalid IP address representation."

    if ip == CLOUD_METADATA_IP:
        return True, "Cloud metadata endpoint IP (169.254.169.254) is forbidden."
    if ip.is_loopback:
        return True, "Loopback IP destination is forbidden."
    if ip.is_private:
        return True, "Private network IP destination is forbidden."
    if ip.is_link_local:
        return True, "Link-local IP destination is forbidden."
    if ip.is_multicast:
        return True, "Multicast IP destination is forbidden."
    if ip.is_reserved:
        return True, "Reserved IP destination is forbidden."
    if ip.is_unspecified:
        return True, "Unspecified IP destination (0.0.0.0 / ::) is forbidden."
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NETWORK:
        return True, "Carrier-grade NAT IP range (100.64.0.0/10) is forbidden."

    return False, "Public routable IP permitted."


def default_resolver(hostname: str, port: int) -> List[str]:
    """Resolve hostname to unique IP address strings using the system resolver."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: List[str] = []
    seen = set()
    for info in infos:
        addr = info[4][0]
        # Strip IPv6 zone identifier if present
        addr_clean = addr.split("%", 1)[0]
        if addr_clean not in seen:
            seen.add(addr_clean)
            ips.append(addr_clean)
    return ips


def validate_url_for_ssrf(
    url: str,
    *,
    allowed_hosts: Optional[frozenset[str]] = DEFAULT_ALLOWED_HOSTS,
    allowed_ports: frozenset[int] = ALLOWED_PORTS,
    enforce_allowlist: bool = True,
    resolver: Callable[[str, int], List[str]] = default_resolver,
) -> Dict[str, Any]:
    """Validate a destination URL and return pinned connection parameters.

    Raises SSRFValidationError if any check fails.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Destination URL is required.", code="EMPTY_URL")

    candidate = url.strip()
    if len(candidate) > 2048:
        raise SSRFValidationError("Destination URL exceeds maximum allowed length.", code="URL_TOO_LONG")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
        raise SSRFValidationError("Destination URL contains disallowed control characters.", code="CONTROL_CHARS")
    if "\\" in candidate:
        raise SSRFValidationError("Backslashes are not allowed in destination URLs.", code="INVALID_SYNTAX")

    parsed = urlsplit(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFValidationError(
            f"URL scheme '{scheme or 'missing'}' is blocked. Only http and https are permitted.",
            code="DISALLOWED_SCHEME",
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError(
            "Embedded credentials in URLs are not permitted.",
            code="CREDENTIALS_NOT_ALLOWED",
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Destination URL is missing a valid hostname.", code="MISSING_HOST")

    # Determine explicit or default port
    try:
        port = parsed.port
    except ValueError:
        raise SSRFValidationError("Destination URL contains an invalid port.", code="INVALID_PORT")

    if port is None:
        port = 443 if scheme == "https" else 80

    if port not in allowed_ports:
        raise SSRFValidationError(
            f"Port {port} is blocked by policy. Permitted ports: {sorted(allowed_ports)}.",
            code="DISALLOWED_PORT",
        )

    # Block obvious loopback hostnames explicitly before DNS lookup
    if hostname in ("localhost", "ip6-localhost", "ip6-loopback") or hostname.endswith(".localhost"):
        raise SSRFValidationError(
            "Loopback hostname destination is forbidden.",
            code="LOOPBACK_HOST",
        )

    # Enforce strict allowlist when enabled
    if enforce_allowlist:
        allowed = allowed_hosts if allowed_hosts is not None else frozenset()
        if hostname not in allowed:
            # Also check whether it resolves to an internal IP for clearer diagnostics
            raise SSRFValidationError(
                f"Destination host '{hostname}' is not in the authorized allowlist.",
                code="HOST_NOT_ALLOWLISTED",
            )

    # Check literal IP inputs directly
    resolved_ips: List[str] = []
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        try:
            resolved_ips = resolver(hostname, port)
        except socket.gaierror:
            raise SSRFValidationError(
                "Destination hostname could not be resolved safely.",
                code="DNS_RESOLUTION_FAILED",
            )
        except OSError:
            raise SSRFValidationError(
                "Destination DNS lookup failed.",
                code="DNS_LOOKUP_ERROR",
            )

    if not resolved_ips:
        raise SSRFValidationError(
            "Destination hostname resolved to no IP addresses.",
            code="DNS_EMPTY",
        )

    # Every single resolved IP must pass safety checks (prevents multi-A / split-horizon bypasses)
    for ip_str in resolved_ips:
        blocked, reason = is_ip_blocked(ip_str)
        if blocked:
            raise SSRFValidationError(
                f"Blocked resolved IP {ip_str}: {reason}",
                code="FORBIDDEN_IP",
                resolved_ips=tuple(resolved_ips),
            )

    # Construct normalized path + query
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    host_header = hostname
    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        host_header = f"{hostname}:{port}"

    return {
        "url": candidate,
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "path": path,
        "host_header": host_header,
        "pinned_ip": resolved_ips[0],
        "resolved_ips": resolved_ips,
    }


def _execute_pinned_request(
    target: Dict[str, Any],
    timeout: float = READ_TIMEOUT_SECONDS,
) -> Tuple[int, Dict[str, str], str]:
    """Execute one HTTP(S) GET request pinned directly to the validated IP."""
    conn: Optional[http.client.HTTPConnection] = None
    try:
        if target["scheme"] == "https":
            conn = _PinnedHTTPSConnection(
                pinned_ip=target["pinned_ip"],
                server_hostname=target["hostname"],
                port=target["port"],
                timeout=timeout,
            )
        else:
            conn = http.client.HTTPConnection(
                host=target["pinned_ip"],
                port=target["port"],
                timeout=timeout,
            )

        headers = {
            "Host": target["host_header"],
            "User-Agent": "NETSHIELD-Lab-Protected/2.0",
            "Accept": "*/*",
            "Connection": "close",
        }
        conn.request("GET", target["path"], headers=headers)
        resp = conn.getresponse()
        raw_body = resp.read(MAX_RESPONSE_BYTES + 1)
        body = raw_body[:MAX_RESPONSE_BYTES].decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, body
    finally:
        if conn is not None:
            conn.close()


def execute_ssrf_protected(
    url: str,
    *,
    allowed_hosts: Optional[frozenset[str]] = DEFAULT_ALLOWED_HOSTS,
    enforce_allowlist: bool = True,
    resolver: Callable[[str, int], List[str]] = default_resolver,
    http_executor: Callable[[Dict[str, Any]], Tuple[int, Dict[str, str], str]] = _execute_pinned_request,
    max_redirects: int = MAX_REDIRECTS,
) -> Dict[str, Any]:
    """Execute a request using real multi-layer SSRF protection."""
    started = time.perf_counter()
    current_url = url
    redirect_chain: List[Dict[str, Any]] = []
    checks_passed: List[str] = []

    for hop in range(max_redirects + 1):
        try:
            target = validate_url_for_ssrf(
                current_url,
                allowed_hosts=allowed_hosts,
                enforce_allowlist=enforce_allowlist,
                resolver=resolver,
            )
        except SSRFValidationError as exc:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            return {
                "status": "blocked",
                "mode": "protected",
                "security_decision": "BLOCKED",
                "code": exc.code,
                "message": f"Request blocked by SSRF policy: {exc.reason}",
                "target": current_url,
                "resolved_ips": list(exc.resolved_ips),
                "redirect_chain": redirect_chain,
                "checks_passed": checks_passed,
                "controls_applied": [
                    "URL syntax & scheme allowlist (http/https)",
                    "Embedded credential rejection",
                    "Port allowlist (80/443)",
                    "Strict hostname allowlist" if enforce_allowlist else "Private/reserved IP policy",
                    "DNS resolution & IP classification",
                    "Pinned-IP connection (DNS rebinding defense)",
                    "Redirect destination revalidation",
                ],
                "elapsed_ms": elapsed_ms,
                "http_status": None,
                "response": None,
                "simulated": False,
            }

        checks_passed = [
            f"Scheme '{target['scheme']}' permitted",
            f"Host '{target['hostname']}' accepted",
            f"Port {target['port']} permitted",
            f"DNS resolved safely to {', '.join(target['resolved_ips'])}",
            f"Connection pinned to {target['pinned_ip']} (DNS rebinding mitigated)",
        ]

        try:
            status_code, resp_headers, body = http_executor(target)
        except (socket.timeout, TimeoutError):
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            return {
                "status": "error",
                "mode": "protected",
                "security_decision": "ALLOWED_THEN_TIMEOUT",
                "code": "REQUEST_TIMEOUT",
                "message": "Destination passed security validation, but the remote request timed out.",
                "target": current_url,
                "resolved_ips": target["resolved_ips"],
                "redirect_chain": redirect_chain,
                "checks_passed": checks_passed,
                "elapsed_ms": elapsed_ms,
                "http_status": None,
                "response": None,
                "simulated": False,
            }
        except (ssl.SSLError, OSError, http.client.HTTPException):
            elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
            return {
                "status": "error",
                "mode": "protected",
                "security_decision": "ALLOWED_THEN_FAILED",
                "code": "UPSTREAM_ERROR",
                "message": "Destination passed security validation, but the connection could not be completed.",
                "target": current_url,
                "resolved_ips": target["resolved_ips"],
                "redirect_chain": redirect_chain,
                "checks_passed": checks_passed,
                "elapsed_ms": elapsed_ms,
                "http_status": None,
                "response": None,
                "simulated": False,
            }

        if status_code in (301, 302, 303, 307, 308):
            location = resp_headers.get("location")
            if not location:
                break
            next_url = urljoin(current_url, location)
            redirect_chain.append({
                "hop": hop + 1,
                "from": current_url,
                "status": status_code,
                "to": next_url,
            })
            if hop == max_redirects:
                elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
                return {
                    "status": "blocked",
                    "mode": "protected",
                    "security_decision": "BLOCKED",
                    "code": "TOO_MANY_REDIRECTS",
                    "message": f"Redirect limit exceeded (max {max_redirects}).",
                    "target": next_url,
                    "resolved_ips": target["resolved_ips"],
                    "redirect_chain": redirect_chain,
                    "checks_passed": checks_passed,
                    "elapsed_ms": elapsed_ms,
                    "http_status": status_code,
                    "response": None,
                    "simulated": False,
                }
            current_url = next_url
            continue

        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "status": "success",
            "mode": "protected",
            "security_decision": "ALLOWED",
            "code": "POLICY_ALLOWED",
            "message": "Authorized public destination passed all SSRF checks.",
            "target": current_url,
            "resolved_ips": target["resolved_ips"],
            "pinned_ip": target["pinned_ip"],
            "redirect_chain": redirect_chain,
            "checks_passed": checks_passed,
            "elapsed_ms": elapsed_ms,
            "http_status": status_code,
            "response": body,
            "simulated": False,
        }

    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    return {
        "status": "blocked",
        "mode": "protected",
        "security_decision": "BLOCKED",
        "code": "REDIRECT_ERROR",
        "message": "Malformed redirect response rejected.",
        "target": current_url,
        "redirect_chain": redirect_chain,
        "elapsed_ms": elapsed_ms,
        "http_status": None,
        "response": None,
        "simulated": False,
    }


def execute_ssrf_vulnerable(url: Optional[str] = None) -> Dict[str, Any]:
    """Isolated vulnerable SSRF demonstration (NO allowlist, NO IP filtering).

    Preserves the historical default target (http://internal-api:8000/api/info)
    and deliberately refuses local file:// schemes so host OS files are never read.
    """
    target = (url or "").strip() or INTERNAL_API_DEFAULT
    parsed = urlsplit(target)
    scheme = (parsed.scheme or "").lower()

    if scheme == "file":
        return {
            "status": "blocked",
            "mode": "vulnerable",
            "security_decision": "SANDBOX_SAFETY_BLOCK",
            "code": "FILE_SCHEME_DISABLED",
            "message": (
                "file:// access is disabled in the live server for host safety. "
                "Use the dedicated sandboxed LFI Lab to demonstrate local file exposure safely."
            ),
            "target": target,
            "http_status": None,
            "response": None,
            "explanation": (
                "In the original legacy Python 2.7 exercise, file:/// allowed reading local files. "
                "This Docker lab isolates that demonstration inside app/lab_files/."
            ),
            "simulated": False,
        }

    if scheme not in ("http", "https"):
        return {
            "status": "error",
            "mode": "vulnerable",
            "security_decision": "INVALID_SCHEME",
            "code": "UNSUPPORTED_SCHEME",
            "message": f"Unsupported URL scheme '{scheme or 'missing'}'. Provide an http:// or https:// destination.",
            "target": target,
            "http_status": None,
            "response": None,
            "simulated": False,
        }

    started = time.perf_counter()
    try:
        resp = requests.get(
            target,
            headers={"User-Agent": "NETSHIELD-Lab-Vulnerable/2.0"},
            timeout=(CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS),
            allow_redirects=True,
        )
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        body = resp.text[:MAX_RESPONSE_BYTES]
        # Preserve backward-compatible message for the historical internal-api test
        is_internal = target.startswith("http://internal-api:8000")
        return {
            "status": "success",
            "mode": "vulnerable",
            "security_decision": "ALLOWED",
            "code": "INTERNAL_REACHED" if is_internal else "FETCHED",
            "message": (
                "Internal service reached successfully."
                if is_internal
                else f"Server executed unvalidated request and returned HTTP {resp.status_code}."
            ),
            "target": "Internal API" if is_internal else target,
            "target_url": target,
            "final_url": resp.url,
            "http_status": resp.status_code,
            "elapsed_ms": elapsed_ms,
            "response": body,
            "weakness": "No allowlist, no DNS/private IP blocking, redirects followed blindly.",
            "simulated": False,
        }
    except requests.exceptions.Timeout:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "status": "error",
            "mode": "vulnerable",
            "security_decision": "TIMEOUT",
            "code": "REQUEST_TIMEOUT",
            "message": "Internal service request timed out (possible firewall DROP or unreachable host).",
            "target": target,
            "http_status": None,
            "elapsed_ms": elapsed_ms,
            "response": None,
            "simulated": False,
        }
    except requests.exceptions.RequestException:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "status": "error",
            "mode": "vulnerable",
            "security_decision": "CONNECTION_FAILED",
            "code": "REQUEST_FAILED",
            "message": "Internal service request failed.",
            "target": target,
            "http_status": None,
            "elapsed_ms": elapsed_ms,
            "response": None,
            "simulated": False,
        }
