"""LFI lab engine with sandboxed vulnerable mode and strict protected mode.

Both modes strictly remain inside app/lab_files/ so host OS files
(such as /etc/passwd or Windows system files) can never be exposed.
- Vulnerable mode intentionally omits filename allowlisting and traversal checks
  so users can read harmless files inside app/lab_files/restricted/ via '../'.
- Protected mode enforces fixed public base directory, iterative URL decoding,
  strict filename allowlisting, canonical realpath validation, and symlink checks.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import unquote

LAB_FILES_ROOT = Path(__file__).resolve().parent.parent / "lab_files"
PUBLIC_DIR = (LAB_FILES_ROOT / "public").resolve()
RESTRICTED_DIR = (LAB_FILES_ROOT / "restricted").resolve()

ALLOWED_FILENAMES = frozenset({
    "welcome.txt",
    "lab_guide.txt",
    "network_policy.txt",
})

MAX_FILENAME_LENGTH = 255
MAX_FILE_BYTES = 16384
WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")


def _multi_unquote(value: str, passes: int = 3) -> str:
    """Decode percent-encoded payloads iteratively to catch double/triple encoding."""
    current = value
    for _ in range(passes):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _is_within(path: Path, base: Path) -> bool:
    """Return True if resolved path is strictly located within resolved base."""
    try:
        path.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def list_lab_files() -> Dict[str, List[str]]:
    """Return lists of authorized public and restricted sample filenames."""
    public_files = sorted(ALLOWED_FILENAMES)
    restricted_files: List[str] = []
    if RESTRICTED_DIR.exists():
        restricted_files = sorted(p.name for p in RESTRICTED_DIR.iterdir() if p.is_file())
    return {
        "public": public_files,
        "restricted_demo_only": restricted_files,
    }


def _read_safe_text(path: Path) -> str:
    data = path.read_bytes()[:MAX_FILE_BYTES]
    return data.decode("utf-8", errors="replace")


def execute_lfi_protected(filename: str) -> Dict[str, Any]:
    """Read only strictly allowlisted files from the fixed public directory."""
    if not isinstance(filename, str) or not filename.strip():
        return {
            "status": "blocked",
            "mode": "protected",
            "security_decision": "BLOCKED",
            "code": "EMPTY_FILENAME",
            "message": "Filename is required.",
            "requested_file": "",
            "content": None,
            "simulated": False,
        }

    raw = filename.strip()
    if len(raw) > MAX_FILENAME_LENGTH:
        return {
            "status": "blocked",
            "mode": "protected",
            "security_decision": "BLOCKED",
            "code": "FILENAME_TOO_LONG",
            "message": "Invalid filename length.",
            "requested_file": raw[:80],
            "content": None,
            "simulated": False,
        }

    # Detect null-byte injection before and after decoding
    decoded = _multi_unquote(raw)
    if "\x00" in raw or "\x00" in decoded or "%00" in raw.lower():
        return {
            "status": "blocked",
            "mode": "protected",
            "security_decision": "BLOCKED",
            "code": "NULL_BYTE_DETECTED",
            "message": "Request blocked: null-byte sequence detected.",
            "requested_file": raw,
            "content": None,
            "simulated": False,
        }

    # Detect path traversal, separators, or absolute paths (raw or decoded)
    for variant in (raw, decoded):
        if (
            ".." in variant
            or "/" in variant
            or "\\" in variant
            or os.path.isabs(variant)
            or WINDOWS_DRIVE_RE.match(variant)
        ):
            return {
                "status": "blocked",
                "mode": "protected",
                "security_decision": "BLOCKED",
                "code": "PATH_TRAVERSAL_BLOCKED",
                "message": "Request blocked: path traversal or directory separators are not allowed.",
                "requested_file": raw,
                "controls_triggered": [
                    "Iterative URL decoding (catches single/double encoding)",
                    "Traversal / separator rejection",
                ],
                "content": None,
                "simulated": False,
            }

    # Strict filename allowlist
    if decoded not in ALLOWED_FILENAMES:
        return {
            "status": "blocked",
            "mode": "protected",
            "security_decision": "BLOCKED",
            "code": "NOT_ALLOWLISTED",
            "message": "Request blocked: file is not in the authorized allowlist.",
            "requested_file": raw,
            "allowed_files": sorted(ALLOWED_FILENAMES),
            "controls_triggered": ["Strict filename allowlist"],
            "content": None,
            "simulated": False,
        }

    # Canonical path resolution and symlink check
    candidate = PUBLIC_DIR / decoded
    if candidate.is_symlink():
        return {
            "status": "blocked",
            "mode": "protected",
            "security_decision": "BLOCKED",
            "code": "SYMLINK_REJECTED",
            "message": "Request blocked: symbolic links are not permitted.",
            "requested_file": raw,
            "content": None,
            "simulated": False,
        }

    canonical = Path(os.path.realpath(candidate))
    if not _is_within(canonical, PUBLIC_DIR):
        return {
            "status": "blocked",
            "mode": "protected",
            "security_decision": "BLOCKED",
            "code": "OUTSIDE_BASE_DIR",
            "message": "Request blocked: resolved path escapes the authorized directory.",
            "requested_file": raw,
            "content": None,
            "simulated": False,
        }

    if not canonical.is_file():
        return {
            "status": "error",
            "mode": "protected",
            "security_decision": "NOT_FOUND",
            "code": "FILE_NOT_FOUND",
            "message": "Authorized sample file was not found.",
            "requested_file": raw,
            "content": None,
            "simulated": False,
        }

    return {
        "status": "success",
        "mode": "protected",
        "security_decision": "ALLOWED",
        "code": "AUTHORIZED_FILE_READ",
        "message": f"Authorized file '{decoded}' loaded safely from public directory.",
        "requested_file": raw,
        "resolved_scope": "lab_files/public",
        "controls_passed": [
            "No null bytes",
            "No traversal or separators (raw & decoded)",
            "Exact match in strict filename allowlist",
            "Canonical realpath verified inside fixed base directory",
        ],
        "content": _read_safe_text(canonical),
        "simulated": False,
    }


def execute_lfi_vulnerable(filename: str) -> Dict[str, Any]:
    """Educational vulnerable LFI demonstration strictly sandboxed to app/lab_files/.

    Deliberately lacks filename allowlisting and traversal checks so users can
    access harmless files inside app/lab_files/restricted/ via '../restricted/...'.
    Never exposes operating-system files outside app/lab_files/.
    """
    if not isinstance(filename, str) or not filename.strip():
        return {
            "status": "error",
            "mode": "vulnerable",
            "security_decision": "INVALID_INPUT",
            "code": "EMPTY_FILENAME",
            "message": "Filename is required.",
            "requested_file": "",
            "content": None,
            "simulated": False,
        }

    raw = filename.strip()
    decoded = _multi_unquote(raw).split("\x00", 1)[0]
    normalized = decoded.replace("\\", "/")

    # Reject absolute OS paths / drive letters cleanly while keeping traversal demo functional
    if os.path.isabs(normalized) or WINDOWS_DRIVE_RE.match(normalized):
        return {
            "status": "blocked",
            "mode": "vulnerable",
            "security_decision": "SANDBOX_SAFETY_BLOCK",
            "code": "HOST_OS_PATH_BLOCKED",
            "message": (
                "Host OS path blocked by lab safety sandbox. "
                "Try '../restricted/demo_secrets.txt' to safely demonstrate LFI inside the lab directory."
            ),
            "requested_file": raw,
            "content": None,
            "sandbox_note": "Operating-system files are never exposed by NETSHIELD.",
            "simulated": False,
        }

    candidate = Path(os.path.realpath(PUBLIC_DIR / normalized))

    # Enforce mandatory lab-root boundary so even vulnerable mode cannot escape app/lab_files/
    if not _is_within(candidate, LAB_FILES_ROOT):
        return {
            "status": "blocked",
            "mode": "vulnerable",
            "security_decision": "SANDBOX_SAFETY_BLOCK",
            "code": "SANDBOX_BOUNDARY",
            "message": (
                "Traversal escaped the lab sandbox root and was contained for host safety. "
                "Try '../restricted/demo_secrets.txt' or '../restricted/mock_config.ini'."
            ),
            "requested_file": raw,
            "content": None,
            "sandbox_note": "Host filesystem access is strictly prohibited.",
            "simulated": False,
        }

    if not candidate.is_file():
        return {
            "status": "error",
            "mode": "vulnerable",
            "security_decision": "NOT_FOUND",
            "code": "FILE_NOT_FOUND",
            "message": "Requested lab file does not exist.",
            "requested_file": raw,
            "content": None,
            "simulated": False,
        }

    in_restricted = _is_within(candidate, RESTRICTED_DIR)
    rel_scope = "lab_files/restricted" if in_restricted else "lab_files/public"
    return {
        "status": "success",
        "mode": "vulnerable",
        "security_decision": "EXPOSED_RESTRICTED" if in_restricted else "ALLOWED",
        "code": "LFI_EXPLOIT_SUCCEEDED" if in_restricted else "PUBLIC_FILE_READ",
        "message": (
            "LFI Vulnerability Demonstrated: unauthorized restricted lab file was exposed!"
            if in_restricted
            else f"Public sample file '{candidate.name}' loaded without allowlist checks."
        ),
        "requested_file": raw,
        "resolved_scope": rel_scope,
        "weakness": "Missing allowlist, missing canonical base-dir check, accepts traversal sequences.",
        "content": _read_safe_text(candidate),
        "sandbox_note": "Contained strictly inside app/lab_files/ (no host OS access).",
        "simulated": False,
    }
