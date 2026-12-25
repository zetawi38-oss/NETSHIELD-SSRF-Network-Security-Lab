"""Safely serves project markdown documentation to the web dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

DOC_CATALOG: List[Dict[str, str]] = [
    {"id": "readme", "title": "Project Overview (README)", "filename": "README.md"},
    {"id": "audit", "title": "Project Audit", "filename": "PROJECT_AUDIT.md"},
    {"id": "architecture", "title": "System Architecture", "filename": "ARCHITECTURE.md"},
    {"id": "network", "title": "Network Security", "filename": "NETWORK_SECURITY.md"},
    {"id": "ssrf", "title": "SSRF Lab Guide", "filename": "SSRF_DOCUMENTATION.md"},
    {"id": "lfi", "title": "LFI Lab Guide", "filename": "LFI_DOCUMENTATION.md"},
    {"id": "firewall", "title": "Firewall & iptables", "filename": "FIREWALL_DOCUMENTATION.md"},
    {"id": "ids_ips", "title": "IDS & IPS Guide", "filename": "IDS_IPS_DOCUMENTATION.md"},
    {"id": "tests", "title": "Test Results", "filename": "TEST_RESULTS.md"},
    {"id": "validation", "title": "Final Validation Checklist", "filename": "FINAL_VALIDATION_CHECKLIST.md"},
    {"id": "report", "title": "Final University Report", "filename": "FINAL_REPORT.md"},
]

_DOC_MAP = {item["id"]: item for item in DOC_CATALOG}


def list_docs() -> List[Dict[str, object]]:
    """Return metadata for available documentation files."""
    items: List[Dict[str, object]] = []
    for doc in DOC_CATALOG:
        path = REPO_ROOT / doc["filename"]
        items.append({
            **doc,
            "available": path.is_file(),
        })
    return items


def read_doc(doc_id: str) -> Optional[Dict[str, str]]:
    """Read an allowlisted markdown documentation file safely."""
    meta = _DOC_MAP.get(doc_id)
    if not meta:
        return None
    path = (REPO_ROOT / meta["filename"]).resolve()
    try:
        path.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return None
    if not path.is_file():
        return None
    return {
        "id": meta["id"],
        "title": meta["title"],
        "filename": meta["filename"],
        "content": path.read_text(encoding="utf-8", errors="replace"),
    }
