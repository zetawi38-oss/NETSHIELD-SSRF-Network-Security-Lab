"""Standalone test runner producing PASS / FAIL / SKIP console output and tests/last_run.json."""

from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class _StructuredResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records: List[Dict[str, str]] = []

    def _entry(self, test, status: str, details: str = ""):
        suite = test.__class__.__name__
        name = getattr(test, "_testMethodName", str(test))
        self.records.append({
            "suite": suite,
            "name": name,
            "status": status,
            "details": details.strip()[:400],
        })

    def addSuccess(self, test):
        super().addSuccess(test)
        self._entry(test, "PASS", "Assertion checks passed.")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._entry(test, "FAIL", self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err)
        self._entry(test, "FAIL", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._entry(test, "SKIP", reason)


def main() -> int:
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(Path(__file__).resolve().parent), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2, resultclass=_StructuredResult)
    result: _StructuredResult = runner.run(suite)  # type: ignore[assignment]

    passed = sum(1 for r in result.records if r["status"] == "PASS")
    failed = sum(1 for r in result.records if r["status"] == "FAIL")
    skipped = sum(1 for r in result.records if r["status"] == "SKIP")

    report = {
        "status": "passed" if failed == 0 else "failed",
        "executed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "summary": {
            "total": len(result.records),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
        },
        "tests": result.records,
    }

    out_path = Path(__file__).resolve().parent / "last_run.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n===== NETSHIELD TEST SUMMARY =====")
    print(f"Total: {len(result.records)} | PASS: {passed} | FAIL: {failed} | SKIP: {skipped}")
    print(f"Saved report: {out_path}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
