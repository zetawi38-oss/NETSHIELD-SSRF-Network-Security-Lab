"""Automated tests for LFI sandboxed vulnerable & strict protected engines."""

from __future__ import annotations

import unittest

from app.security.lfi import execute_lfi_protected, execute_lfi_vulnerable


class TestLFILab(unittest.TestCase):
    def test_protected_allows_authorized_file(self):
        res = execute_lfi_protected("welcome.txt")
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["security_decision"], "ALLOWED")
        self.assertIn("NETSHIELD", res["content"])

    def test_vulnerable_exposes_restricted_lab_file(self):
        res = execute_lfi_vulnerable("../restricted/demo_secrets.txt")
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["code"], "LFI_EXPLOIT_SUCCEEDED")
        self.assertIn("NETSHIELD{lfi_sandbox_demonstration_only}", res["content"])

    def test_protected_blocks_path_traversal(self):
        res = execute_lfi_protected("../restricted/demo_secrets.txt")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "PATH_TRAVERSAL_BLOCKED")

    def test_protected_blocks_encoded_traversal(self):
        res = execute_lfi_protected("%2e%2e%2frestricted%2fdemo_secrets.txt")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "PATH_TRAVERSAL_BLOCKED")

    def test_protected_blocks_double_encoded_traversal(self):
        res = execute_lfi_protected("%252e%252e%252frestricted%252fdemo_secrets.txt")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "PATH_TRAVERSAL_BLOCKED")

    def test_protected_blocks_null_byte(self):
        res = execute_lfi_protected("welcome.txt%00.png")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "NULL_BYTE_DETECTED")

    def test_protected_blocks_unlisted_filename(self):
        res = execute_lfi_protected("secret.txt")
        self.assertEqual(res["status"], "blocked")
        self.assertEqual(res["code"], "NOT_ALLOWLISTED")

    def test_both_modes_block_host_os_path(self):
        vuln = execute_lfi_vulnerable("/etc/passwd")
        prot = execute_lfi_protected("/etc/passwd")
        self.assertEqual(vuln["status"], "blocked")
        self.assertEqual(prot["status"], "blocked")

    def test_vulnerable_reports_missing_lab_file(self):
        res = execute_lfi_vulnerable("does_not_exist.txt")
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["code"], "FILE_NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
