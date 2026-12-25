# LFI Lab Documentation – NETSHIELD

## 1. What is LFI?

**Local File Inclusion (LFI)** happens when an application constructs filesystem paths from untrusted user input without strict allowlisting or canonical directory boundary enforcement. Attackers exploit traversal sequences (`../`, URL-encoded `%2e%2e%2f`, double-encoded `%252e%252e%252f`, or null bytes `%00`) to read unauthorized files.

## 2. Safe Lab File Layout

NETSHIELD provides harmless sample files created specifically for educational testing:

```text
app/lab_files/
├── public/                    # Authorized base directory
│   ├── welcome.txt
│   ├── lab_guide.txt
│   └── network_policy.txt
└── restricted/                # Harmless restricted demo files (no real secrets)
    ├── mock_config.ini
    ├── demo_secrets.txt       # Contains LAB_DEMO_MARKER=NETSHIELD{lfi_sandbox_demonstration_only}
    └── internal_notes.txt
```

## 3. Vulnerable Mode (`execute_lfi_vulnerable`)

- Intentionally omits filename allowlisting and traversal checks so payloads such as `../restricted/demo_secrets.txt` or `%2e%2e%2frestricted%2fdemo_secrets.txt` succeed and expose the harmless restricted lab file.
- **Mandatory Safety Sandbox:** Even in vulnerable mode, absolute OS paths (`/etc/passwd`, `C:\Windows\win.ini`) and traversals escaping `app/lab_files/` are blocked so the host operating system is never exposed.

## 4. Protected Mode (`execute_lfi_protected`)

Enforces layered mitigation:

1. **Input Presence & Length Cap:** Rejects empty or oversized filenames (> 255 chars).
2. **Iterative URL Decoding:** Unquotes up to 3 passes to expose single- and double-encoded payloads (`%252e%252e%252f`).
3. **Null-Byte Detection:** Blocks raw `\x00` and encoded `%00`.
4. **Separator & Traversal Rejection:** Rejects `..`, `/`, `\`, absolute paths, and Windows drive prefixes (`C:`) in both raw and decoded forms.
5. **Strict Filename Allowlist:** Accepts only exact matches in `{"welcome.txt", "lab_guide.txt", "network_policy.txt"}`.
6. **Symlink Rejection:** Blocks symbolic links inside the public directory.
7. **Canonical Path Verification:** Resolves `os.path.realpath(...)` and asserts strict containment within `app/lab_files/public/`.
8. **Safe Error Responses:** Returns HTTP `403` for policy blocks and HTTP `404` for missing files without disclosing host filesystem paths.

## 5. Test Cases Matrix

| Payload | Vulnerable Mode | Protected Mode |
|---|---|---|
| `welcome.txt` | `200 ALLOWED` | `200 ALLOWED` |
| `../restricted/demo_secrets.txt` | `200 EXPOSED_RESTRICTED` | `403 BLOCKED` |
| `%2e%2e%2frestricted%2fdemo_secrets.txt` | `200 EXPOSED_RESTRICTED` | `403 BLOCKED` |
| `%252e%252e%252frestricted%252fdemo_secrets.txt` | `200 EXPOSED_RESTRICTED` | `403 BLOCKED` |
| `welcome.txt%00.png` | `200` (truncated demo) | `403 BLOCKED` |
| `secret.txt` (unlisted) | `404 NOT_FOUND` | `403 BLOCKED` |
| `/etc/passwd` (host OS) | `200 SANDBOX_SAFETY_BLOCK` | `403 BLOCKED` |
| `nonexistent.txt` | `404 NOT_FOUND` | `403 BLOCKED` |

## 6. API Usage Examples

```bash
# Vulnerable traversal inside sandbox
curl -X POST http://localhost:5001/api/lfi-test \
  -H "Content-Type: application/json" \
  -d '{"mode":"vulnerable","file":"../restricted/demo_secrets.txt"}'

# Protected rejection
curl -X POST http://localhost:5001/api/lfi-test \
  -H "Content-Type: application/json" \
  -d '{"mode":"protected","file":"../restricted/demo_secrets.txt"}'
```
