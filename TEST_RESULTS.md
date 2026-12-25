# Test Results – NETSHIELD

> **Integrity Statement:** Every result marked `PASS` or `VERIFIED` below comes directly from actual execution on the project's **Ubuntu VirtualBox VM** (`Docker 29.1.3`, `Docker Compose 2.40.3`, `2026-12-25`). Items not yet captured in terminal/browser output remain clearly labeled as `PENDING`.

---

## 1. Automated Test Suite Results (Executed Inside `netshield-app`)

**Command:**
```bash
sudo docker exec netshield-app python tests/run_all.py
```

**Actual Output (Verified on Ubuntu VirtualBox, `2026-12-25`):**
```text
Ran 43 tests in 0.400s

OK

===== NETSHIELD TEST SUMMARY =====
Total: 43 | PASS: 43 | FAIL: 0 | SKIP: 0
Saved report: /app/tests/last_run.json
```

| Test Suite | File | Test Count | Actual Status |
|---|---|---|---|
| SSRF Unit & Policy | `tests/test_ssrf.py` | 15 | **PASS (15/15)** |
| LFI Sandbox & Policy | `tests/test_lfi.py` | 9 | **PASS (9/9)** |
| IDS & Controlled IPS | `tests/test_ids_ips.py` | 5 | **PASS (5/5)** |
| Network & Firewall | `tests/test_network_firewall.py` | 5 | **PASS (5/5)** (including live `8000` & `8002` checks) |
| API & Dashboard | `tests/test_api_dashboard.py` | 9 | **PASS (9/9)** |
| **Total** | **`tests/run_all.py`** | **43** | **PASS (43/43), FAIL: 0, SKIP: 0** |

---

## 2. Live Firewall Experiment (`iptables DOCKER-USER`)

**Environment Observed:**
- `netshield-app` IP (`backend`): **`172.25.0.3`** *(dynamically detected; historically `172.23.0.3`)*
- `netshield-internal-api` IP (`backend`): **`172.25.0.2`** *(dynamically detected; historically `172.23.0.2`)*

**Apply Command & Actual Output:**
```bash
sudo bash network/firewall/apply.sh
```
```text
[INFO] Detected source (netshield-app):        172.25.0.3
[INFO] Detected destination (internal-api):    172.25.0.2
[INFO] Blocking TCP destination port:          8001 (leaving 8002 allowed)
[SUCCESS] NETSHIELD firewall rule inserted at top of DOCKER-USER.
Chain DOCKER-USER (1 references)
num  pkts bytes target prot opt in out source      destination
1       0     0 DROP   tcp  --  *  *   172.25.0.3  172.25.0.2  tcp dpt:8001 /* NETSHIELD_BLOCK_PORT_8001 */
2       6   360 DROP   tcp  --  *  *   172.23.0.3  172.23.0.2  tcp dpt:8000
```
*(Legacy rule #2 from earlier lab testing was preserved untouched.)*

**Verification Command & Actual Output:**
```bash
sudo bash network/firewall/verify.sh
```
```text
===== NETSHIELD FIREWALL CONNECTIVITY VERIFICATION =====
Testing TCP connectivity from netshield-app -> netshield-internal-api
Resolved internal-api -> 172.25.0.2

  TCP 172.25.0.2:8000 -> ALLOWED [expected: REACHABLE]
  TCP 172.25.0.2:8001 -> BLOCKED (errno=11)  [expected: BLOCKED]
  TCP 172.25.0.2:8002 -> ALLOWED [expected: ALLOWED]
```

| Source | Destination | Port | Expected | Actual | Status |
|---|---|---|---|---|---|
| `172.25.0.3` | `172.25.0.2` | `8000` | REACHABLE | `ALLOWED` | **PASS** |
| `172.25.0.3` | `172.25.0.2` | `8001` | BLOCKED | `BLOCKED (errno=11)` | **PASS** |
| `172.25.0.3` | `172.25.0.2` | `8002` | ALLOWED | `ALLOWED` | **PASS** |

---

## 3. Defects Found & Fixed During Live Ubuntu Validation

1. **Python package shadowing (`f7969f9`):** `netshield-app` initially failed with `ModuleNotFoundError: No module named 'app.security'; 'app' is not a package` because `app/` lacked `__init__.py` and `CMD ["python", "app/app.py"]` placed `/app/app` on `sys.path`. Fixed by adding `app/__init__.py` and switching `Dockerfile` to `CMD ["python", "-m", "app.app"]`.
2. **Silent heredoc in `verify.sh` (`cc95c28`):** `docker exec netshield-app python - <<'PY'` exited with no output because `-i` was omitted. Fixed by updating to `docker exec -i netshield-app python - <<'PY'`.

---

## 4. Presentation Screenshot & Optional Manual Checks (`PENDING`)

These final visual/optional steps can be captured during presentation prep on Ubuntu:

- [ ] Browser screenshot of Homepage (`http://localhost:5001/`).
- [ ] Browser screenshot of Dashboard Overview & **Test Results** tab (`43 PASS / 0 FAIL`).
- [ ] Browser screenshots of SSRF Vulnerable vs Protected, LFI Vulnerable vs Protected, Firewall Lab, IDS Alerts, and IPS 5-Step Demo.
- [ ] Optional rollback check: `sudo bash network/firewall/remove.sh`.
- [ ] Optional Wireshark capture: `sudo bash network/monitoring/capture.sh 20 netshield_lab_capture.pcap`.
