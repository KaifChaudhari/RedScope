# RedScope Automated Test Suite

## Test Layers
1. **Safety Boundary Tests (`test_target_guard.py`):** Verifies strict loopback-only enforcement (`127.0.0.1`, `localhost`, `::1`), anti-DNS-rebinding address verification, HTTP redirect target validation outside loopback, and rejection of external hosts, public IPs, RFC1918 LAN ranges, link-local metadata IPs, embedded credentials, backslashes, and disallowed schemes.
2. **Scanner Unit Tests (Phase 3):** Deterministic fixture tests for OpenAPI discovery, HTTP headers, CORS, cookie attributes, TLS/OpenSSL, API/rate-limit analyzers, severity-vs-confidence logic, evidence sanitization, and fingerprint deduplication.
3. **End-to-End Integration & Ground-Truth Benchmark Tests (Phase 3–4):** Full scan-to-report workflow tests (`Scan → Compare → Rescan Verify → ReportLab PDF + SHA-256`) against `vulnerable_lab_target/` (`127.0.0.1:8001`), evaluating asset/check-level `TP`, `FP`, `FN`, and `TN` across vulnerable and hardened lab states:
   - `Detection Coverage = TP / (TP + FN)`
   - `Precision = TP / (TP + FP)`
   - `False-Positive Rate = FP / (FP + TN)`
   - `Scan Duration = measured wall-clock execution time`

## Running Tests
```powershell
.\.venv\Scripts\python.exe -m pytest tests -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
python -m unittest tests.test_target_guard -v   # Stdlib-only boundary suite
```
