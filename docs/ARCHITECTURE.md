# RedScope — System Architecture Blueprint (`Refined Blueprint v1.0`)

> **Project Title:** `RedScope: Automated Web & API Attack-Surface Scanner and Security Audit Platform`
>
> **Context:** Parul University — Semester 8 OJT Major Project (`BCA Hons. Cyber Security & Forensics`)
>
> **Review 1 — Project Approval:** Reviewer: `Internal Faculty Guide (Parul University)` | Evaluated Offline: `12 December 2026` | Status: **`Evaluated Offline`** *(Next Gate: Review 2 SRS on `26.12.2026`)*

---

## 1. Architectural Philosophy (Modular Monolith)

RedScope follows a **clean, modular monolithic architecture**—not a distributed microservices cluster. Every capability runs coherently inside a single Python 3.12 (`FastAPI`) backend paired with a dark SOC-style `React + Tailwind CSS` frontend and an isolated `vulnerable_lab_target/` FastAPI sandbox.

- **No External Scanner Wrappers:** All discovery, HTTP, TLS, CORS, cookie, and API security analyzers are written as original Python modules (`httpx`, `cryptography`, `pyOpenSSL`, `asyncio`), avoiding brittle external dependencies like `OWASP ZAP`, `Nmap`, `Celery`, `Redis`, or `Docker`.
- **Six-Stage Assessment Lifecycle (Not Six Separate Services):**
  $$\text{Discover} \longrightarrow \text{Assess} \longrightarrow \text{Prioritize} \longrightarrow \text{Report} \longrightarrow \text{Remediate} \longrightarrow \text{Verify}$$
  The modular codebase cleanly maps internal packages (`api/`, `core/`, `scanners/`, `models/`, `reports/`) across all six lifecycle stages without artificial network boundaries.

---

## 2. Repository Structure

```text
RedScope_Sem8_OJT/
├── backend/                     # Modular FastAPI monolith (REST API, TargetGuard, scanners, ORM, PDF)
│   ├── app/
│   │   ├── api/                 # Versioned REST endpoints (auth, targets, scans, comparisons, audit, reports)
│   │   ├── core/                # Config, TargetGuard allowlist, ScanProfile policies, crypto & audit logger
│   │   ├── models/              # SQLAlchemy ORM models & Pydantic schemas (Target, Scan, Finding, AuditLog)
│   │   ├── reports/             # ReportLab PDF audit report generator + SHA-256 checksum builder
│   │   ├── scanners/            # Original Python discovery & OWASP/API assessment engines + deduplicator
│   │   └── main.py              # FastAPI application entrypoint
│   ├── .env.example             # Safe configuration template (loopback defaults)
│   └── requirements.txt         # Python 3.12 backend dependencies
├── frontend/                    # React + Tailwind CSS dark cybersecurity dashboard
│   ├── src/
│   │   ├── App.jsx              # Root UI shell
│   │   └── index.css            # Tailwind stylesheet entry
│   ├── index.html               # HTML shell (dark Slate-950 base)
│   ├── package.json             # Frontend manifest
│   └── README.md                # UI views & API proxy guide
├── vulnerable_lab_target/       # Isolated local FastAPI sandbox (127.0.0.1:8001) with vulnerable/hardened states
│   ├── app/
│   │   └── main.py              # Localhost-only sandbox for offline demos & ground-truth benchmarks
│   ├── requirements.txt         # Minimal sandbox dependencies
│   └── README.md                # Documented synthetic misconfigurations & hardened verification mode
├── tests/                       # Automated boundary, unit, integration & benchmark evaluation tests
│   ├── test_target_guard.py     # Security boundary tests for TargetGuard
│   └── README.md                # Testing & ground-truth benchmark methodology
└── docs/                        # Blueprint, university templates & Review 1–8 deliverables
    ├── pu_templates/            # Official Parul University OJT SOP & logbook templates
    ├── reviews/                 # Phase-wise review packages (Review 1–8)
    └── ARCHITECTURE.md          # Frozen Refined Blueprint v1.0 (Pending Review 1)
```

---

## 3. Six-Stage Assessment Lifecycle & Request Flow

```text
[Analyst / Dark SOC React UI]
       │  POST /api/v1/scans { target_url, profile: Quick|Standard|Deep, deep_authorized }
       ▼
[FastAPI Monolith (backend/app/main.py)]
       │
       ├─► Stage 1 — DISCOVER (TargetGuard + Surface Discovery)
       │     ├─ TargetGuard validates loopback-only URL (127.0.0.1 / localhost / ::1)
       │     ├─ Asset Criticality assigned (Critical / High / Medium / Low)
       │     └─ OpenAPI/Swagger spec import + bounded local endpoint & tech fingerprinting
       │
       ├─► Stage 2 — ASSESS (Smart Scan Profiles: Quick | Standard | Deep)
       │     ├─ Quick:    Passive discovery + tech fingerprint + HTTP security headers + TLS/OpenSSL
       │     ├─ Standard: Quick + CORS policy + Session cookie flags + Exposed debug/OpenAPI routes
       │     └─ Deep:     Standard + bounded rate-limit & controlled auth/input checks
       │                  (Requires explicit authorization flag + strict request/rate caps)
       │
       ├─► Stage 3 — PRIORITIZE (Finding Identity, Severity vs. Confidence & Deduplication)
       │     ├─ Stable Finding ID (RS-WEB-001, RS-API-001), OWASP & CWE tags
       │     ├─ Severity (Critical/High/Medium/Low/Info) kept strictly independent of Confidence (Confirmed/Suspected)
       │     ├─ Sanitized request/response evidence (redacted tokens/secrets)
       │     └─ Deterministic fingerprint deduplication across rescans
       │
       ├─► Stage 4 — REPORT (SQLAlchemy Persistence + ReportLab PDF + Audit Trail)
       │     ├─ Persists Target, Scan, Findings & immutable Security Audit Trail entries
       │     └─ Exports ReportLab PDF report with executive posture summary & SHA-256 digest
       │
       └─► Stages 5 & 6 — REMEDIATE & VERIFY (Scan Comparison & Rescan Verification)
             ├─ RedScope NEVER modifies target applications autonomously
             └─ Compares Scan N vs Scan N-1 (New / Resolved / Persistent) after manual fix & rescan
```

---

## 4. Core Design Guarantees

### 4.1 Smart Scan Profiles & Ethical Safety Controls
- **Target Allowlist (`TargetGuard`):** `backend/app/core/target_guard.py` restricts outbound scans to `http`/`https` loopback targets (`127.0.0.1`, `localhost`, `::1`), verifies resolved DNS addresses are strictly loopback (anti-DNS-rebinding), validates HTTP redirect `Location` targets via `validate_redirect_url` so redirects cannot escape loopback, and rejects public IPs, external domains, non-loopback RFC1918 LAN IPs, link-local metadata (`169.254.169.254`), embedded credentials, backslashes, and unsafe schemes.
- **Explicit Deep Authorization:** Selecting the `Deep` profile requires explicit analyst authorization (`deep_authorized=True`), logs an audit trail event, and enforces hard request-rate and timeout ceilings.
- **Security Audit Trail & Credential Protection:** User sessions use `bcrypt` password hashing, evidence snapshots redact sensitive headers/cookies before database persistence, and critical actions (`scan_started`, `deep_scan_authorized`, `finding_status_updated`, `report_exported`) write immutable audit records.

### 4.2 Finding Identity Schema
Every finding persisted by RedScope carries a complete audit record:
- **Finding ID:** Stable rule code (e.g., `RS-WEB-001`, `RS-API-003`)
- **Classification:** `OWASP Category` + `CWE ID` (e.g., `CWE-693`, `CWE-942`)
- **Severity:** `Critical` | `High` | `Medium` | `Low` | `Info`
- **Confidence:** `Confirmed` | `Suspected` *(strictly independent of Severity)*
- **Sanitized Evidence:** Minimal HTTP method/URL, response status, and redacted header/body proof
- **Deduplication Key:** Deterministic hash of `(asset_id, finding_code, endpoint, parameter)`
- **Lifecycle Status:** `Open` | `Resolved` | `Verified` | `Accepted`

### 4.3 Remediation Tracking (Human-Fixed, Scanner-Verified)
RedScope does **not** attempt autonomous patching or code modification on target applications. Instead, after developers apply fixes on `vulnerable_lab_target/` (or toggle hardened posture), RedScope executes a **Verification Rescan**, diffs findings against the prior baseline (`New`, `Resolved`, `Persistent`), and transitions fixed findings to `Verified`.

---

## 5. Mathematical Ground-Truth Benchmark Methodology

In Phase 3–4 (Reviews 6–7), RedScope will be quantitatively benchmarked against a documented ground-truth manifest defining `TP`, `FP`, `FN`, and `TN` at the **individual asset/check level** across `vulnerable_lab_target/` in both **vulnerable** and **hardened** states (alongside end-to-end **scan-to-report integration tests**), using exact confusion-matrix metrics:

- **Detection Coverage (Recall):** $\text{Detection Coverage} = \frac{TP}{TP + FN}$
- **Precision:** $\text{Precision} = \frac{TP}{TP + FP}$
- **False-Positive Rate (FPR):** $\text{False-Positive Rate} = \frac{FP}{FP + TN}$
- **Scan Duration:** Measured wall-clock execution time (in seconds) per scan profile (`Quick`, `Standard`, `Deep`)
- **Remediation Verification Accuracy:** Percentage of intentionally fixed controls verified as `Resolved` on rescan without false regressions.

---

## 6. Explicit Out-of-Scope Exclusions (Frozen Scope)

To preserve reliability, originality, and strict academic/ethical containment across the Semester 8 timeline, the following are **explicitly excluded** from `Refined Blueprint v1.0`:
- AI / LLM-based vulnerability detection or predictive ML scoring models
- Autonomous exploitation, destructive fuzzing, or automated payload generation
- Autonomous modification or patching of target applications
- Distributed worker queues or microservices (`Celery`, `Redis`, `Docker` orchestration)
- External black-box scanner wrappers (`OWASP ZAP`, `Nmap`) or custom external CVE databases
- Scanning of external internet domains, public IPs, or third-party infrastructure

---

## 7. Technology Stack Summary

| Layer | Technologies | Responsibility |
| :--- | :--- | :--- |
| **Backend Monolith** | Python `3.12`, FastAPI, Pydantic, `asyncio` | Typed REST API, lifecycle orchestration, profile & target validation |
| **Discovery & Scanners** | `httpx`, `pyOpenSSL` / `ssl`, `cryptography` | Original HTTP/TLS/CORS/cookie/API scanners, fingerprinting, SHA-256 & `bcrypt` |
| **Database & Audit Store** | SQLAlchemy (`SQLite` dev / `PostgreSQL`-ready) | Assets, Scans, Findings, Scan Comparisons, and Audit Logs |
| **Audit Reporting** | ReportLab | Formatted PDF reports with executive metrics, evidence & SHA-256 digest |
| **Frontend UI** | React, Tailwind CSS, Vite | Dark cybersecurity dashboard (`KPIs`, diff view, evidence drawer, PDF export) |
| **Quality Assurance** | `unittest` / Pytest | Boundary tests, unit tests, dual-mode lab integration & confusion-matrix benchmarks |
