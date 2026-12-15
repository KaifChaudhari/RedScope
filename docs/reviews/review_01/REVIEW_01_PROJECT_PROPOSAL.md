# Review 1 — Project Acceptance & Approval Package (`Refined Blueprint v1.0`)

- **University:** Parul University — Faculty of IT and Computer Science
- **Department:** Department of BCA / B.Sc. IT (Hons.) — Academic Year `2026–2027`
- **Programme:** BCA (Hons.) Cyber Security & Forensics — Semester VIII (`OJT`, 16 Credits / 400 Marks)
- **Author:** Kaif Chaudhari *(BCA Hons. Cyber Security & Forensics — Semester VIII OJT)*
- **Registered Project Title:** `RedScope: Automated Web & API Attack-Surface Scanner and Security Audit Platform`
- **Repository:** `https://github.com/KaifChaudhari/RedScope`

### Review 1 — Project Approval Status

| Field | Value |
| :--- | :--- |
| **Reviewer** | Internal Faculty Guide (`Parul University — Sem VIII OJT`) |
| **Scheduled Date** | `12 December 2026` (`Offline`) |
| **Approval Status** | **`Evaluated Offline (12.12.2026)`** *(Refined Blueprint v1.0 Baseline)* |
| **Project** | `RedScope` |
| **Version** | `Refined Blueprint v1.0` |

---

## Part A: Detailed Review 1 Content (SOP Sections 1.1 – 1.10)

### 1.1 Project Definition
**RedScope** is a standalone, modular monolithic **Automated Web & API Attack-Surface Scanner and Security Audit Platform** built with Python 3.12 (`FastAPI`) and `React`. Following a unified six-stage security assessment lifecycle (**Discover → Assess → Prioritize → Report → Remediate → Verify**), it maps local web and API surfaces, executes profile-governed OWASP and API configuration checks against a controlled loopback lab target, assigns structured finding identities with independent severity and confidence ratings, compares scans to verify remediation, maintains an immutable audit trail, and exports SHA-256 verifiable PDF security reports.

### 1.2 Project Description
Modern web applications and REST APIs routinely expose misconfigurations across HTTP headers, CORS policies, session cookies, TLS/SSL transport, authentication boundaries, and API endpoints. **RedScope** transforms fragmented manual security checks into a coherent six-stage engineering workflow:
1. **Discover:** Enforces strict loopback target validation (`TargetGuard`), classifies **Asset Criticality** (`Critical` / `High` / `Medium` / `Low`), imports OpenAPI/Swagger specs, and fingerprints servers/frameworks.
2. **Assess:** Executes **Smart Scan Profiles** (`Quick`, `Standard`, `Deep`) using original asynchronous Python analyzers (`httpx`, `pyOpenSSL`, `cryptography`), requiring explicit authorization and stricter rate/timeout controls for `Deep` scans.
3. **Prioritize:** Assigns stable Finding IDs (`RS-WEB-001`, `RS-API-001`), OWASP/CWE tags, **Severity** (`Critical`–`Info`), an independent **Confidence** level (`Confirmed` / `Suspected`), **sanitized evidence**, and deterministic **deduplication**.
4. **Report:** Persists scan telemetry and a **Security Audit Trail** in SQLAlchemy (`SQLite` / `PostgreSQL`), renders a dark SOC-style React dashboard, and generates ReportLab PDF audit reports carrying SHA-256 integrity checksums.
5. **Remediate & Verify:** Never modifies target applications autonomously; instead provides remediation guidance, diffs consecutive scans (**Scan Comparison**: `New` / `Resolved` / `Persistent`), and verifies fixes through controlled **rescanning**.

### 1.3 Existing System / Work Environment
Conventional academic labs and small engineering security audits typically depend on **disconnected manual workflows**:
- Inspecting HTTP response headers and session cookies manually via browser Developer Tools or ad-hoc `curl` requests.
- Auditing TLS/SSL certificates separately through standalone `openssl` CLI commands.
- Transcribing outputs manually into spreadsheets without deduplication, CWE mapping, or scan-to-scan diffing.
- Relying either on manual eyeballing (slow, inconsistent severity ratings, zero remediation verification) or heavy external enterprise tools lacking strict code-enforced loopback guardrails for offline academic labs.

### 1.4 Problem Statement
Engineering teams and cyber security students testing local web and API builds lack a lightweight, unified, safety-bounded audit platform that automates attack-surface discovery and OWASP-aligned configuration assessment, separates severity from finding confidence, deduplicates and tracks remediation via rescanning, enforces strict target containment in code, and produces verifiable audit reports offline.

### 1.5 Need for New System
A dedicated platform like **RedScope** is required to:
- **Unify the Security Lifecycle:** Deliver `Discover → Assess → Prioritize → Report → Remediate → Verify` inside a single modular monolith without microservice overhead.
- **Prove Remediation Empirically:** Support **Scan Comparison** and **Remediation Verification** rescans so security posture improvement is measurable rather than assumed.
- **Enforce Ethical Containment by Construction:** Block non-loopback targets (`TargetGuard`) and require explicit authorization for `Deep` checks before sending packets.
- **Provide Audit-Grade Traceability:** Pair stable CWE-mapped findings, sanitized evidence, and an immutable audit trail with SHA-256 verified PDF exports.
- **Guarantee Offline Lab Reproducibility:** Evaluate quantitatively against `vulnerable_lab_target/` (`127.0.0.1:8001`) using formal confusion-matrix benchmarks.

### 1.6 Proposed System & Architecture (Six-Stage Lifecycle Monolith)
RedScope is structured as a **modular monolith** (`backend/`, `frontend/`, `vulnerable_lab_target/`, `tests/`, `docs/`) implementing six lifecycle stages across cohesive internal backend layers:

| Lifecycle Stage | Core Capabilities & Controls |
| :--- | :--- |
| **1. Discover** | `TargetGuard` loopback validation (`127.0.0.1`, `localhost`, `::1`); **Asset Criticality** tagging; OpenAPI/Swagger spec ingestion; bounded local endpoint & framework fingerprinting. |
| **2. Assess** | **Smart Scan Profiles:** `Quick` (passive discovery, headers, TLS/OpenSSL), `Standard` (+ CORS, cookie flags, exposed debug/API routes), `Deep` (+ bounded rate-limit & controlled dual-account auth checks with **explicit authorization** & rate caps). |
| **3. Prioritize** | Complete Finding Identity (`RS-WEB-001`, OWASP, `CWE`), **Severity** kept strictly separate from **Confidence** (`Confirmed` / `Suspected`), **sanitized evidence**, and deterministic **deduplication**. |
| **4. Report** | SQLAlchemy relational storage, dark SOC-style React + Tailwind dashboard (`KPIs`, posture trend, evidence drawer), **Security Audit Trail**, and ReportLab PDF export with SHA-256 digest. |
| **5. Remediate** | Actionable OWASP remediation guidance and status tracking (`Open`, `Resolved`, `Accepted`) — **no autonomous modification of target applications**. |
| **6. Verify** | **Scan Comparison** (`New` / `Resolved` / `Persistent`) + targeted **Remediation Verification** rescan confirming resolved issues on `vulnerable_lab_target/`. |

### 1.7 Scope & Explicit Exclusions
**In Scope:**
- Automated discovery and OWASP/API configuration auditing on local loopback targets (`127.0.0.1`, `localhost`, `::1`).
- Smart Scan Profiles (`Quick`, `Standard`, `Deep` with explicit authorization), Asset Criticality, Finding Identity & Deduplication, Scan Comparison, Remediation Verification via rescanning, Security Audit Trail, and ReportLab PDF export.
- Dual-state `vulnerable_lab_target/` sandbox (`vulnerable` vs. `hardened` verification modes) and quantitative confusion-matrix benchmarking (`Pytest` / `unittest`).

**Explicit Out-of-Scope Exclusions (Frozen Scope):**
- AI / LLM-based vulnerability detection or predictive ML models.
- Autonomous exploitation, destructive fuzzing, or automated payload generation.
- Autonomous modification or patching of target applications.
- Distributed workers, `Celery`/`Redis`, microservice splits, or wrapping external `OWASP ZAP` / `Nmap` binaries.
- Scanning public websites, external IPs, or unauthorized third-party infrastructure.

### 1.8 Expected Outcomes & Mathematical Benchmark Targets
1. Complete offline-demonstrable Web & API Security Audit Platform built as a clean modular Python/React monolith on GitHub (`KaifChaudhari/RedScope`).
2. Full six-stage lifecycle demonstrated live via **Scan → Harden Lab Target → Verify Remediation Rescan → Export SHA-256 PDF**.
3. Empirical quality evaluation against the controlled dual-state lab target using exact mathematical metrics (measured via automated tests, never fabricated):
   - **Detection Coverage:** $\text{TP} / (\text{TP} + \text{FN})$
   - **Precision:** $\text{TP} / (\text{TP} + \text{FP})$
   - **False-Positive Rate:** $\text{FP} / (\text{FP} + \text{TN})$
   - **Scan Duration:** Measured wall-clock execution time per profile (`Quick`, `Standard`, `Deep`)
   - **Remediation Verification:** Confirmed transition of patched flaws to `Resolved / Verified` on rescan
4. Complete 14-point Parul University OJT final documentation (`Annexure II`) and consolidated weekly worklogs (`Annexure III`).

### 1.9 Tools & Technology Used
- **Backend Monolith:** Python `3.12`, FastAPI, Pydantic, `asyncio`
- **Scanners & Security:** `httpx` (async HTTP), `cryptography` (SHA-256, `bcrypt`), `pyOpenSSL` / `ssl`
- **Database:** SQLAlchemy (`SQLite` for offline demos; `PostgreSQL`-compatible schema)
- **Reporting & Frontend:** ReportLab (PDF Export), React, Tailwind CSS, Vite
- **Testing & VCS:** `unittest` / Pytest, Git & GitHub (`KaifChaudhari/RedScope`)

### 1.10 Project Plan & Timeline (Aligned to Parul University Reviews 1–8)

| Milestone | Scheduled Date | Mode | Status / Planned Deliverables |
| :--- | :--- | :--- | :--- |
| **Prerequisite** | `04.12.2026` | Online | Enrollment & Project Title Forms submitted; GitHub repo initialized (`Completed`) |
| **Review 1** | `12.12.2026` | Offline | **`Pending Review`** — Proposed `Refined Blueprint v1.0` (`1.1–1.10`), architecture lock, `TargetGuard` (`14/14` unit tests), Week 1 Worklog |
| **Review 2** | `26.12.2026` | Online | Technical/Operational/Schedule Feasibility, Users, Lifecycle Modules, Scan Profiles, Use Cases, IEEE SRS, RTM & Updated Schedule (`2.1–2.7`) |
| **Review 3** | `09.01.2027` | Offline | Use Case Scenarios, UML/DFD Diagrams, ER Diagram, Data Dictionary, System Architecture & DB Schema (`3.1–3.6`) |
| **Review 4** | `23.01.2027` | Online | Dark UI Wireframes, Module-wise Design, Form Layouts, PDF Report Layouts (`4.1–4.4`) |
| **Review 5 (Mid-Term — 80 Marks)** | `06.02.2027` | Offline | `60%` Implementation (`vulnerable_lab_target/`, Auth/Audit core, Discovery, Headers/TLS/CORS/Cookie scanners, Scan Profiles) & PPT (`5.1–5.2`) |
| **Review 6** | `13.02.2027` | Online | `80–100%` Implementation (API checks, Finding Identity/Deduplication, Scan Comparison + Verification Rescan, Dark UI, ReportLab PDF) & Test Strategy (`6.1–6.3`) |
| **Review 7** | `27.02.2027` | Offline | Full System, Test Cases, Ground-Truth Confusion-Matrix Testing Report (`TP/FP/FN/TN`), Bug Fixes, Bibliography (`7.1–7.5`) |
| **Review 8 (Final Viva — 240 ESE Marks)** | `05.03.2027` | Offline | Consolidated Signed Work Logs (`8.1`), 14-Point Bound Report (`8.2`), Final PPT (`8.3`), Source Code (`8.4`), UGC Plagiarism (`8.5`), Completion Cert (`8.6`) |

---

## Part B: Review 1 Presentation Slide Outline (`11 Slides` — Pending Review on `12 Dec 2026`)

| Slide # | Slide Title | Key Bullet Points & Visual Cues |
| :---: | :--- | :--- |
| **1** | **Title Slide** | Title (`RedScope`), `Refined Blueprint v1.0`, Status badge (`Review 1 — 12 Dec 2026 | Offline Evaluation`), Author (`Kaif Chaudhari`), Reviewer (`Internal Faculty Guide`). |
| **2** | **Definition & 6-Stage Lifecycle (1.1–1.2)** | Formal definition + visual `Discover → Assess → Prioritize → Report → Remediate → Verify` pipeline inside a single FastAPI + React modular monolith. |
| **3** | **Existing System & Problem Statement (1.3–1.4)** | Manual `curl`/DevTools/`openssl`/spreadsheet bottlenecks vs. need for unified, evidence-backed, safety-bounded auditing. |
| **4** | **Need for New System & Smart Profiles (1.5)** | Why `RedScope` matters + **Smart Scan Profiles** (`Quick`, `Standard`, `Deep` with explicit authorization) & **Asset Criticality**. |
| **5** | **Core Capabilities & Finding Identity (1.6)** | Lifecycle module table + Sample Finding Card (`RS-WEB-001`, CWE, **Severity ≠ Confidence**, sanitized evidence, deduplication, audit trail). |
| **6** | **System Architecture & Scan Comparison (1.6)** | Monolith block diagram (`React Dark UI` → `FastAPI + TargetGuard` → `Scanners` → `SQLAlchemy + ReportLab`) + **Scan Comparison & Rescan Verification** loop (zero autonomous target patching). |
| **7** | **Ethical Safety & Dual-Mode Lab Sandbox** | `TargetGuard` loopback, anti-rebinding & anti-redirect enforcement (`14/14` unit tests verified) + `vulnerable_lab_target/` (`vulnerable` vs `hardened` states for safe offline demos). |
| **8** | **Scope, Exclusions & Outcomes (1.7–1.8)** | Explicit In-Scope vs Out-of-Scope exclusions (no AI/LLM, no auto-exploit, no Redis/ZAP bloat) + **4 Mathematical Benchmark Formulas** (`Coverage`, `Precision`, `FPR`, `Duration`). |
| **9** | **Tools & Technology Stack (1.9)** | Exact registered stack: Python 3.12, FastAPI, Pydantic, `httpx`, `cryptography`, `pyOpenSSL`, SQLAlchemy (`SQLite`/`PostgreSQL`), ReportLab, React, Tailwind CSS, Pytest. |
| **10** | **Project Plan & 8-Review Roadmap (1.10)** | Complete `12.12.2026`–`05.03.2027` schedule highlighting Review 5 Mid-Term (`80` marks) & Review 8 Final Viva (`240` marks). |
| **11** | **Week 1 Verified Progress & Review 1 Milestone** | Verified deliverables (`TargetGuard 14/14` + Step 0 `19/19 OK`, Blueprint `v1.0` ready) + **Review 1 Evaluation (`Internal Faculty Guide`, `12 Dec 2026`)** & Q&A. |
