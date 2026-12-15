# RedScope

**Automated Web & API Attack-Surface Scanner and Security Audit Platform**
*(Parul University Semester VIII OJT Major Project — BCA Hons. Cyber Security & Forensics)*

---

## Overview

**RedScope** is a modular, safety-bounded web and REST API security audit platform engineered with Python 3.12 (`FastAPI`), `httpx`, `cryptography`, `pyOpenSSL`, `SQLAlchemy`, `ReportLab`, and `React + Tailwind CSS`.

It automates passive and safe active verification across a unified six-stage security assessment lifecycle (**Discover → Assess → Prioritize → Report → Remediate → Verify**) against an isolated loopback sandbox, normalizes findings with independent severity and confidence ratings, compares scans to verify remediation, and exports SHA-256 verifiable PDF security reports.

---

## Ethical & Safety Boundary

RedScope enforces a strict **loopback-only target allowlist** (`127.0.0.1`, `localhost`, `::1`) inside [target_guard.py](backend/app/core/target_guard.py) prior to any outbound HTTP or TLS probe:
- Permits only `http` and `https` targets resolving strictly to loopback hosts, enforcing anti-DNS-rebinding IP checks (`verify_resolved_loopback`) and blocking HTTP redirects outside loopback (`validate_redirect_url`).
- Blocks external domains, public IPs, non-loopback RFC1918 LAN addresses, cloud metadata endpoints (`169.254.169.254`), embedded credential userinfo spoofing, backslashes, and unsafe URL schemes.
- Live demonstrations and automated integration tests run offline against the isolated [vulnerable_lab_target/](vulnerable_lab_target/README.md) sandbox (`127.0.0.1:8001`).

---

## Repository Structure

```text
RedScope/
├── backend/                 # FastAPI REST API, TargetGuard, scanners, ORM & ReportLab PDF export
├── frontend/                # React + Tailwind CSS security audit dashboard
├── vulnerable_lab_target/   # Isolated localhost FastAPI sandbox with safe synthetic flaws
├── tests/                   # Automated boundary, unit & integration tests
└── docs/                    # Architecture blueprint, university templates & review deliverables
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete architecture specification and [docs/reviews/review_01/REVIEW_01_PROJECT_PROPOSAL.md](docs/reviews/review_01/REVIEW_01_PROJECT_PROPOSAL.md) for the Review 1 proposal (`Sections 1.1–1.10`).

---

## Tech Stack

- **Backend:** Python `3.12`, FastAPI, Pydantic, SQLAlchemy (`SQLite` / `PostgreSQL`)
- **Security & Reporting:** `httpx`, `cryptography` (`SHA-256` / `bcrypt`), `pyOpenSSL`, `ReportLab`
- **Frontend:** React, Tailwind CSS, Vite
- **Testing:** `unittest` / `pytest`

---

## Running Verification Tests

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe -m pytest tests -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

*(Boundary-only tests in `tests/test_target_guard.py` run with stdlib Python alone via `python -m unittest tests.test_target_guard -v`; Step 0 smoke tests in `tests/test_step0_smoke.py` require the `.venv` dependencies.)*
