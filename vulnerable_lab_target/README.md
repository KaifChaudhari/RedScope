# RedScope Vulnerable Lab Target (Isolated Local Sandbox)

> **Safety Notice:** This application exists **solely** to provide safe, synthetic, deterministic misconfigurations on `127.0.0.1:8001` for RedScope integration testing and offline Parul University live demonstrations. Never bind it to a public interface (`0.0.0.0`).

## Planned Intentional Misconfigurations (Phase 3 Implementation)

| ID | Vulnerability Category | Simulated Lab Behavior |
| :--- | :--- | :--- |
| **LAB-01** | Missing Security Headers | Omits `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, and `X-Frame-Options`. |
| **LAB-02** | Permissive CORS Policy | Reflects or sets `Access-Control-Allow-Origin: *` alongside permissive methods/credentials metadata. |
| **LAB-03** | Insecure Session Cookies | Sets demo session cookies lacking `HttpOnly`, `Secure`, or `SameSite` flags. |
| **LAB-04** | Exposed Debug / Metadata Route | Exposes an unauthenticated `/debug/info` diagnostic endpoint returning mock non-sensitive config flags. |
| **LAB-05** | Weak Rate-Limit Simulation | Lacks rate-limiting headers/throttling on a synthetic `/api/login` test endpoint. |
