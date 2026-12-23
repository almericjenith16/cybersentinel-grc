<p align="center">
  <img src="./assets/banner.svg" alt="CyberSentinel GRC Banner" width="100%" />
</p>

# CyberSentinel GRC — Unified Cybersecurity Risk & Compliance Management Platform

**CyberSentinel GRC** bridges the gap between raw vulnerability scanners and executive governance. Instead of merely alerting *"Your server has a critical vulnerability"*, it proves business impact:

> *"This vulnerability affects a business-critical server, creates a HIGH/CRITICAL organizational risk, requires SLA remediation, is tracked against ISO/IEC 27001:2022 controls, and preserves tamper-evident SHA-256 verification evidence."*

---

## Visual Aesthetic: Natural Pastel Canvas + Ultracolored Dominant Data
- **Background & Surfaces:** Soft sunlit porcelain/oat (`#f7f3ea`), sage mint (`#edf7ef`), warm cream (`#fdf5e4`), misty lavender (`#f3effd`), and blush rose (`#fdf0f3`) panels with >= 4.5:1 charcoal ink typography (`#141923`).
- **Dominant Telemetry Accents:** High-saturation severity & GRC indicators (`#e11d48` Critical, `#ea580c` High, `#d97706` Medium, `#059669` Compliant/Verified, `#7c3aed` GRC Core, `#0891b2` ISO 27001) so risk scores, severity charts, and control gaps dominate every screen.

---

## System Architecture (`React + TypeScript -> FastAPI -> VAPT / GRC / Sarvam AI -> PostgreSQL -> Grafana`)

```
             WEB APPLICATION
           React + TypeScript
                     |
                     v
              FASTAPI BACKEND
                     |
       +-------------+-------------+
       |             |             |
       v             v             v
   VAPT ENGINE    GRC ENGINE    AI ENGINE
       |             |             |
    Nmap/ZAP      ISO 27001     SARVAM AI
    Greenbone     Risk Engine   Document AI
       |             |          Chat API
       +-------------+-------------+
                     |
                     v
                 POSTGRESQL
                     |
                     v
              GRAFANA / REPORTS
```

## All 8 Integrated Modules & 10 Development Phases

1. **Authentication & RBAC (Keycloak OIDC Ready + Local JWT):** Roles (`admin`, `analyst`, `auditor`, `owner`), PBKDF2-HMAC password hashing, plus importable Keycloak Realm JSON (`deploy/keycloak/cybersentinel-realm.json`).
2. **Asset Management:** Register servers, websites, APIs, and applications with Tier 1–5 Business Criticality, CIA weights, and exposure surface.
3. **Vulnerability Scanner Integration:** Real parsers for **Nmap XML (`-oX`)**, **Greenbone/OpenVAS GMP XML**, and **OWASP ZAP JSON/XML**, plus an **Authorized Live HTTP & TCP Local Probe**.
4. **VAPT Management:** Manual penetration testing findings with PoC steps, CVSS scores, and retest verification.
5. **Deterministic Business-Risk Scoring Engine:** Computes `Likelihood × Business Impact × Exposure` (`0–100`), generates executive narratives, and includes a live What-If simulator.
6. **ISO/IEC 27001:2022 Annex A Mapping:** Automatic mapping to 14 core Annex A controls (`A.5.7`, `A.8.5`, `A.8.8`, `A.8.9`, `A.8.12`, `A.8.20`, `A.8.24`, `A.8.26`, `A.8.28`, etc.) with live compliance %.
7. **Sarvam AI Engine (Chat API + Document AI):** Multilingual security copilot (`/v2/chat/completions`, `sarvam-105b` with `en-IN` / `ta-IN` / `hi-IN` + strict database citation grounding and transparent offline deterministic fallback when `SARVAM_API_KEY` is unset) and **Sarvam Document Intelligence** (`/doc-ai/v1/job/parse`) policy/audit evidence analyzer.
8. **Remediation, Evidence Vault & Audit Trail:** SLA tracking where verifying fixes slashes residual risk, stores SHA-256 verification artifacts, and writes an immutable chained log.
9. **Dashboard & Analytics:** All 8 KPIs/charts + click-through Asset-to-ISO risk chains in **React + TypeScript + Tailwind CSS**.
10. **PDF Reports, Grafana & Docker Compose Deployment:** ReportLab PDF Executive Dossier, CSV export, `/api/metrics` Prometheus telemetry, and provisioned **Grafana** dashboards (`deploy/grafana/`) over **PostgreSQL 16**.

---

## Controlled Demonstration Environment & Provenance Transparency

| Node | Role | Evidence Label |
| :--- | :--- | :--- |
| **WinSrv-Finance-01** | Simulated Windows Server 2022 VM (`10.20.14.15`) | `SAMPLE / LAB SIMULATION` |
| **Ubuntu-API-GW-01** | Simulated Ubuntu 24.04 API Gateway (`10.20.14.22`) | `SAMPLE / LAB SIMULATION` |
| **SentinelPay Test Web App** | Real localhost target (`lab/vuln_demo_app.py` on `:8099`) | **`ACTUAL SCAN EVIDENCE`** |
| **CyberSentinel GRC Core** | Integrated GRC + VAPT Platform (`:8000`) | Active Control Plane |

---

## Quick Start (Windows Localhost)

```powershell
# 1. Start both CyberSentinel GRC (port 8000) and the live Vulnerable Lab Target (port 8099)
.\start.ps1
```

Or run manually:
```powershell
pip install -r requirements.txt
cd frontend && pnpm install && pnpm run build && cd ..
uvicorn lab.vuln_demo_app:vuln_app --host 127.0.0.1 --port 8099   # terminal 1 (Live scan target)
uvicorn backend.app:app --host 127.0.0.1 --port 8000              # terminal 2 (CyberSentinel GRC UI + API)
```

Then open **`http://127.0.0.1:8000`**.

### Full Stack Docker Compose (PostgreSQL + Keycloak + App + Vuln Target)
```bash
docker compose up --build
```

### Run Automated Tests
```powershell
python -m pytest tests/test_cybersentinel.py -v
```
