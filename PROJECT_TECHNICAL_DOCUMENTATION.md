# CYBERGUARD AI – Project Technical Documentation

**Project Title:** Autonomous Multi-Agent AI Framework for Cybersecurity Threat Detection, Investigation, and Incident Response  
**Application Name:** CYBERGUARD AI – Intelligent Security Operations  
**Repository Branch:** `feature/cyberguard-ai` (original baseline preserved on `master`)  
**Documentation Scope:** Strictly reflects the actual verified implementation in this repository. Every feature is explicitly classified as **Fully implemented**, **Partially implemented**, or **Not implemented**.

---

## Feature Implementation Status Matrix

| Area / Feature | Status | Implementation Notes |
| --- | --- | --- |
| Original CLI Pipeline (`main.py`) & Gradio UI (`app_gradio.py`) | **Fully implemented** | Verified working via `orchestrator.build_graph()` (`5/5` pytest checks include end-to-end graph execution). |
| Multi-Page React SPA & Design System (14 routes) | **Fully implemented** | Built in `frontend/src/` with Tailwind CSS light pastel palette (`#F0F2FA`, `#FFFFFF`, `#222D50`, `#E6EBFF`, `#E5EEFF`, `#DDF5F0`, `#FFF0DC`, `#FCE7ED`) and compiled to `frontend/dist/`. |
| FastAPI REST Backend & Static SPA Serving | **Fully implemented** | Implemented in `backend/app.py` and `server.py` (`uvicorn` on `127.0.0.1:8000`). |
| User Registration, Login, Logout & Session Protection | **Fully implemented** | `scrypt` password hashing + HMAC-SHA256 signed tokens backed by SQLite `sessions` table + `get_current_user` route dependency. Password reset / email verification is **Not implemented**. |
| SQLite Persistent Storage (Scans, Findings, Traces, Reports, Settings) | **Fully implemented** | 7 normalized tables in `data/cyberguard.db` (`backend/db/database.py`, `backend/db/models.py`). |
| Agent 1: Log Monitoring (Rule-Based + ML) | **Fully implemented** | Regex/threshold rules (`agents/log_monitor_agent.py`) + `scikit-learn` `RandomForestClassifier` & `IsolationForest` (`agents/ml_log_detector.py`). Supervised evaluation uses a deterministic synthetic 290-sample benchmark rather than an external labeled SOC dataset (**Partially implemented** with respect to real-world labeled ML training data). |
| Agent 2: Vulnerability Scanner (SAST + Deps + Dockerfile) | **Fully implemented** | Deterministic regex/version checks over uploaded or sample files (`agents/vuln_scanner_agent.py`). Covers `requirements.txt`, `Dockerfile`, and source files; does not parse ASTs or lockfiles (`poetry.lock`, `package-lock.json`). |
| Agent 3: Threat Intelligence (RAG CVE Lookup) | **Fully implemented** (Demo) / **Partially implemented** (Live Feeds) | Offline TF-IDF cosine RAG over `data/knowledge_base/cve_database.json` is verified. Live-mode LanceDB + OpenRouter embeddings exist in code (`agents/vector_store.py`), but **live external threat feeds / IP reputation APIs are Not implemented**, and live OpenRouter calls are unverified without an `OPENROUTER_API_KEY`. |
| Agent 4: Security Policy Checker (ISO 27001 / NIST CSF / SOC 2) | **Fully implemented** | Maps findings to per-control Markdown chunks (`agents/policy_checker_agent.py`) with selectable standards and explicit non-certification disclaimer. |
| Agent 5: Incident Response & Integrated LangGraph Orchestration | **Fully implemented** | Runs both standalone (`run_incident_response_standalone`) and integrated LangGraph fan-out/fan-in (`build_traced_graph`), with explainable severity scoring, recovery procedures, and structured execution traces. Automated destructive containment execution is intentionally **Not implemented**. |
| Analytics Dashboard & Investigation History | **Fully implemented** | SQL aggregations in `backend/db/models.py` (`get_dashboard_summary`, `get_analytics_data`) rendered in `DashboardPage.tsx` and `AnalyticsPage.tsx`. |
| Downloadable PDF Report Generation | **Fully implemented** | `fpdf2`-based PDF generator (`backend/services/report_service.py`), persisted to `data/reports/` and streamed via `/api/reports/{report_id}/download`. |
| Live LLM Mode (`OPENROUTER_API_KEY`) | **Partially implemented** | Implemented in `agents/llm_utils.py`, `agents/vector_store.py`, and pre-built `data/lancedb/` tables, but requires a valid `OPENROUTER_API_KEY` in `.env` and network access; only offline `demo` mode was executed during automated testing in this workspace. |
| Continuous Real-Time Log Monitoring / File Watcher | **Not implemented** | All CLI, Gradio, and Web UI scans are strictly point-in-time batch executions. |
| Automated Firewall/Host Containment Actions | **Not implemented** | Incident Response generates advisory plans only (no system/network mutation). |

---

## 1. Complete Project Folder Structure

Excluding generated dependency/cache folders (`.git/`, `.venv/`, `frontend/node_modules/`, `frontend/dist/`, `__pycache__/`, `.pytest_cache/`):

```text
CyberSecurityAIAgent-main/
├── .gitignore
├── CYBERGUARD_ARCHITECTURE.md
├── Cyber_Security_AI_Agent_Deck.pptx          # Original presentation artifact
├── Cyber_Security_AI_Agent_Report.docx        # Original report artifact
├── PROJECT_TECHNICAL_DOCUMENTATION.md         # This technical reference
├── README.md                                  # Original repository README
├── app_gradio.py                              # Preserved Gradio web UI (port 7862)
├── architecture_diagram.png                   # Generated LangGraph architecture diagram
├── incident_report.md                         # Output generated by main.py
├── incident_report_raw.json                   # Raw state dump generated by main.py
├── main.py                                    # Preserved CLI entry point
├── orchestrator.py                            # Preserved LangGraph StateGraph builder
├── requirements.txt                           # Python dependencies
├── server.py                                  # CyberGuard AI FastAPI + SPA entry point (port 8000)
│
├── agents/
│   ├── __init__.py
│   ├── incident_response_agent.py             # Agent 5: IR synthesis, explainable severity, recovery
│   ├── llm_utils.py                           # Demo/live mode check & OpenRouter OpenAI client
│   ├── log_monitor_agent.py                   # Agent 1: Auth & firewall log rules + standalone runner
│   ├── ml_log_detector.py                     # Agent 1 ML enhancement: RandomForest + IsolationForest
│   ├── policy_checker_agent.py                # Agent 4: Compliance RAG over ISO 27001 / NIST CSF / SOC 2
│   ├── rag_utils.py                           # Dependency-free TF-IDF + cosine similarity retriever
│   ├── state.py                               # Shared LangGraph AgentState TypedDict
│   ├── threat_intel_agent.py                  # Agent 3: CVE/advisory RAG correlation
│   ├── vector_store.py                        # LanceDB schemas, embedding, and metadata-filtered search
│   └── vuln_scanner_agent.py                  # Agent 2: Static scanner (deps, Dockerfile, source code)
│
├── backend/
│   ├── __init__.py
│   ├── app.py                                 # FastAPI app, CORS, router mounting, SPA static serving
│   ├── config.py                              # Paths, secret key management, effective mode resolution
│   ├── auth/
│   │   ├── __init__.py
│   │   └── security.py                        # scrypt hashing, HMAC session tokens, FastAPI dependency
│   ├── db/
│   │   ├── __init__.py
│   │   ├── database.py                        # SQLite schema initialization & connection context manager
│   │   └── models.py                          # CRUD operations and dashboard/analytics SQL queries
│   ├── routers/
│   │   ├── __init__.py
│   │   ├── agents_router.py                   # /api/agents/* and /api/orchestrate endpoints
│   │   ├── auth_router.py                     # /api/auth/* endpoints
│   │   └── dashboard_router.py                # /api/system/status, /api/dashboard/*, /api/analytics, /api/reports/*
│   └── services/
│       ├── __init__.py
│       ├── agent_service.py                   # Upload persistence, standalone & full scan orchestration DB writes
│       ├── orchestration_service.py           # Traced LangGraph StateGraph wrapper with timing & status
│       └── report_service.py                  # fpdf2 PDF report generator
│
├── data/
│   ├── .secret_key                            # Auto-generated runtime HMAC secret (gitignored if added)
│   ├── cyberguard.db                          # SQLite database (created on server startup)
│   ├── knowledge_base/
│   │   ├── cve_database.json                  # 13 curated CVE/advisory records
│   │   ├── ir_playbook.json                   # 8 incident-response playbook entries
│   │   └── compliance_standards/
│   │       ├── iso27001.md                    # 9 ISO/IEC 27001:2022 control excerpts
│   │       ├── nist_csf.md                    # 10 NIST CSF 2.0 control excerpts
│   │       └── soc2.md                        # 7 SOC 2 control excerpts
│   ├── lancedb/                               # Pre-embedded LanceDB tables (cve_docs, compliance_docs, playbook_docs)
│   ├── sample_logs/
│   │   ├── app.log                            # 3-line syslog-style sample
│   │   ├── auth.log                           # 16-line SSH + sudo attack scenario
│   │   └── network.log                        # 15-line firewall scan + exfiltration scenario
│   └── target_system/
│       ├── Dockerfile                         # Intentionally vulnerable container manifest
│       ├── app.py                             # Vulnerable Flask app (hardcoded secrets, SQLi)
│       ├── db.py                              # Vulnerable SQL string concatenation helper
│       └── requirements.txt                   # Outdated vulnerable dependencies
│
├── frontend/
│   ├── index.html
│   ├── package.json
│   ├── package-lock.json
│   ├── postcss.config.js
│   ├── tailwind.config.js
│   ├── tsconfig.json
│   ├── vite.config.ts
│   └── src/
│       ├── App.tsx                            # React Router v6 route table (14 routes)
│       ├── index.css                          # Tailwind entry & .cg-card styling
│       ├── main.tsx                           # ReactDOM root
│       ├── api/client.ts                      # Typed fetch client + Bearer/cookie auth + PDF blob download
│       ├── components/
│       │   ├── Layout.tsx                     # Page shell (#F0F2FA background, Navbar, footer)
│       │   ├── Navbar.tsx                     # Top navigation bar (public & authenticated views)
│       │   ├── ProtectedRoute.tsx             # Auth guard redirecting unauthenticated users to /login
│       │   └── SeverityBadge.tsx              # Pastel severity pill badges
│       ├── context/AuthContext.tsx            # Global user, settings, systemStatus & auth actions
│       ├── pages/
│       │   ├── AboutPage.tsx                  # /about
│       │   ├── AnalyticsPage.tsx              # /analytics
│       │   ├── DashboardPage.tsx              # /dashboard
│       │   ├── IncidentResponsePage.tsx       # /agents/incident-response
│       │   ├── LandingPage.tsx                # /
│       │   ├── LogMonitoringPage.tsx          # /agents/log-monitoring
│       │   ├── LoginPage.tsx                  # /login
│       │   ├── PolicyCheckerPage.tsx          # /agents/policy-checker
│       │   ├── ProfilePage.tsx                # /profile
│       │   ├── ReportsPage.tsx                # /reports
│       │   ├── SettingsPage.tsx               # /settings
│       │   ├── SignupPage.tsx                 # /signup
│       │   ├── ThreatIntelPage.tsx            # /agents/threat-intelligence
│       │   └── VulnerabilityScannerPage.tsx   # /agents/vulnerability-scanner
│       └── types/index.ts                     # TypeScript interfaces
│
├── scripts/
│   └── generate_architecture_diagram.py       # Matplotlib diagram script
│
└── tests/
    └── test_backend.py                        # Pytest integration suite (5 test functions)
```

---

## 2. Technology Stack and Dependencies

### Python Backend & AI Environment (`.venv`, Python `3.11.18`)
Declared in `requirements.txt`:

| Package | Role in Project | Status |
| --- | --- | --- |
| `langgraph>=1.0.0`, `langchain-core>=0.3.0` | Multi-agent `StateGraph` orchestration (`orchestrator.py`, `backend/services/orchestration_service.py`) | **Fully implemented** |
| `fastapi>=0.115.0`, `uvicorn>=0.30.0`, `python-multipart>=0.0.9` | REST API, file uploads, CORS, SPA serving (`backend/app.py`, `server.py`) | **Fully implemented** |
| `scikit-learn>=1.5.0` | `RandomForestClassifier` + `IsolationForest` ML anomaly detection (`agents/ml_log_detector.py`) | **Fully implemented** |
| `fpdf2>=2.8.0` | Downloadable PDF security report generation (`backend/services/report_service.py`) | **Fully implemented** |
| `lancedb>=0.25.0`, `pyarrow>=25.0.0`, `openai>=1.0.0`, `python-dotenv>=1.0.0` | Live-mode vector store, OpenRouter embeddings (`openai/text-embedding-3-small`), and LLM calls (`openai/gpt-4o-mini` default) | **Partially implemented** (code & local tables exist; live network execution requires `OPENROUTER_API_KEY`) |
| `gradio>=6.0.0`, `pandas>=2.0.0` | Preserved standalone Gradio UI (`app_gradio.py`) | **Fully implemented** |
| `pytest>=8.0.0` | Automated backend & orchestration test suite (`tests/test_backend.py`) | **Fully implemented** |
| `matplotlib>=3.8.0` | Architecture diagram generation script (`scripts/generate_architecture_diagram.py`) | **Fully implemented** |

### Frontend (`frontend/package.json`)
| Package | Version | Role |
| --- | --- | --- |
| `react`, `react-dom` | `^18.3.1` | SPA UI rendering |
| `react-router-dom` | `^6.28.0` | Client-side routing across 14 pages |
| `lucide-react` | `^0.460.0` | Icons across workspace cards and navigation |
| `tailwindcss`, `postcss`, `autoprefixer` | `^3.4.15` / `^8.4.49` / `^10.4.20` | Utility styling & pastel design tokens |
| `typescript`, `vite`, `@vitejs/plugin-react` | `^5.6.3` / `vite` / `^4.3.4` | Type checking and production build (`frontend/dist/`) |

---

## 3. Frontend Architecture and Page Routing

- **Entry & Router (`frontend/src/App.tsx`):** Wraps the application in `AuthProvider` (`frontend/src/context/AuthContext.tsx`) and `BrowserRouter`.
- **Layout & Styling (`frontend/src/components/Layout.tsx`, `frontend/src/index.css`):** Light theme using `#F0F2FA` page background, `#FFFFFF` cards (`.cg-card`, `22px` border radius, soft shadow), `#222D50` primary navy, and pastel accent badges (`#E6EBFF`, `#E5EEFF`, `#DDF5F0`, `#FFF0DC`, `#FCE7ED`).
- **API Client (`frontend/src/api/client.ts`):** Sends `Authorization: Bearer <token>` (from `localStorage` key `cyberguard_token`) and `credentials: 'include'` (for the `HttpOnly` cookie), plus `downloadReportBlob()` for authenticated PDF downloads.
- **Route Protection (`frontend/src/components/ProtectedRoute.tsx`):** Waits for `/api/auth/me` verification on load and redirects unauthenticated visitors to `/login`.

### Complete Route Table (14 Routes — **Fully implemented**)

| Route | Access | Component | Purpose |
| --- | --- | --- | --- |
| `/` | Public | `LandingPage` | Hero banner, 6 workspace preview cards, capability overview |
| `/about` | Public | `AboutPage` | LangGraph architecture overview, demo/live disclosure, scope guarantees |
| `/login` | Public | `LoginPage` | Email/password login form |
| `/signup` | Public | `SignupPage` | Registration form (name, email, password, role, organization) |
| `/dashboard` | Protected | `DashboardPage` | Command Centre KPIs, 6 workspace cards, recent investigations, agent activity summary |
| `/agents/log-monitoring` | Protected | `LogMonitoringPage` | Agent 1 upload/sample execution, rule detections, suspicious IPs, ML evaluation |
| `/agents/vulnerability-scanner` | Protected | `VulnerabilityScannerPage` | Agent 2 upload/sample scan, file/line findings, remediation guidance |
| `/agents/threat-intelligence` | Protected | `ThreatIntelPage` | Agent 3 CVE/IP/text search or linked scan investigation |
| `/agents/policy-checker` | Protected | `PolicyCheckerPage` | Agent 4 selectable ISO 27001 / NIST CSF / SOC 2 compliance assessment |
| `/agents/incident-response` | Protected | `IncidentResponsePage` | Agent 5 standalone synthesis + integrated 5-agent LangGraph runner, trace table, PDF export |
| `/analytics` | Protected | `AnalyticsPage` | Severity bars, vulnerability categories, agent stats, daily trends, scan detail inspector |
| `/reports` | Protected | `ReportsPage` | Generate PDF from any saved scan and download existing PDF reports |
| `/profile` | Protected | `ProfilePage` | View email and update full name, role, and organization |
| `/settings` | Protected | `SettingsPage` | Configure preferred mode (`demo`/`live`), default standards, and ML toggle |

---

## 4. Backend Architecture and API Endpoints

- **Server Bootstrap (`server.py`, `backend/app.py`):** Starts Uvicorn on `127.0.0.1:8000`. FastAPI `lifespan` initializes SQLite (`init_db()`) and ensures `data/uploads/` and `data/reports/` exist.
- **SPA Fallback (`backend/app.py::serve_spa`):** Mounts `/assets` from `frontend/dist/assets` and serves `frontend/dist/index.html` for all non-`/api/*` paths, allowing direct browser refresh on any React route.

### Implemented Endpoints

| Method & Path | Router | Auth | Function |
| --- | --- | --- | --- |
| `POST /api/auth/signup` | `auth_router.py` | Public | `signup` — validates email, hashes password (`scrypt`), creates user + default settings, sets cookie & returns token |
| `POST /api/auth/login` | `auth_router.py` | Public | `login` — verifies password, creates session token & sets `HttpOnly` cookie |
| `POST /api/auth/logout` | `auth_router.py` | Token/Cookie | `logout` — deletes session from SQLite `sessions` and clears cookie |
| `GET /api/auth/me` | `auth_router.py` | Required | `me` — returns authenticated user + settings |
| `PUT /api/auth/profile` | `auth_router.py` | Required | `update_profile` — updates `full_name`, `role`, `organization` |
| `GET /api/auth/settings` | `auth_router.py` | Required | `get_settings` — retrieves user preferences |
| `PUT /api/auth/settings` | `auth_router.py` | Required | `save_settings` — persists `preferred_mode`, `default_standards`, `include_ml_detection` |
| `POST /api/agents/log-monitoring` | `agents_router.py` | Required | `run_log_monitoring` — validates `.log`/`.txt` uploads, runs `execute_log_monitoring` |
| `POST /api/agents/vulnerability-scanner` | `agents_router.py` | Required | `run_vulnerability_scanner` — validates code/manifest uploads, runs `execute_vulnerability_scan` |
| `POST /api/agents/threat-intelligence` | `agents_router.py` | Required | `run_threat_intelligence` — queries KB or linked `scan_id` via `execute_threat_intelligence` |
| `POST /api/agents/policy-checker` | `agents_router.py` | Required | `run_policy_checker` — maps findings to selected standards via `execute_policy_checker` |
| `POST /api/agents/incident-response` | `agents_router.py` | Required | `run_incident_response` — generates IR plan via `execute_incident_response` |
| `POST /api/orchestrate` | `agents_router.py` | Required | `run_orchestration` — runs full 5-agent LangGraph pipeline via `execute_full_orchestration` |
| `GET /api/system/status` | `dashboard_router.py` | Public | `system_status` — returns app version, `default_mode`, `openrouter_configured`, `analysis_scope` |
| `GET /api/dashboard/summary` | `dashboard_router.py` | Required | `dashboard_summary` — totals, recent scans, agent activity summary |
| `GET /api/analytics` | `dashboard_router.py` | Required | `analytics` — severity/category distributions, agent stats, daily trends, history |
| `GET /api/scans` | `dashboard_router.py` | Required | `scans` — lists user's saved scans |
| `GET /api/scans/{scan_id}` | `dashboard_router.py` | Required | `scan_detail` — full scan payload, findings, and execution traces |
| `GET /api/reports` | `dashboard_router.py` | Required | `reports` — lists generated PDF reports |
| `POST /api/reports/generate/{scan_id}` | `dashboard_router.py` | Required | `generate_report` — creates PDF report file and DB row |
| `GET /api/reports/{report_id}/download` | `dashboard_router.py` | Required | `download_report` — streams PDF with `application/pdf` content type |

---

## 5. Authentication and Database Implementation

### Authentication (`backend/auth/security.py`) — **Fully implemented**
- **Password Hashing:** `hash_password()` generates a 16-byte random salt (`secrets.token_bytes(16)`) and computes `hashlib.scrypt(..., n=16384, r=8, p=1, dklen=32)`, stored as `scrypt$<salt_b64>$<dk_b64>`. `verify_password()` uses constant-time `hmac.compare_digest()`.
- **Session Tokens:** `create_session_token()` inserts a row into SQLite `sessions` with a 7-day TTL (`SESSION_TTL_HOURS = 168`) and signs a base64 JSON payload (`tid`, `uid`, `exp`) using HMAC-SHA256 with `get_secret_key()` (loaded from `CYBERGUARD_SECRET_KEY` env var or persisted in `data/.secret_key`).
- **Token Verification & Revocation:** `verify_session_token()` validates the HMAC signature, checks the `sessions` table and expiration timestamp, and loads the user record. `revoke_session_token()` deletes the session row on logout.
- **Route Guard:** `get_current_user()` extracts the token from `Authorization: Bearer <token>` or the `cyberguard_token` cookie and raises HTTP `401` if missing, invalid, or expired.

### SQLite Database (`backend/db/database.py`, `backend/db/models.py`) — **Fully implemented**
Initialized in `data/cyberguard.db` with `PRAGMA foreign_keys = ON`:

1. `users`: `id`, `full_name`, `email` (UNIQUE), `password_hash`, `role`, `organization`, `created_at`
2. `sessions`: `token_id` (PK), `user_id` (FK -> `users`), `expires_at`, `created_at`
3. `user_settings`: `user_id` (PK/FK -> `users`), `preferred_mode`, `default_standards_json`, `include_ml_detection`, `updated_at`
4. `scans`: `id`, `user_id`, `scan_type` (`standalone`/`orchestrated`), `agent_name`, `mode`, `overall_severity`, `priority_score`, `title`, `summary`, `events_count`, `vulns_count`, `input_summary`, `payload_json`, `created_at`
5. `findings`: `id`, `scan_id` (FK -> `scans`), `user_id`, `agent_name`, `category`, `finding_type`, `severity`, `source_or_component`, `description`, `evidence_json`, `created_at`
6. `agent_traces`: `id`, `scan_id` (FK -> `scans`), `agent_name`, `task_description`, `status`, `findings_count`, `started_at`, `completed_at`, `duration_ms`, `error`, `parallel_group`
7. `reports`: `id`, `scan_id` (FK -> `scans`), `user_id`, `title`, `file_path`, `overall_severity`, `created_at`

---

## 6. Five AI Agents and Their Responsibilities

1. **Agent 1 – Log Monitoring (`agents/log_monitor_agent.py`, `agents/ml_log_detector.py`):** Parses SSH/auth and firewall log lines, detects brute-force attacks, brute-force-then-success compromises, post-compromise privilege escalation, port scans, and large outbound transfers; optionally runs ML anomaly scoring.
2. **Agent 2 – Vulnerability Scanner (`agents/vuln_scanner_agent.py`):** Performs static analysis on `requirements.txt` pinned versions, `Dockerfile` security hygiene, and source code files (hardcoded secrets, SQL string concatenation); in live mode, grounds each finding against the CVE LanceDB table.
3. **Agent 3 – Threat Intelligence (`agents/threat_intel_agent.py`):** Correlates upstream findings or user-submitted CVE IDs / threat descriptions / IP queries against `data/knowledge_base/cve_database.json` using RAG.
4. **Agent 4 – Security Policy Checker (`agents/policy_checker_agent.py`):** Maps security findings against `ISO27001`, `NIST_CSF`, and `SOC2` Markdown control excerpts via RAG and generates gap recommendations.
5. **Agent 5 – Incident Response (`agents/incident_response_agent.py`):** Computes overall severity and explainable priority rules, correlates findings into immediate containment, remediation, recovery procedures, and policy recommendations.

---

## 7. How Each Agent Receives and Processes Input

- **Agent 1 (`log_monitor_agent.py`):**
  - Integrated mode: `run(state)` reads `state["log_paths"]` via `_read_lines()` (supports files or walking directories for `.log`/`.txt`).
  - Standalone API: `POST /api/agents/log-monitoring` receives multipart `UploadFile` items saved to a temporary `data/uploads/logs_<uuid>/` directory (or `DEFAULT_LOG_PATHS` when `use_sample=true`), calls `analyze_logs_standalone()`, and cleans up the upload directory in `finally`.
- **Agent 2 (`vuln_scanner_agent.py`):**
  - Integrated mode: `run(state)` reads `state["target_system_dir"]` (directory, `requirements.txt`, `Dockerfile`, or single source file).
  - Standalone API: `POST /api/agents/vulnerability-scanner` saves uploaded code/manifests to `data/uploads/target_<uuid>/` (or uses `DEFAULT_TARGET_DIR`), runs `scan_target_standalone()`, extracts `file` and `line_number` via `_extract_file_and_line()`, attaches remediation via `_remediation_for_finding()`, and cleans up the upload folder.
- **Agent 3 (`threat_intel_agent.py`):**
  - Integrated mode: `run(state)` consumes `state["detected_events"]` and `state["vuln_findings"]`.
  - Standalone API: `POST /api/agents/threat-intelligence` accepts JSON `{query_text, cve_id, suspicious_ip, findings, scan_id, mode}`. If `scan_id` is supplied, `_findings_from_scan()` loads that scan's saved events and vulnerabilities from SQLite and passes them to `investigate_threat_standalone()`.
- **Agent 4 (`policy_checker_agent.py`):**
  - Integrated mode: `run(state)` combines `detected_events` and `vuln_findings` from `AgentState`.
  - Standalone API: `POST /api/agents/policy-checker` accepts `{standards, findings, scan_id, use_sample_findings, mode}`, filters loaded control documents to `selected` standards (`check_compliance_standalone()`), and returns control details per finding.
- **Agent 5 (`incident_response_agent.py`):**
  - Integrated mode: `run(state)` reads `detected_events`, `vuln_findings`, `threat_matches`, and `policy_gaps`.
  - Standalone API: `POST /api/agents/incident-response` accepts `{events, findings, threat_matches, policy_gaps, scan_id, use_sample_data, mode}` and calls `run_incident_response_standalone()`.

---

## 8. Algorithms and Detection Rules Used by Each Agent

### Agent 1 (`agents/log_monitor_agent.py`)
- **Thresholds & Constants:** `FAILED_THRESHOLD = 3`, `PORT_SCAN_THRESHOLD = 5`, `EXFIL_BYTES_THRESHOLD = 50_000_000` (50 MB), `INTERNAL_PREFIXES = ("10.", "192.168.", "172.16.", "8.8.8.8")`.
- **Regex Rules:**
  - `FAILED_RE`: Matches `<ts> sshd[<pid>]: Failed password for <user> from <ip> port` -> accumulates failures per IP.
  - `ACCEPTED_PW_RE`: If `len(prior_failures) >= 3` for that IP -> emits `brute_force_then_success` (`CRITICAL`), flags `ip` and `user`.
  - `SUDO_RE`: Matches `sudo[<pid>]: <user> : ...COMMAND=<cmd>`. If `user` is in `flagged_users` -> emits `privilege_escalation` (`CRITICAL`).
  - Unsuccessful brute-force loop: Any IP with `>= 3` failed attempts and no successful login -> emits `brute_force_attempt` (`HIGH`).
  - `FIREWALL_DENY_RE`: Collects denied destination ports per source IP. If `len(distinct_ports) >= 5` -> emits `port_scan` (`HIGH`).
  - `FIREWALL_ALLOW_RE`: Extracts `bytes=<nbytes>`. If `nbytes >= 50_000_000` and destination IP does not start with `INTERNAL_PREFIXES` -> emits `possible_data_exfiltration` (`CRITICAL`).
  - Note: Lines matching `Accepted publickey` (`ACCEPTED_KEY_RE`) or non-matching lines (such as `data/sample_logs/app.log` without PID brackets in `sshd:`) are ignored by the strict regexes.

### Agent 2 (`agents/vuln_scanner_agent.py`)
- **Dependency Baseline (`scan_requirements`):** Parses `pkg==version` and compares numeric version tuples via `_parse_version()` against `KNOWN_VULNERABLE_PACKAGES`: `flask < 1.1.0`, `requests < 2.20.0`, `pyyaml < 5.2`, `jinja2 < 2.10.1` (`HIGH`, `vulnerable_dependency`). Note: `>=`, `~=`, or unpinned lines without `==` are skipped.
- **Dockerfile Checks (`scan_dockerfile`):**
  - `FROM` matching `:18.04`, `:16.04`, or `:latest` -> `outdated_base_image` (`MEDIUM`).
  - Missing `USER` directive -> `container_runs_as_root` (`MEDIUM`).
  - `ENV` line matching `SECRET_PATTERN` (`(API_KEY|SECRET|PASSWORD|TOKEN)\s*[:=]\s*["']([A-Za-z0-9_\-!]{6,})["']`) -> `hardcoded_secret` (`HIGH`).
- **Source Code Checks (`scan_source`, `scan_source_tree`):** Scans `.py`, `.js`, `.ts`, `.java`, `.go`, `.rb`, `.php` line-by-line:
  - `SECRET_PATTERN.search(line)` -> `hardcoded_secret` (`HIGH`, `component: "<file>:<line>"`).
  - `"+ username" in line or ("SELECT" in line.upper() and "+" in line)` -> `sql_injection_risk` (`HIGH`, `component: "<file>:<line>"`). (Note: `SQL_CONCAT_PATTERN` and `SQL_FSTRING_CONCAT_PATTERN` are compiled at module top, while `scan_source()` uses the string check above.)

### Agents 3, 4 & 5 Algorithms
- **Agent 3 & 4 Retrieval:** Ranked cosine similarity over TF-IDF vectors (`TfidfRetriever.retrieve`, demo mode) or LanceDB L2/cosine nearest-neighbor search (`vector_store.search_cve` / `search_compliance`, live mode). Exact CVE ID lookup in `investigate_threat_standalone()` checks `entries_by_id` first before falling back to RAG.
- **Agent 5 Synthesis:** In demo mode, `_immediate_actions()` and `_remediation_actions()` sort findings by `SEVERITY_ORDER` and apply deterministic action templates by finding type, paired with `calculate_explainable_severity()` and `generate_recovery_procedures()`. In live mode, `_retrieve_playbook_matches()` queries `playbook_docs` once per distinct finding type and calls `call_llm(..., json_mode=True)` to generate tailored JSON actions.

---

## 9. Machine-Learning Models Implemented (`agents/ml_log_detector.py`)

ML anomaly detection is **Fully implemented** as an enhancement to Agent 1 (`run_ml_analysis(lines)`):

1. **Feature Extraction (`extract_features(lines)`):** Builds a 12-dimensional numeric feature vector (`FEATURE_NAMES`) per recognized auth/firewall log line:
   - Binary event indicators: `is_failed_auth`, `is_accepted_pw`, `is_accepted_key`, `is_sudo`, `is_priv_cmd` (checks `/bin/bash`, `useradd`, `usermod`, `passwd`, `chmod`), `is_fw_deny`, `is_fw_allow`, `is_external_ip`
   - Quantitative/contextual features: `log_bytes` ($\ln(1 + \text{bytes})$), `dst_port_norm` (`port / 65535`), `ip_fail_count` (per-IP total failures across batch), `ip_deny_ports` (distinct denied ports per source IP across batch)
2. **Supervised Model (`RandomForestClassifier`):**
   - `n_estimators=60, max_depth=6, random_state=42`, trained in `_train_and_evaluate_classifier()` on `_build_benchmark_dataset()` (290 deterministic synthetic samples: 160 benign, 130 anomalous across brute force, compromise, privilege escalation, port scan, exfiltration) with a `70/30` stratified `train_test_split` (`train_samples=203`, `test_samples=87`).
   - Evaluates real held-out `accuracy`, `precision`, `recall`, `f1_score`, `confusion_matrix`, and top 6 `feature_importances_` (cached via `get_classifier_and_metrics()`).
   - **Limitation:** Because the labeled benchmark dataset is synthetic, high evaluation scores (>0.80 verified in `tests/test_backend.py`) measure performance on synthetic feature distributions matching the project's log schema rather than an external production dataset.
3. **Unsupervised Outlier Model (`IsolationForest`):**
   - When `len(X) >= 5`, fits `IsolationForest(contamination=0.25, random_state=42)` directly on the uploaded log batch's feature matrix `X`, flagging outliers (`iso_preds == -1`) and reporting `-decision_function(X)` as `isolation_score`.
   - Lines flagged by either `RandomForestClassifier` (`pred == 1`) or `IsolationForest` (`pred == -1`) are returned with severity derived from `rf_prob` (`>= 0.85` -> `CRITICAL`, `>= 0.55` -> `HIGH`, else `MEDIUM`).

---

## 10. RAG Implementation and Knowledge-Base Structure

Two parallel retrieval implementations share the same source corpora:

### Knowledge Bases (`data/knowledge_base/`)
1. `cve_database.json`: JSON array of 13 entries (`id`, `affected_software`, `affected_versions`, `cvss`, `severity`, `summary`, `keywords`, `published`), including real CVEs (`CVE-2023-38408`, `CVE-2019-20477`, etc.) and general advisories (`CVE-2022-40023`, `ADVISORY-HARDCODED-SECRETS`, `ADVISORY-SQL-CONCAT`).
2. `compliance_standards/*.md`:
   - `iso27001.md`: 9 control excerpts (`A.5.7`, `A.5.24`, `A.5.30`, `A.8.8`, `A.8.9`, `A.8.16`, `A.8.24`, `A.8.28`, `A.9.4.2`)
   - `nist_csf.md`: 10 control excerpts (`GV.RM`, `ID.AM`, `ID.RA`, `PR.AA`, `PR.PS`, `PR.DS`, `DE.CM`, `DE.AE`, `RS.MA`, `RC.RP`)
   - `soc2.md`: 7 control excerpts (`CC6.1`, `CC6.6`, `CC6.8`, `CC7.2`, `CC7.3`, `CC7.4`, `C1.1`)
   - Chunked one control per `Document` via `CONTROL_ID_RE` in `_chunk_markdown()`.
3. `ir_playbook.json`: 8 playbook entries (`id`, `category`, `title`, `summary`, `keywords`, `immediate_actions`, `remediation_actions`).

### Retrieval Backends
- **Demo Mode (`agents/rag_utils.py` — Fully implemented):** `TfidfRetriever` tokenizes text with `[a-z0-9]+`, computes smoothed IDF $\ln\left(\frac{1+N}{1+df}\right)+1.0$, normalizes TF-IDF vectors, and returns top-$k$ positive cosine-similarity matches (`score > 0`).
- **Live Mode (`agents/vector_store.py`, `agents/llm_utils.py` — Partially implemented / unverified without API key):** Embeds texts using `openai/text-embedding-3-small` (1536 dims) via OpenRouter, persists LanceDB tables (`cve_docs`, `compliance_docs`, `playbook_docs`) in `data/lancedb/` (pre-populated `.lance` files exist in the repo), and runs vector similarity search with SQL metadata filters (`severity != 'LOW'`, `affected_software LIKE '%<pkg>%'`, `standard = '<std>'`, `category = '<cat>'`).

---

## 11. LangGraph Agent Orchestration and Execution Flow

Both `orchestrator.py::build_graph()` and `backend/services/orchestration_service.py::build_traced_graph()` construct the identical LangGraph `StateGraph` topology:

```text
                START
               /     \
     log_monitor     vuln_scanner       (concurrent fan-out super-step)
               \     /
             threat_intel               (fan-in barrier: runs after both finish)
                  |
            policy_checker
                  |
           incident_response
                  |
                 END
```

- **Concurrent State Merging (`agents/state.py`, `orchestration_service.py`):** Because `log_monitor` and `vuln_scanner` run in the same super-step, `trace: Annotated[list[str], operator.add]` and `execution_traces: Annotated[list[dict[str, Any]], operator.add]` use LangGraph's `operator.add` reducer so parallel updates append rather than overwrite.
- **Execution Trace Instrumentation (`_make_traced_node`):** Wraps each agent node to record `agent_name`, `task_description`, `status` (`completed` or `error`), `findings_count`, `started_at`, `completed_at`, `duration_ms`, `error`, and `parallel_group` (`concurrent-fanout` vs `fan-in-sequential`), catching exceptions per node without crashing the entire trace capture.

---

## 12. How Findings Are Generated

1. **Log Events (`detected_events`):** Created in `analyze_auth_log()` and `analyze_network_log()` as dicts containing `type`, `severity`, `source_ip`, `description`, and `evidence` (matched log lines/timestamps). `analyze_logs_standalone()` enriches each with `timestamp`.
2. **Vulnerability Findings (`vuln_findings`):** Created in `scan_requirements()`, `scan_dockerfile()`, and `scan_source()` as dicts containing `type`, `severity`, `component`, `description` (plus `version` for dependencies). `scan_target_standalone()` enriches each with `file`, `line_number`, and `remediation`.
3. **Threat & Compliance Outputs (`threat_matches`, `policy_gaps`):** Generated per upstream event/finding by querying the RAG retriever/vector store and attaching `matched_cves`/`matched_controls`, `analysis`, and `recommendation`.
4. **Database Normalization (`backend/services/agent_service.py`):** When any standalone or orchestrated scan completes, `save_scan_record()` flattens findings into the `findings` table (`category`: `log_event`, `vulnerability`, `threat_intel`, `compliance`, or `incident_action`) while also storing the full structured payload in `scans.payload_json`.

---

## 13. How Severity Levels Are Calculated

1. **Per-Finding Severity (Hardcoded Rules):**
   - `CRITICAL`: `brute_force_then_success`, `privilege_escalation`, `possible_data_exfiltration`
   - `HIGH`: `brute_force_attempt`, `port_scan`, `vulnerable_dependency`, `hardcoded_secret`, `sql_injection_risk`
   - `MEDIUM`: `outdated_base_image`, `container_runs_as_root`
   - ML Anomaly Severity (`ml_log_detector.py`): `rf_prob >= 0.85` -> `CRITICAL`; `>= 0.55` -> `HIGH`; else `MEDIUM`.
2. **Overall Incident Severity (`_overall_severity` in `agents/incident_response_agent.py`):** Picks the highest severity (`min` by `SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}`) across all `detected_events` and `vuln_findings` (`"INFO"` if empty).
3. **Explainable Priority Score (`calculate_explainable_severity` in `agents/incident_response_agent.py`):**
   - Weights: `CRITICAL = 25`, `HIGH = 12`, `MEDIUM = 5`, `LOW = 2`, `INFO = 0`.
   - `raw_weighted_score = sum(count[s] * weight[s])`, `priority_score = min(100, raw_weighted_score)`.
   - Priority labels: `CRITICAL` -> `P1 - Immediate`, `HIGH` -> `P2 - Urgent`, `MEDIUM` -> `P3 - Scheduled`, `LOW` -> `P4 - Advisory`.
   - Appends human-readable `rules_triggered` (severity escalation rules + kill-chain rule when `brute_force_then_success` and `privilege_escalation` co-occur + exfiltration isolation rule).

---

## 14. How Results Are Stored and Retrieved

- **CLI Mode (`main.py`):** Writes human-readable Markdown to `incident_report.md` and raw JSON state to `incident_report_raw.json`.
- **Web Platform (`backend/db/models.py`):**
  - Every agent/orchestrator execution calls `save_scan_record()`, inserting into `scans`, `findings`, and `agent_traces` scoped to `user_id`.
  - Retrieval endpoints query strictly by `WHERE user_id = ?` (`list_user_scans`, `get_scan_detail`, `get_dashboard_summary`, `get_analytics_data`, `list_user_reports`, `get_report_by_id`), enforcing per-user data isolation.

---

## 15. Report-Generation Implementation

Implemented in `backend/services/report_service.py` using `fpdf2` (**Fully implemented**):
- `generate_pdf_report(scan_id, user)` loads the user-owned scan (`get_scan_detail`), constructs a `CyberGuardPDF` document (`#222D50` navy header, `#E6EBFF` lavender section bars, automatic page breaks), sanitizes Unicode characters via `_safe_text()` for Latin-1 built-in Helvetica fonts, and wraps long strings with `WrapMode.CHAR`.
- Renders 7 sections: (1) Scan Details & Executive Overview + Explainable Severity Rules, (2) Detected Security Events + Evidence, (3) Static Vulnerability Findings + Remediation, (4) Threat Intelligence Correlations, (5) Compliance & Policy Observations + Disclaimer, (6) Recommended Incident Response Actions (Containment, Remediation, Recovery, Policy), and (7) Multi-Agent Execution Trace.
- Saves the file under `data/reports/cyberguard_scan_<id>_<timestamp>_<hex>.pdf`, records it in SQLite `reports`, and serves it via `FileResponse(..., media_type="application/pdf")` at `GET /api/reports/{report_id}/download`.

---

## 16. Existing Limitations and Incomplete Features

1. **Point-in-Time Analysis Only:** No continuous log tailing, file watcher, or SIEM stream ingestion exists.
2. **Regex & Static Pattern Scope:** `log_monitor_agent.py` targets OpenSSH (`sshd`, `sudo`) and `firewall: ALLOW/DENY TCP` formats; arbitrary log schemas yield zero rule detections. `vuln_scanner_agent.py` relies on regex/string heuristics and a 4-package `KNOWN_VULNERABLE_PACKAGES` table rather than AST taint analysis or full PyPI CVE feeds.
3. **Synthetic ML Benchmark & Batch-Fitted Outlier Detector:** `ml_log_detector.py` evaluates its `RandomForestClassifier` on a 290-sample synthetic dataset (not real-world SOC telemetry), and `IsolationForest` requires at least 5 parsed lines and assumes `contamination=0.25`.
4. **Curated Offline Knowledge Bases:** `cve_database.json` (13 records), `compliance_standards/` (26 excerpts), and `ir_playbook.json` (8 entries) are compact demonstration corpora; no live external threat-intel or IP-reputation API is integrated.
5. **Live LLM Mode Unverified Locally Without Key:** Live OpenRouter/LanceDB execution requires setting `OPENROUTER_API_KEY` in `.env` and outbound internet access. Without a key, `get_effective_mode()` falls back safely to `demo` mode.
6. **Authentication Enhancements Not Implemented:** Password reset, email verification, OAuth/SSO, and role-based admin/analyst permission separation are not implemented.
7. **Single-Process SQLite Storage:** Suitable for MCA demonstration/single-host deployment, not multi-instance horizontal scaling.

---

## 17. Instructions for Running the Application

### Prerequisites
- Python 3.11 virtual environment at `.venv` (dependencies installed from `requirements.txt`)
- Node.js + npm (only needed if rebuilding `frontend/dist/`)

### 1. Run the Full CYBERGUARD AI Web Platform (FastAPI + React SPA)
```powershell
.\.venv\Scripts\python.exe server.py
```
Open **http://127.0.0.1:8000** in your browser. Register an account at `/signup`, sign in, and explore `/dashboard` and all 5 agent workspaces.

*(Optional Frontend Rebuild)*:
```powershell
cd frontend
npm install
npm run build
```

### 2. Run the Original CLI Pipeline
```powershell
.\.venv\Scripts\python.exe main.py
```
Outputs `incident_report.md` and `incident_report_raw.json`.

### 3. Run the Original Gradio UI
```powershell
.\.venv\Scripts\python.exe app_gradio.py
```
Open **http://127.0.0.1:7862**.

### 4. Run Automated Tests
```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_backend.py -v
```
Verifies the preserved LangGraph pipeline, auth/session revocation, file uploads, ML metrics, all 5 agents, integrated orchestration traces, SQLite persistence, and PDF report generation/download.

### 5. Optional Live Mode Configuration
Create a `.env` file in the project root:
```env
OPENROUTER_API_KEY=sk-or-...your-key...
OPENROUTER_MODEL=openai/gpt-4o-mini
```
