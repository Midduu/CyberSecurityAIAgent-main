# CYBERGUARD AI – Intelligent Security Operations

**Project Title:** Autonomous Multi-Agent AI Framework for Cybersecurity Threat Detection, Investigation, and Incident Response.

## Architecture Overview

CYBERGUARD AI builds directly upon the existing `CyberSecurityAIAgent` LangGraph + RAG + LanceDB repository (preserved on git branch `master` and intact via `main.py` / `app_gradio.py`) and adds a full multi-page web platform on branch `feature/cyberguard-ai`:

- **Frontend (`frontend/`)**: React 18 + TypeScript + Vite + Tailwind CSS matching the light-theme pastel design palette (`#F0F2FA`, `#FFFFFF`, `#222D50`, `#E6EBFF`, `#E5EEFF`, `#DDF5F0`, `#FFF0DC`, `#FCE7ED`) with 14 dedicated routes:
  - Public: `/`, `/about`, `/login`, `/signup`
  - Authenticated: `/dashboard`, `/agents/log-monitoring`, `/agents/vulnerability-scanner`, `/agents/threat-intelligence`, `/agents/policy-checker`, `/agents/incident-response`, `/analytics`, `/reports`, `/profile`, `/settings`
- **Backend (`backend/`)**: FastAPI + Uvicorn REST API (`backend/app.py`) serving `/api/*` and the compiled SPA (`frontend/dist`).
- **Authentication & Persistence (`backend/auth/`, `backend/db/`)**: SQLite (`data/cyberguard.db`) with `scrypt` password hashing, HMAC-SHA256 signed session tokens with server-side revocation, user-scoped scan history, findings, agent execution traces, preferences, and generated PDF reports.
- **5 Specialized Agents (`agents/`)**:
  1. **Log Monitoring (`agents/log_monitor_agent.py` + `agents/ml_log_detector.py`)**: Preserves regex/threshold detection (`auth.log` + `network.log` heuristics) and adds `scikit-learn` ML anomaly detection (`RandomForestClassifier` with 70/30 stratified evaluation metrics + unsupervised `IsolationForest`).
  2. **Vulnerability Scanner (`agents/vuln_scanner_agent.py`)**: Preserves static scanning of Python/code files, `requirements.txt`, and `Dockerfile` with file/line reporting and remediation guidance.
  3. **Threat Intelligence (`agents/threat_intel_agent.py`)**: Preserves RAG over `data/knowledge_base/cve_database.json` (TF-IDF in demo mode; LanceDB + OpenRouter embeddings in live mode) with explicit offline-KB vs live-feed scope disclosure.
  4. **Security Policy Checker (`agents/policy_checker_agent.py`)**: Preserves RAG over ISO 27001, NIST CSF 2.0, and SOC 2 excerpts with standard filtering and formal-audit disclaimer.
  5. **Incident Response (`agents/incident_response_agent.py`)**: Preserves containment/remediation synthesis and adds explainable severity scoring, recovery procedures, and advisory-only safety notice.
- **Orchestration (`orchestrator.py` + `backend/services/orchestration_service.py`)**: LangGraph `StateGraph` with parallel fan-out of Log Monitoring and Vulnerability Scanner joining into Threat Intelligence -> Policy Checker -> Incident Response, recording structured per-agent execution traces.
- **PDF Reports (`backend/services/report_service.py`)**: Generates downloadable PDF reports via `fpdf2`.

## Running the Platform

```bash
# Run CYBERGUARD AI web platform (http://127.0.0.1:8000)
.\.venv\Scripts\python.exe server.py

# Run original CLI pipeline
.\.venv\Scripts\python.exe main.py

# Run automated test suite
.\.venv\Scripts\python.exe -m pytest tests\test_backend.py -v
```
