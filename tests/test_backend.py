"""
test_backend.py
---------------
Comprehensive automated tests for CyberGuard AI:
  - Preserved LangGraph orchestrator compatibility
  - Authentication (signup, login, logout, protected routes)
  - All 5 independent agents (uploads, execution, error handling)
  - Integrated multi-agent orchestration & execution traces
  - SQLite persistence, dashboard, analytics
  - Downloadable PDF report generation
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import backend.config as cfg
    import backend.db.database as db_mod
    import backend.services.agent_service as agent_svc
    import backend.services.report_service as report_svc

    test_db = tmp_path / "test_cyberguard.db"
    test_uploads = tmp_path / "uploads"
    test_reports = tmp_path / "reports"

    monkeypatch.setattr(cfg, "DB_PATH", test_db)
    monkeypatch.setattr(cfg, "UPLOAD_DIR", test_uploads)
    monkeypatch.setattr(cfg, "REPORT_DIR", test_reports)
    monkeypatch.setattr(db_mod, "DB_PATH", test_db)
    monkeypatch.setattr(agent_svc, "UPLOAD_DIR", test_uploads)
    monkeypatch.setattr(report_svc, "REPORT_DIR", test_reports)
    monkeypatch.setenv("CYBERGUARD_SECRET_KEY", "test-secret-key-for-pytest-only")

    db_mod.init_db(test_db)

    from backend.app import app

    with TestClient(app) as tc:
        yield tc


def _signup_and_headers(client: TestClient, email: str = "analyst@cyberguard.ai") -> dict[str, str]:
    res = client.post(
        "/api/auth/signup",
        json={
            "full_name": "Madiha Kulsum",
            "email": email,
            "password": "StrongPassword123!",
            "role": "SOC Analyst",
            "organization": "MCA Project Lab",
        },
    )
    assert res.status_code == 201, res.text
    token = res.json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_preserved_original_langgraph_pipeline():
    from main import build_initial_state
    from orchestrator import build_graph

    graph = build_graph()
    final_state = graph.invoke(build_initial_state())
    assert final_state["overall_severity"] == "CRITICAL"
    assert len(final_state["detected_events"]) == 6
    assert len(final_state["vuln_findings"]) == 11
    assert len(final_state["threat_matches"]) == 17
    assert len(final_state["policy_gaps"]) == 17
    assert len(final_state["trace"]) == 5


def test_auth_flow_and_protected_routes(client: TestClient):
    # Protected route blocks unauthenticated requests
    unauth = client.get("/api/dashboard/summary")
    assert unauth.status_code == 401

    headers = _signup_and_headers(client, "user1@cyberguard.ai")

    # Duplicate email rejected
    dup = client.post(
        "/api/auth/signup",
        json={"full_name": "Dup", "email": "user1@cyberguard.ai", "password": "Password123!"},
    )
    assert dup.status_code == 409

    # Wrong password rejected
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "user1@cyberguard.ai", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    # Valid login works
    good_login = client.post(
        "/api/auth/login",
        json={"email": "user1@cyberguard.ai", "password": "StrongPassword123!"},
    )
    assert good_login.status_code == 200
    token2 = good_login.json()["token"]

    # Profile & settings accessible
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "user1@cyberguard.ai"

    # Logout revokes token
    logout = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token2}"})
    assert logout.status_code == 200
    after_logout = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token2}"})
    assert after_logout.status_code == 401


def test_agent1_log_monitoring_upload_and_ml(client: TestClient):
    headers = _signup_and_headers(client, "log@cyberguard.ai")

    # Invalid file extension rejected cleanly
    bad_file = client.post(
        "/api/agents/log-monitoring",
        headers=headers,
        files={"files": ("malware.exe", b"binary", "application/octet-stream")},
        data={"use_sample": "false", "include_ml": "true"},
    )
    assert bad_file.status_code == 400

    # Valid custom log upload
    sample_log = (
        b"2026-07-17T03:02:10 sshd[2201]: Failed password for root from 203.0.113.9 port 44210 ssh2\n"
        b"2026-07-17T03:02:12 sshd[2202]: Failed password for root from 203.0.113.9 port 44212 ssh2\n"
        b"2026-07-17T03:02:14 sshd[2203]: Failed password for root from 203.0.113.9 port 44215 ssh2\n"
        b"2026-07-17T03:02:20 sshd[2204]: Accepted password for root from 203.0.113.9 port 44220 ssh2\n"
        b"2026-07-17T03:02:30 sudo[2210]: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/useradd backdoor\n"
    )
    res = client.post(
        "/api/agents/log-monitoring",
        headers=headers,
        files={"files": ("custom_auth.log", sample_log, "text/plain")},
        data={"use_sample": "false", "include_ml": "true"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["scan_id"] > 0
    assert len(body["detected_events"]) >= 2
    assert "203.0.113.9" in body["suspicious_ips"]
    assert body["ml_analysis"]["model_evaluation"]["f1_score"] > 0.8


def test_agent2_vulnerability_scanner_upload(client: TestClient):
    headers = _signup_and_headers(client, "vuln@cyberguard.ai")

    bad = client.post(
        "/api/agents/vulnerability-scanner",
        headers=headers,
        files={"files": ("image.png", b"png", "image/png")},
        data={"use_sample": "false"},
    )
    assert bad.status_code == 400

    py_code = b'API_KEY = "sk-live-1234567890abcdef"\nquery = "SELECT * FROM users WHERE id = " + user_input\n'
    reqs = b"flask==1.0.2\n"
    dockerfile = b"FROM ubuntu:18.04\nCMD [\"python\", \"app.py\"]\n"

    res = client.post(
        "/api/agents/vulnerability-scanner",
        headers=headers,
        files=[
            ("files", ("app.py", py_code, "text/x-python")),
            ("files", ("requirements.txt", reqs, "text/plain")),
            ("files", ("Dockerfile", dockerfile, "text/plain")),
        ],
        data={"use_sample": "false"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["total_findings"] >= 5
    types = {f["type"] for f in body["vuln_findings"]}
    assert {"hardcoded_secret", "sql_injection_risk", "vulnerable_dependency", "outdated_base_image", "container_runs_as_root"} <= types


def test_agents_3_4_5_orchestration_and_pdf_report(client: TestClient):
    headers = _signup_and_headers(client, "full@cyberguard.ai")

    # Agent 3: Threat Intelligence
    ti = client.post(
        "/api/agents/threat-intelligence",
        headers=headers,
        json={"cve_id": "CVE-2019-20477", "suspicious_ip": "185.220.101.7"},
    )
    assert ti.status_code == 200, ti.text
    assert any("CVE-2019-20477" in inv["matched_cves"] for inv in ti.json()["investigations"])

    # Agent 4: Policy Checker
    pc = client.post(
        "/api/agents/policy-checker",
        headers=headers,
        json={"standards": ["ISO27001", "NIST_CSF"], "use_sample_findings": True},
    )
    assert pc.status_code == 200, pc.text
    assert pc.json()["selected_standards"] == ["ISO27001", "NIST_CSF"]
    assert len(pc.json()["policy_gaps"]) > 0

    # Agent 5: Incident Response
    ir = client.post(
        "/api/agents/incident-response",
        headers=headers,
        json={"use_sample_data": True},
    )
    assert ir.status_code == 200, ir.text
    assert ir.json()["overall_severity"] == "CRITICAL"
    assert len(ir.json()["incident_plan"]["recovery_procedures"]) >= 1

    # Full Multi-Agent Orchestration
    orch = client.post(
        "/api/orchestrate",
        headers=headers,
        data={"use_sample_logs": "true", "use_sample_target": "true", "include_ml": "true"},
    )
    assert orch.status_code == 200, orch.text
    orch_data = orch.json()
    scan_id = orch_data["scan_id"]
    assert len(orch_data["execution_traces"]) == 5
    assert all(t["status"] == "completed" for t in orch_data["execution_traces"])

    # Dashboard & Analytics reflect persisted scans
    dash = client.get("/api/dashboard/summary", headers=headers)
    assert dash.status_code == 200
    assert dash.json()["total_scans"] == 4

    analytics = client.get("/api/analytics", headers=headers)
    assert analytics.status_code == 200
    assert len(analytics.json()["agent_execution_statistics"]) == 5

    # Generate & download PDF report
    rep_res = client.post(f"/api/reports/generate/{scan_id}", headers=headers)
    assert rep_res.status_code == 200, rep_res.text
    report_id = rep_res.json()["report"]["id"]

    pdf_res = client.get(f"/api/reports/{report_id}/download", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content[:4] == b"%PDF"
