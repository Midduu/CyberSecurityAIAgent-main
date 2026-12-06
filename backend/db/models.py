"""
models.py
---------
Database CRUD helpers and analytics queries for CyberGuard AI.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.db.database import get_connection


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------- Users & Settings ----------

def create_user(
    full_name: str,
    email: str,
    password_hash: str,
    role: str = "Security Analyst",
    organization: str = "CyberGuard SOC",
    db_path: Path | None = None,
) -> dict[str, Any]:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, organization, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (full_name.strip(), email.strip().lower(), password_hash, role.strip(), organization.strip(), now),
        )
        user_id = cur.lastrowid
        conn.execute(
            """
            INSERT INTO user_settings (user_id, preferred_mode, default_standards_json, include_ml_detection, updated_at)
            VALUES (?, 'demo', '["ISO27001", "NIST_CSF", "SOC2"]', 1, ?)
            """,
            (user_id, now),
        )
        row = conn.execute("SELECT id, full_name, email, role, organization, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row)


def get_user_by_email(email: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, full_name, email, role, organization, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def update_user_profile(
    user_id: int,
    full_name: str,
    role: str,
    organization: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE users SET full_name = ?, role = ?, organization = ? WHERE id = ?",
            (full_name.strip(), role.strip(), organization.strip(), user_id),
        )
        row = conn.execute(
            "SELECT id, full_name, email, role, organization, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def get_user_settings(user_id: int, db_path: Path | None = None) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM user_settings WHERE user_id = ?", (user_id,)).fetchone()
        if not row:
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO user_settings (user_id, preferred_mode, default_standards_json, include_ml_detection, updated_at)
                VALUES (?, 'demo', '["ISO27001", "NIST_CSF", "SOC2"]', 1, ?)
                """,
                (user_id, now),
            )
            row = conn.execute("SELECT * FROM user_settings WHERE user_id = ?", (user_id,)).fetchone()
        return {
            "preferred_mode": row["preferred_mode"],
            "default_standards": json.loads(row["default_standards_json"]),
            "include_ml_detection": bool(row["include_ml_detection"]),
            "updated_at": row["updated_at"],
        }


def update_user_settings(
    user_id: int,
    preferred_mode: str,
    default_standards: list[str],
    include_ml_detection: bool,
    db_path: Path | None = None,
) -> dict[str, Any]:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO user_settings (user_id, preferred_mode, default_standards_json, include_ml_detection, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
              preferred_mode = excluded.preferred_mode,
              default_standards_json = excluded.default_standards_json,
              include_ml_detection = excluded.include_ml_detection,
              updated_at = excluded.updated_at
            """,
            (user_id, preferred_mode, json.dumps(default_standards), int(include_ml_detection), now),
        )
    return get_user_settings(user_id, db_path)


# ---------- Scans, Findings & Traces ----------

def save_scan_record(
    *,
    user_id: int,
    scan_type: str,
    agent_name: str,
    mode: str,
    overall_severity: str,
    priority_score: int,
    title: str,
    summary: str,
    events_count: int,
    vulns_count: int,
    input_summary: str,
    payload: dict[str, Any],
    findings: list[dict[str, Any]],
    traces: list[dict[str, Any]],
    db_path: Path | None = None,
) -> int:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                user_id, scan_type, agent_name, mode, overall_severity, priority_score,
                title, summary, events_count, vulns_count, input_summary, payload_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id, scan_type, agent_name, mode, overall_severity, priority_score,
                title, summary, events_count, vulns_count, input_summary,
                json.dumps(payload, default=str), now,
            ),
        )
        scan_id = int(cur.lastrowid)

        for f in findings:
            conn.execute(
                """
                INSERT INTO findings (
                    scan_id, user_id, agent_name, category, finding_type,
                    severity, source_or_component, description, evidence_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    user_id,
                    f.get("agent_name", agent_name),
                    f.get("category", "security"),
                    f.get("finding_type", "unknown"),
                    f.get("severity", "INFO"),
                    f.get("source_or_component", "unknown"),
                    f.get("description", ""),
                    json.dumps(f.get("evidence", []), default=str),
                    now,
                ),
            )

        for t in traces:
            conn.execute(
                """
                INSERT INTO agent_traces (
                    scan_id, agent_name, task_description, status, findings_count,
                    started_at, completed_at, duration_ms, error, parallel_group
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    t["agent_name"],
                    t["task_description"],
                    t["status"],
                    int(t.get("findings_count", 0)),
                    t["started_at"],
                    t["completed_at"],
                    float(t.get("duration_ms", 0.0)),
                    t.get("error"),
                    t.get("parallel_group", "sequential"),
                ),
            )

        return scan_id


def list_user_scans(user_id: int, limit: int = 25, db_path: Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, scan_type, agent_name, mode, overall_severity, priority_score,
                   title, summary, events_count, vulns_count, input_summary, created_at
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan_detail(scan_id: int, user_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        scan = conn.execute(
            "SELECT * FROM scans WHERE id = ? AND user_id = ?",
            (scan_id, user_id),
        ).fetchone()
        if not scan:
            return None
        findings = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC",
            (scan_id,),
        ).fetchall()
        traces = conn.execute(
            "SELECT * FROM agent_traces WHERE scan_id = ? ORDER BY id ASC",
            (scan_id,),
        ).fetchall()
        result = dict(scan)
        result["payload"] = json.loads(result.pop("payload_json"))
        result["findings"] = [
            {**dict(f), "evidence": json.loads(f["evidence_json"])}
            for f in findings
        ]
        result["traces"] = [dict(t) for t in traces]
        return result


# ---------- Reports ----------

def save_report_record(
    *,
    scan_id: int,
    user_id: int,
    title: str,
    file_path: str,
    overall_severity: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO reports (scan_id, user_id, title, file_path, overall_severity, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (scan_id, user_id, title, file_path, overall_severity, now),
        )
        rid = int(cur.lastrowid)
        row = conn.execute("SELECT * FROM reports WHERE id = ?", (rid,)).fetchone()
        return dict(row)


def list_user_reports(user_id: int, db_path: Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT r.id, r.scan_id, r.title, r.file_path, r.overall_severity, r.created_at,
                   s.scan_type, s.agent_name, s.mode
            FROM reports r
            JOIN scans s ON s.id = r.scan_id
            WHERE r.user_id = ?
            ORDER BY r.id DESC
            """,
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_report_by_id(report_id: int, user_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM reports WHERE id = ? AND user_id = ?",
            (report_id, user_id),
        ).fetchone()
        return dict(row) if row else None


# ---------- Dashboard & Analytics Aggregations ----------

def get_dashboard_summary(user_id: int, db_path: Path | None = None) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(events_count), 0) AS total_events,
                COALESCE(SUM(vulns_count), 0) AS total_vulns,
                COALESCE(SUM(CASE WHEN overall_severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS critical_incidents
            FROM scans
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

        recent_scans = conn.execute(
            """
            SELECT id, scan_type, agent_name, mode, overall_severity, priority_score,
                   title, events_count, vulns_count, created_at
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 6
            """,
            (user_id,),
        ).fetchall()

        agent_activity = conn.execute(
            """
            SELECT t.agent_name,
                   COUNT(*) AS executions,
                   COALESCE(SUM(t.findings_count), 0) AS total_findings,
                   ROUND(AVG(t.duration_ms), 2) AS avg_duration_ms,
                   MAX(t.completed_at) AS last_run_at
            FROM agent_traces t
            JOIN scans s ON s.id = t.scan_id
            WHERE s.user_id = ?
            GROUP BY t.agent_name
            ORDER BY executions DESC
            """,
            (user_id,),
        ).fetchall()

        vuln_breakdown = conn.execute(
            """
            SELECT severity, COUNT(*) AS count
            FROM findings
            WHERE user_id = ? AND category = 'vulnerability'
            GROUP BY severity
            """,
            (user_id,),
        ).fetchall()

        return {
            "total_scans": totals["total_scans"],
            "security_events_detected": totals["total_events"],
            "vulnerabilities_detected": totals["total_vulns"],
            "critical_incident_count": totals["critical_incidents"],
            "vulnerability_severity_breakdown": [dict(r) for r in vuln_breakdown],
            "recent_investigations": [dict(r) for r in recent_scans],
            "agent_activity_summary": [dict(r) for r in agent_activity],
        }


def get_analytics_data(user_id: int, db_path: Path | None = None) -> dict[str, Any]:
    with get_connection(db_path) as conn:
        events_by_severity = conn.execute(
            """
            SELECT severity, COUNT(*) AS count
            FROM findings
            WHERE user_id = ?
            GROUP BY severity
            """,
            (user_id,),
        ).fetchall()

        vulns_by_category = conn.execute(
            """
            SELECT finding_type AS category, COUNT(*) AS count
            FROM findings
            WHERE user_id = ? AND category = 'vulnerability'
            GROUP BY finding_type
            ORDER BY count DESC
            """,
            (user_id,),
        ).fetchall()

        agent_stats = conn.execute(
            """
            SELECT t.agent_name,
                   COUNT(*) AS runs,
                   SUM(CASE WHEN t.status = 'completed' THEN 1 ELSE 0 END) AS succeeded,
                   SUM(CASE WHEN t.status != 'completed' THEN 1 ELSE 0 END) AS failed,
                   COALESCE(SUM(t.findings_count), 0) AS findings_generated,
                   ROUND(AVG(t.duration_ms), 2) AS avg_duration_ms
            FROM agent_traces t
            JOIN scans s ON s.id = t.scan_id
            WHERE s.user_id = ?
            GROUP BY t.agent_name
            ORDER BY runs DESC
            """,
            (user_id,),
        ).fetchall()

        incident_trends = conn.execute(
            """
            SELECT substr(created_at, 1, 10) AS date,
                   COUNT(*) AS scans,
                   COALESCE(SUM(events_count), 0) AS events,
                   COALESCE(SUM(vulns_count), 0) AS vulnerabilities,
                   COALESCE(SUM(CASE WHEN overall_severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS critical_count
            FROM scans
            WHERE user_id = ?
            GROUP BY substr(created_at, 1, 10)
            ORDER BY date ASC
            """,
            (user_id,),
        ).fetchall()

        investigation_history = conn.execute(
            """
            SELECT id, scan_type, agent_name, mode, overall_severity, priority_score,
                   title, summary, events_count, vulns_count, created_at
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 20
            """,
            (user_id,),
        ).fetchall()

        return {
            "events_by_severity": [dict(r) for r in events_by_severity],
            "vulnerabilities_by_category": [dict(r) for r in vulns_by_category],
            "agent_execution_statistics": [dict(r) for r in agent_stats],
            "incident_trends": [dict(r) for r in incident_trends],
            "investigation_history": [dict(r) for r in investigation_history],
        }
