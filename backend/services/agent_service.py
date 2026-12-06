"""
agent_service.py
----------------
Executes each of the 5 specialized agents independently OR runs the integrated
orchestration pipeline, persists scans/findings/traces to SQLite, and handles
uploaded files safely.
"""

from __future__ import annotations

import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import UploadFile

from agents.incident_response_agent import (
    calculate_explainable_severity,
    run_incident_response_standalone,
)
from agents.log_monitor_agent import analyze_logs_standalone
from agents.policy_checker_agent import check_compliance_standalone
from agents.threat_intel_agent import investigate_threat_standalone
from agents.vuln_scanner_agent import scan_target_standalone
from backend.config import (
    DEFAULT_COMPLIANCE_KB_DIR,
    DEFAULT_CVE_KB_PATH,
    DEFAULT_IR_PLAYBOOK_PATH,
    DEFAULT_LOG_PATHS,
    DEFAULT_TARGET_DIR,
    UPLOAD_DIR,
    get_effective_mode,
)
from backend.db.models import save_scan_record
from backend.services.orchestration_service import run_integrated_investigation


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def save_uploaded_files(files: list[UploadFile], prefix: str) -> tuple[Path, list[str]]:
    """Save uploaded files into a unique request directory under data/uploads/."""
    batch_dir = UPLOAD_DIR / f"{prefix}_{uuid.uuid4().hex[:12]}"
    batch_dir.mkdir(parents=True, exist_ok=True)
    saved_paths: list[str] = []
    for upload in files:
        if not upload.filename:
            continue
        safe_name = Path(upload.filename).name
        dest = batch_dir / safe_name
        content = await upload.read()
        dest.write_bytes(content)
        saved_paths.append(str(dest))
    return batch_dir, saved_paths


def cleanup_dir(path: Path | None) -> None:
    if path and path.exists() and path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def execute_log_monitoring(
    *,
    user_id: int,
    log_paths: list[str] | None,
    include_ml: bool = True,
    input_label: str = "Bundled sample logs (auth.log, network.log)",
) -> dict[str, Any]:
    started_at = _iso_now()
    t0 = time.perf_counter()
    used_sample = not log_paths
    paths = log_paths or DEFAULT_LOG_PATHS

    result = analyze_logs_standalone(paths, include_ml=include_ml)
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    completed_at = _iso_now()

    events = result["detected_events"]
    severity_analysis = calculate_explainable_severity(events, [])
    overall_sev = severity_analysis["overall_severity"]

    findings_rows = [
        {
            "agent_name": "Log Monitor Agent",
            "category": "log_event",
            "finding_type": e["type"],
            "severity": e["severity"],
            "source_or_component": e.get("source_ip", "unknown"),
            "description": e["description"],
            "evidence": e.get("evidence", []),
        }
        for e in events
    ]
    trace = [{
        "agent_name": "Log Monitor Agent",
        "task_description": "Analyze authentication and firewall logs using rule-based + ML anomaly detection.",
        "status": "completed",
        "findings_count": len(events),
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "error": None,
        "parallel_group": "standalone",
    }]

    summary = (
        f"Scanned {result['files_scanned']} log file(s) ({result['total_lines']} lines); "
        f"detected {len(events)} security event(s) across {len(result['suspicious_ips'])} suspicious IP(s)."
    )
    payload = {**result, "used_sample_data": used_sample, "severity_analysis": severity_analysis}

    scan_id = save_scan_record(
        user_id=user_id,
        scan_type="standalone",
        agent_name="Log Monitor Agent",
        mode="demo",
        overall_severity=overall_sev,
        priority_score=severity_analysis["priority_score"],
        title=f"Log Monitoring Analysis ({result['files_scanned']} file(s))",
        summary=summary,
        events_count=len(events),
        vulns_count=0,
        input_summary=input_label,
        payload=payload,
        findings=findings_rows,
        traces=trace,
    )

    return {"scan_id": scan_id, "overall_severity": overall_sev, "traces": trace, **payload}


def execute_vulnerability_scan(
    *,
    user_id: int,
    target_path: str | None,
    requested_mode: str | None = None,
    input_label: str = "Bundled target_system (app.py, db.py, Dockerfile, requirements.txt)",
) -> dict[str, Any]:
    effective_mode, mode_warning = get_effective_mode(requested_mode)
    started_at = _iso_now()
    t0 = time.perf_counter()
    used_sample = not target_path
    resolved_target = target_path or DEFAULT_TARGET_DIR

    result = scan_target_standalone(resolved_target, mode=effective_mode, cve_kb_path=DEFAULT_CVE_KB_PATH)
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    completed_at = _iso_now()

    vulns = result["vuln_findings"]
    severity_analysis = calculate_explainable_severity([], vulns)
    overall_sev = severity_analysis["overall_severity"]

    findings_rows = [
        {
            "agent_name": "Vulnerability Scanner Agent",
            "category": "vulnerability",
            "finding_type": f["type"],
            "severity": f["severity"],
            "source_or_component": f.get("component", "target"),
            "description": f["description"],
            "evidence": [f.get("remediation", "")],
        }
        for f in vulns
    ]
    trace = [{
        "agent_name": "Vulnerability Scanner Agent",
        "task_description": "Static analysis of Python source files, requirements.txt, and Dockerfile.",
        "status": "completed",
        "findings_count": len(vulns),
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "error": None,
        "parallel_group": "standalone",
    }]

    summary = f"Scanned target artifacts ({input_label}); discovered {len(vulns)} security weakness(es)."
    payload = {
        **result,
        "mode_warning": mode_warning,
        "used_sample_data": used_sample,
        "severity_analysis": severity_analysis,
    }

    scan_id = save_scan_record(
        user_id=user_id,
        scan_type="standalone",
        agent_name="Vulnerability Scanner Agent",
        mode=effective_mode,
        overall_severity=overall_sev,
        priority_score=severity_analysis["priority_score"],
        title="Static Vulnerability Scan",
        summary=summary,
        events_count=0,
        vulns_count=len(vulns),
        input_summary=input_label,
        payload=payload,
        findings=findings_rows,
        traces=trace,
    )

    return {"scan_id": scan_id, "overall_severity": overall_sev, "traces": trace, **payload}


def execute_threat_intelligence(
    *,
    user_id: int,
    query_text: str | None = None,
    cve_id: str | None = None,
    suspicious_ip: str | None = None,
    findings: list[dict[str, Any]] | None = None,
    requested_mode: str | None = None,
) -> dict[str, Any]:
    effective_mode, mode_warning = get_effective_mode(requested_mode)
    started_at = _iso_now()
    t0 = time.perf_counter()

    result = investigate_threat_standalone(
        query_text=query_text,
        cve_id=cve_id,
        suspicious_ip=suspicious_ip,
        findings=findings,
        cve_kb_path=DEFAULT_CVE_KB_PATH,
        mode=effective_mode,
    )
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    completed_at = _iso_now()

    investigations = result["investigations"]
    matched_severities = [
        rec.get("severity", "INFO")
        for inv in investigations
        for rec in inv.get("evidence_records", [])
    ]
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    overall_sev = min(matched_severities, key=lambda s: sev_order.get(s, 9)) if matched_severities else "INFO"

    findings_rows = [
        {
            "agent_name": "Threat Intelligence Agent",
            "category": "threat_intel",
            "finding_type": inv["finding_type"],
            "severity": (inv["evidence_records"][0]["severity"] if inv["evidence_records"] else "INFO"),
            "source_or_component": ", ".join(inv["matched_cves"]) or inv["query"][:60],
            "description": inv["analysis"],
            "evidence": [r["summary"] for r in inv["evidence_records"]],
        }
        for inv in investigations
    ]
    trace = [{
        "agent_name": "Threat Intelligence Agent",
        "task_description": "Retrieve matching CVE/advisory records from the cybersecurity RAG knowledge base.",
        "status": "completed",
        "findings_count": sum(len(inv["matched_cves"]) for inv in investigations),
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "error": None,
        "parallel_group": "standalone",
    }]

    input_desc = ", ".join(
        p for p in [
            f"CVE={cve_id}" if cve_id else "",
            f"IP={suspicious_ip}" if suspicious_ip else "",
            f"Query={query_text}" if query_text else "",
            f"{len(findings)} finding(s)" if findings else "",
        ] if p
    ) or "Knowledge base baseline"

    summary = (
        f"Investigated {len(investigations)} threat query/finding item(s) using {result['retrieval_backend']}."
    )
    payload = {**result, "mode_warning": mode_warning}

    scan_id = save_scan_record(
        user_id=user_id,
        scan_type="standalone",
        agent_name="Threat Intelligence Agent",
        mode=effective_mode,
        overall_severity=overall_sev,
        priority_score=25 if overall_sev == "CRITICAL" else (12 if overall_sev == "HIGH" else 5),
        title="Threat Intelligence Investigation",
        summary=summary,
        events_count=0,
        vulns_count=0,
        input_summary=input_desc,
        payload=payload,
        findings=findings_rows,
        traces=trace,
    )

    return {"scan_id": scan_id, "overall_severity": overall_sev, "traces": trace, **payload}


def execute_policy_checker(
    *,
    user_id: int,
    findings: list[dict[str, Any]],
    standards: list[str] | None = None,
    requested_mode: str | None = None,
) -> dict[str, Any]:
    effective_mode, mode_warning = get_effective_mode(requested_mode)
    started_at = _iso_now()
    t0 = time.perf_counter()

    result = check_compliance_standalone(
        findings=findings,
        standards=standards,
        compliance_kb_dir=DEFAULT_COMPLIANCE_KB_DIR,
        mode=effective_mode,
    )
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    completed_at = _iso_now()

    gaps = result["policy_gaps"]
    overall_sev = "HIGH" if gaps else "INFO"

    findings_rows = [
        {
            "agent_name": "Security Policy Checker Agent",
            "category": "compliance",
            "finding_type": g["finding_type"],
            "severity": "HIGH" if g["matched_controls"] else "MEDIUM",
            "source_or_component": ", ".join(g["matched_controls"]) or "Unmapped",
            "description": g["recommendation"],
            "evidence": [c["description"] for c in g.get("control_details", [])],
        }
        for g in gaps
    ]
    trace = [{
        "agent_name": "Security Policy Checker Agent",
        "task_description": f"Assess findings against selected standards: {', '.join(result['selected_standards'])}.",
        "status": "completed",
        "findings_count": len(gaps),
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "error": None,
        "parallel_group": "standalone",
    }]

    summary = (
        f"Assessed {len(findings)} finding(s) against {', '.join(result['selected_standards'])}; "
        f"identified {len(gaps)} control mapping gap(s)."
    )
    payload = {**result, "mode_warning": mode_warning}

    scan_id = save_scan_record(
        user_id=user_id,
        scan_type="standalone",
        agent_name="Security Policy Checker Agent",
        mode=effective_mode,
        overall_severity=overall_sev,
        priority_score=15 if gaps else 0,
        title="Compliance Policy Check",
        summary=summary,
        events_count=0,
        vulns_count=0,
        input_summary=", ".join(result["selected_standards"]),
        payload=payload,
        findings=findings_rows,
        traces=trace,
    )

    return {"scan_id": scan_id, "overall_severity": overall_sev, "traces": trace, **payload}


def execute_incident_response(
    *,
    user_id: int,
    events: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    threat_matches: list[dict[str, Any]] | None = None,
    policy_gaps: list[dict[str, Any]] | None = None,
    requested_mode: str | None = None,
) -> dict[str, Any]:
    effective_mode, mode_warning = get_effective_mode(requested_mode)
    started_at = _iso_now()
    t0 = time.perf_counter()

    result = run_incident_response_standalone(
        events=events,
        findings=findings,
        threat_matches=threat_matches,
        policy_gaps=policy_gaps,
        ir_playbook_path=DEFAULT_IR_PLAYBOOK_PATH,
        mode=effective_mode,
    )
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    completed_at = _iso_now()

    plan = result["incident_plan"]
    sev_analysis = result["severity_analysis"]
    overall_sev = result["overall_severity"]

    findings_rows = [
        {
            "agent_name": "Incident Response Agent",
            "category": "incident_action",
            "finding_type": "containment_action",
            "severity": overall_sev,
            "source_or_component": "Immediate Containment",
            "description": action,
            "evidence": sev_analysis["rules_triggered"],
        }
        for action in plan.get("immediate_containment_actions", [])
    ] + [
        {
            "agent_name": "Incident Response Agent",
            "category": "incident_action",
            "finding_type": "remediation_action",
            "severity": "MEDIUM",
            "source_or_component": "Remediation",
            "description": action,
            "evidence": [],
        }
        for action in plan.get("remediation_actions", [])
    ]

    trace = [{
        "agent_name": "Incident Response Agent",
        "task_description": "Correlate security findings, calculate priority, and generate containment/remediation/recovery plan.",
        "status": "completed",
        "findings_count": len(findings_rows),
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_ms": duration_ms,
        "error": None,
        "parallel_group": "standalone",
    }]

    summary = plan.get("executive_summary", "Incident response plan generated.")
    payload = {**result, "mode_warning": mode_warning}

    scan_id = save_scan_record(
        user_id=user_id,
        scan_type="standalone",
        agent_name="Incident Response Agent",
        mode=effective_mode,
        overall_severity=overall_sev,
        priority_score=sev_analysis["priority_score"],
        title="Incident Response Synthesis",
        summary=summary,
        events_count=len(events),
        vulns_count=len(findings),
        input_summary=f"{len(events)} event(s), {len(findings)} vulnerability finding(s)",
        payload=payload,
        findings=findings_rows,
        traces=trace,
    )

    return {"scan_id": scan_id, "traces": trace, **payload}


def execute_full_orchestration(
    *,
    user_id: int,
    log_paths: list[str] | None = None,
    target_system_dir: str | None = None,
    requested_mode: str | None = None,
    include_ml: bool = True,
    input_label: str = "Bundled sample logs + target_system",
) -> dict[str, Any]:
    result = run_integrated_investigation(
        log_paths=log_paths,
        target_system_dir=target_system_dir,
        requested_mode=requested_mode,
        include_ml=include_ml,
    )

    events = result["detected_events"]
    vulns = result["vuln_findings"]
    sev_analysis = result["severity_analysis"]
    overall_sev = result["overall_severity"]
    plan = result["incident_plan"]

    findings_rows = [
        {
            "agent_name": "Log Monitor Agent",
            "category": "log_event",
            "finding_type": e["type"],
            "severity": e["severity"],
            "source_or_component": e.get("source_ip", "unknown"),
            "description": e["description"],
            "evidence": e.get("evidence", []),
        }
        for e in events
    ] + [
        {
            "agent_name": "Vulnerability Scanner Agent",
            "category": "vulnerability",
            "finding_type": f["type"],
            "severity": f["severity"],
            "source_or_component": f.get("component", "target"),
            "description": f["description"],
            "evidence": f.get("matched_cves", []),
        }
        for f in vulns
    ]

    scan_id = save_scan_record(
        user_id=user_id,
        scan_type="orchestrated",
        agent_name="LangGraph 5-Agent Pipeline",
        mode=result["mode"],
        overall_severity=overall_sev,
        priority_score=sev_analysis["priority_score"],
        title="Integrated Multi-Agent Investigation",
        summary=plan.get("executive_summary", "Integrated investigation completed."),
        events_count=len(events),
        vulns_count=len(vulns),
        input_summary=input_label,
        payload=result,
        findings=findings_rows,
        traces=result["execution_traces"],
    )

    return {"scan_id": scan_id, **result}
