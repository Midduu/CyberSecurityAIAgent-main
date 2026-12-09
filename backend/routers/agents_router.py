"""
agents_router.py
----------------
Protected API routes for all 5 independent AI agent workspaces and the
integrated LangGraph multi-agent orchestration workflow.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from agents.log_monitor_agent import analyze_logs_standalone
from agents.vuln_scanner_agent import scan_target_standalone
from backend.auth.security import get_current_user
from backend.config import DEFAULT_LOG_PATHS, DEFAULT_TARGET_DIR
from backend.db.models import get_scan_detail
from backend.services.agent_service import (
    cleanup_dir,
    execute_full_orchestration,
    execute_incident_response,
    execute_log_monitoring,
    execute_policy_checker,
    execute_threat_intelligence,
    execute_vulnerability_scan,
    save_uploaded_files,
)

router = APIRouter(prefix="/api", tags=["Agents & Orchestration"])

ALLOWED_LOG_EXTS = {".log", ".txt"}
ALLOWED_TARGET_EXTS = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".txt"}
ALLOWED_TARGET_NAMES = {"requirements.txt", "Dockerfile"}


class ThreatIntelRequest(BaseModel):
    query_text: str | None = None
    cve_id: str | None = None
    suspicious_ip: str | None = None
    findings: list[dict[str, Any]] = Field(default_factory=list)
    scan_id: int | None = None
    mode: str | None = None


class PolicyCheckRequest(BaseModel):
    standards: list[str] = Field(default_factory=lambda: ["ISO27001", "NIST_CSF", "SOC2"])
    findings: list[dict[str, Any]] = Field(default_factory=list)
    scan_id: int | None = None
    use_sample_findings: bool = False
    mode: str | None = None


class IncidentResponseRequest(BaseModel):
    events: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    threat_matches: list[dict[str, Any]] = Field(default_factory=list)
    policy_gaps: list[dict[str, Any]] = Field(default_factory=list)
    scan_id: int | None = None
    use_sample_data: bool = False
    mode: str | None = None


def _findings_from_scan(scan_id: int, user_id: int) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    scan = get_scan_detail(scan_id, user_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    payload = scan.get("payload", {})
    events = payload.get("detected_events", [])
    vulns = payload.get("vuln_findings", [])
    threats = payload.get("threat_matches", [])
    gaps = payload.get("policy_gaps", [])
    return events, vulns, threats, gaps


@router.post("/agents/log-monitoring")
async def run_log_monitoring(
    files: list[UploadFile] = File(default=[]),
    use_sample: bool = Form(default=False),
    include_ml: bool = Form(default=True),
    user: dict = Depends(get_current_user),
):
    batch_dir: Path | None = None
    try:
        valid_uploads = [f for f in files if f.filename]
        if valid_uploads and not use_sample:
            for f in valid_uploads:
                ext = Path(f.filename).suffix.lower()
                if ext not in ALLOWED_LOG_EXTS:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Unsupported log file '{f.filename}'. Upload .log or .txt files.",
                    )
            batch_dir, saved = await save_uploaded_files(valid_uploads, "logs")
            if not saved:
                raise HTTPException(status_code=400, detail="Uploaded files were empty.")
            label = ", ".join(Path(p).name for p in saved)
            return execute_log_monitoring(
                user_id=user["id"],
                log_paths=saved,
                include_ml=include_ml,
                input_label=label,
            )
        if not use_sample and not valid_uploads:
            raise HTTPException(
                status_code=400,
                detail="Please upload at least one .log/.txt file or select 'Use Sample Logs'.",
            )
        return execute_log_monitoring(
            user_id=user["id"],
            log_paths=None,
            include_ml=include_ml,
        )
    finally:
        cleanup_dir(batch_dir)


@router.post("/agents/vulnerability-scanner")
async def run_vulnerability_scanner(
    files: list[UploadFile] = File(default=[]),
    use_sample: bool = Form(default=False),
    mode: str | None = Form(default=None),
    user: dict = Depends(get_current_user),
):
    batch_dir: Path | None = None
    try:
        valid_uploads = [f for f in files if f.filename]
        if valid_uploads and not use_sample:
            for f in valid_uploads:
                name = Path(f.filename).name
                ext = Path(f.filename).suffix.lower()
                if name not in ALLOWED_TARGET_NAMES and ext not in ALLOWED_TARGET_EXTS:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Unsupported file '{name}'. Upload Python/source files, requirements.txt, or Dockerfile.",
                    )
            batch_dir, saved = await save_uploaded_files(valid_uploads, "target")
            if not saved:
                raise HTTPException(status_code=400, detail="Uploaded files were empty.")
            label = ", ".join(Path(p).name for p in saved)
            return execute_vulnerability_scan(
                user_id=user["id"],
                target_path=str(batch_dir),
                requested_mode=mode,
                input_label=label,
            )
        if not use_sample and not valid_uploads:
            raise HTTPException(
                status_code=400,
                detail="Please upload source/manifest files or select 'Use Sample Target System'.",
            )
        return execute_vulnerability_scan(
            user_id=user["id"],
            target_path=None,
            requested_mode=mode,
        )
    finally:
        cleanup_dir(batch_dir)


@router.post("/agents/threat-intelligence")
def run_threat_intelligence(
    payload: ThreatIntelRequest,
    user: dict = Depends(get_current_user),
):
    findings = list(payload.findings)
    if payload.scan_id:
        events, vulns, _, _ = _findings_from_scan(payload.scan_id, user["id"])
        findings.extend([{**e, "source": "log_monitor"} for e in events])
        findings.extend([{**v, "source": "vuln_scanner"} for v in vulns])

    if not any([payload.query_text, payload.cve_id, payload.suspicious_ip, findings]):
        raise HTTPException(
            status_code=400,
            detail="Provide a CVE identifier, threat description, suspicious IP, or linked scan findings.",
        )

    return execute_threat_intelligence(
        user_id=user["id"],
        query_text=payload.query_text,
        cve_id=payload.cve_id,
        suspicious_ip=payload.suspicious_ip,
        findings=findings,
        requested_mode=payload.mode,
    )


@router.post("/agents/policy-checker")
def run_policy_checker(
    payload: PolicyCheckRequest,
    user: dict = Depends(get_current_user),
):
    findings = list(payload.findings)
    if payload.scan_id:
        events, vulns, _, _ = _findings_from_scan(payload.scan_id, user["id"])
        findings.extend(events)
        findings.extend(vulns)

    if not findings and payload.use_sample_findings:
        log_res = analyze_logs_standalone(DEFAULT_LOG_PATHS, include_ml=False)
        vuln_res = scan_target_standalone(DEFAULT_TARGET_DIR, mode="demo")
        findings = log_res["detected_events"] + vuln_res["vuln_findings"]

    if not findings:
        raise HTTPException(
            status_code=400,
            detail="Provide findings, link a previous scan, or enable sample findings to assess compliance.",
        )

    return execute_policy_checker(
        user_id=user["id"],
        findings=findings,
        standards=payload.standards,
        requested_mode=payload.mode,
    )


@router.post("/agents/incident-response")
def run_incident_response(
    payload: IncidentResponseRequest,
    user: dict = Depends(get_current_user),
):
    events = list(payload.events)
    findings = list(payload.findings)
    threat_matches = list(payload.threat_matches)
    policy_gaps = list(payload.policy_gaps)

    if payload.scan_id:
        s_events, s_vulns, s_threats, s_gaps = _findings_from_scan(payload.scan_id, user["id"])
        events.extend(s_events)
        findings.extend(s_vulns)
        threat_matches.extend(s_threats)
        policy_gaps.extend(s_gaps)

    if not events and not findings and payload.use_sample_data:
        log_res = analyze_logs_standalone(DEFAULT_LOG_PATHS, include_ml=False)
        vuln_res = scan_target_standalone(DEFAULT_TARGET_DIR, mode="demo")
        events = log_res["detected_events"]
        findings = vuln_res["vuln_findings"]

    if not events and not findings:
        raise HTTPException(
            status_code=400,
            detail="Provide events/findings, link a previous scan, or run an integrated sample investigation.",
        )

    return execute_incident_response(
        user_id=user["id"],
        events=events,
        findings=findings,
        threat_matches=threat_matches,
        policy_gaps=policy_gaps,
        requested_mode=payload.mode,
    )


@router.post("/orchestrate")
async def run_orchestration(
    log_files: list[UploadFile] = File(default=[]),
    target_files: list[UploadFile] = File(default=[]),
    use_sample_logs: bool = Form(default=True),
    use_sample_target: bool = Form(default=True),
    mode: str | None = Form(default=None),
    include_ml: bool = Form(default=True),
    user: dict = Depends(get_current_user),
):
    log_dir: Path | None = None
    target_dir: Path | None = None
    try:
        log_paths: list[str] | None = None
        target_path: str | None = None
        input_parts: list[str] = []

        valid_logs = [f for f in log_files if f.filename]
        if valid_logs and not use_sample_logs:
            for f in valid_logs:
                if Path(f.filename).suffix.lower() not in ALLOWED_LOG_EXTS:
                    raise HTTPException(status_code=400, detail=f"Unsupported log file '{f.filename}'.")
            log_dir, saved_logs = await save_uploaded_files(valid_logs, "orch_logs")
            log_paths = saved_logs
            input_parts.append(f"Logs: {', '.join(Path(p).name for p in saved_logs)}")
        else:
            input_parts.append("Logs: bundled sample")

        valid_targets = [f for f in target_files if f.filename]
        if valid_targets and not use_sample_target:
            for f in valid_targets:
                name = Path(f.filename).name
                ext = Path(f.filename).suffix.lower()
                if name not in ALLOWED_TARGET_NAMES and ext not in ALLOWED_TARGET_EXTS:
                    raise HTTPException(status_code=400, detail=f"Unsupported target file '{name}'.")
            target_dir, saved_targets = await save_uploaded_files(valid_targets, "orch_target")
            target_path = str(target_dir)
            input_parts.append(f"Target: {', '.join(Path(p).name for p in saved_targets)}")
        else:
            input_parts.append("Target: bundled sample")

        return execute_full_orchestration(
            user_id=user["id"],
            log_paths=log_paths,
            target_system_dir=target_path,
            requested_mode=mode,
            include_ml=include_ml,
            input_label=" | ".join(input_parts),
        )
    finally:
        cleanup_dir(log_dir)
        cleanup_dir(target_dir)
