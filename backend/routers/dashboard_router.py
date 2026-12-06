"""
dashboard_router.py
-------------------
Protected API routes for Dashboard metrics, Analytics, Scan History, and PDF Reports,
plus public system status endpoint.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from agents.llm_utils import get_mode
from backend.auth.security import get_current_user
from backend.db.models import (
    get_analytics_data,
    get_dashboard_summary,
    get_report_by_id,
    get_scan_detail,
    list_user_reports,
    list_user_scans,
)
from backend.services.report_service import generate_pdf_report

router = APIRouter(prefix="/api", tags=["Dashboard, Analytics & Reports"])


@router.get("/system/status")
def system_status():
    env_mode = get_mode()
    return {
        "application": "CYBERGUARD AI - Intelligent Security Operations",
        "version": "2.0.0",
        "default_mode": env_mode,
        "openrouter_configured": env_mode == "live",
        "analysis_scope": "Point-in-time automated analysis (not continuous real-time daemon monitoring).",
    }


@router.get("/dashboard/summary")
def dashboard_summary(user: dict = Depends(get_current_user)):
    return get_dashboard_summary(user["id"])


@router.get("/analytics")
def analytics(user: dict = Depends(get_current_user)):
    return get_analytics_data(user["id"])


@router.get("/scans")
def scans(limit: int = 25, user: dict = Depends(get_current_user)):
    return {"scans": list_user_scans(user["id"], limit=min(max(limit, 1), 100))}


@router.get("/scans/{scan_id}")
def scan_detail(scan_id: int, user: dict = Depends(get_current_user)):
    scan = get_scan_detail(scan_id, user["id"])
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    return {"scan": scan}


@router.get("/reports")
def reports(user: dict = Depends(get_current_user)):
    return {"reports": list_user_reports(user["id"])}


@router.post("/reports/generate/{scan_id}")
def generate_report(scan_id: int, user: dict = Depends(get_current_user)):
    try:
        report = generate_pdf_report(scan_id, user)
        return {"report": report}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/reports/{report_id}/download")
def download_report(report_id: int, user: dict = Depends(get_current_user)):
    report = get_report_by_id(report_id, user["id"])
    if not report:
        raise HTTPException(status_code=404, detail=f"Report #{report_id} not found.")
    path = Path(report["file_path"])
    if not path.exists():
        raise HTTPException(status_code=404, detail="Generated PDF file is missing on disk.")
    return FileResponse(
        path=str(path),
        media_type="application/pdf",
        filename=path.name,
    )
