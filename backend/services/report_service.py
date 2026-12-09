"""
report_service.py
-----------------
Generates downloadable PDF security reports from persisted scan investigations
using fpdf2, and stores report metadata in SQLite.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.enums import WrapMode, XPos, YPos

from backend.config import REPORT_DIR
from backend.db.models import get_scan_detail, save_report_record


def _safe_text(value: Any) -> str:
    """Normalize text for built-in Latin-1 PDF fonts without raising encoding errors."""
    text = str(value or "")
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2192": "->",
        "\u2022": "*",
        "\u00b7": "|",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", errors="replace").decode("latin-1")


class CyberGuardPDF(FPDF):
    def header(self):
        self.set_fill_color(34, 45, 80)  # Primary navy #222D50
        self.rect(0, 0, 210, 22, "F")
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 13)
        self.set_xy(12, 6)
        self.cell(0, 6, "CYBERGUARD AI - Intelligent Security Operations", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_font("Helvetica", "", 8.5)
        self.set_xy(12, 13)
        self.cell(
            0, 5,
            "Autonomous Multi-Agent Threat Detection, Investigation & Incident Response Report",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT,
        )
        self.set_xy(self.l_margin, 26)

    def footer(self):
        self.set_y(-14)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 110, 140)
        self.cell(0, 8, f"CyberGuard AI Security Report  |  Page {self.page_no()}", align="C")


def _write_block(pdf: CyberGuardPDF, text: str, line_height: float = 5.0) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, line_height, _safe_text(text), wrapmode=WrapMode.CHAR)


def _section_heading(pdf: CyberGuardPDF, title: str) -> None:
    pdf.ln(3)
    pdf.set_x(pdf.l_margin)
    pdf.set_fill_color(230, 235, 255)  # Pastel lavender #E6EBFF
    pdf.set_text_color(34, 45, 80)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(pdf.epw, 8, f"  {_safe_text(title)}", fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)
    pdf.set_text_color(40, 48, 72)
    pdf.set_font("Helvetica", "", 9.5)


def generate_pdf_report(scan_id: int, user: dict[str, Any]) -> dict[str, Any]:
    scan = get_scan_detail(scan_id, user["id"])
    if not scan:
        raise ValueError(f"Scan #{scan_id} not found for current user.")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"cyberguard_scan_{scan_id}_{ts_slug}_{uuid.uuid4().hex[:6]}.pdf"
    file_path = REPORT_DIR / filename

    payload = scan.get("payload", {})
    plan = payload.get("incident_plan", {})
    events = payload.get("detected_events", [])
    vulns = payload.get("vuln_findings", [])
    threat_matches = payload.get("threat_matches") or payload.get("investigations") or []
    policy_gaps = payload.get("policy_gaps", [])
    traces = scan.get("traces", [])
    sev_analysis = payload.get("severity_analysis", {})

    pdf = CyberGuardPDF()
    pdf.set_left_margin(12)
    pdf.set_right_margin(12)
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    # Scan Metadata
    _section_heading(pdf, "1. Scan Details & Executive Overview")
    meta_lines = [
        f"Report Title: {scan['title']}",
        f"Scan ID: #{scan['id']}   |   Type: {scan['scan_type']}   |   Agent/Workflow: {scan['agent_name']}",
        f"Analyst: {user['full_name']} ({user['email']})   |   Organization: {user['organization']}",
        f"Execution Mode: {scan['mode'].upper()}   |   Timestamp (UTC): {scan['created_at']}",
        f"Overall Severity: {scan['overall_severity']}   |   Priority Score: {scan['priority_score']}/100",
        f"Inputs Analyzed: {scan['input_summary']}",
        "Analysis Scope: Point-in-time automated analysis (not continuous real-time agent monitoring).",
    ]
    for line in meta_lines:
        _write_block(pdf, line, 5.2)
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 9.5)
    _write_block(pdf, "Executive Summary:", 5.5)
    pdf.set_font("Helvetica", "", 9.5)
    _write_block(pdf, plan.get("executive_summary") or scan["summary"], 5.2)

    if sev_analysis.get("rules_triggered"):
        pdf.ln(1.5)
        pdf.set_font("Helvetica", "B", 9.5)
        _write_block(pdf, "Explainable Severity Rules Triggered:", 5.5)
        pdf.set_font("Helvetica", "", 9)
        for rule in sev_analysis["rules_triggered"]:
            _write_block(pdf, f"- {rule}", 5.0)

    # Log Events
    _section_heading(pdf, f"2. Detected Security Events ({len(events)})")
    if not events:
        _write_block(pdf, "No log-based anomalous events in this scan.", 5.2)
    else:
        for idx, ev in enumerate(events, start=1):
            pdf.set_font("Helvetica", "B", 9.5)
            _write_block(
                pdf,
                f"{idx}. [{ev.get('severity', 'INFO')}] {ev.get('type')} | Source IP: {ev.get('source_ip', 'unknown')}",
                5.2,
            )
            pdf.set_font("Helvetica", "", 9)
            _write_block(pdf, f"Description: {ev.get('description', '')}", 4.8)
            ev_list = ev.get("evidence", [])[:4]
            if ev_list:
                pdf.set_text_color(90, 100, 130)
                _write_block(pdf, "Evidence: " + " | ".join(str(x) for x in ev_list), 4.5)
                pdf.set_text_color(40, 48, 72)
            pdf.ln(1)

    # Vulnerability Findings
    _section_heading(pdf, f"3. Static Vulnerability Findings ({len(vulns)})")
    if not vulns:
        _write_block(pdf, "No static source/container/dependency vulnerabilities in this scan.", 5.2)
    else:
        for idx, f in enumerate(vulns, start=1):
            pdf.set_font("Helvetica", "B", 9.5)
            _write_block(
                pdf,
                f"{idx}. [{f.get('severity', 'MEDIUM')}] {f.get('type')} | Component: {f.get('component', 'target')}",
                5.2,
            )
            pdf.set_font("Helvetica", "", 9)
            _write_block(pdf, f"Finding: {f.get('description', '')}", 4.8)
            if f.get("remediation"):
                _write_block(pdf, f"Remediation: {f['remediation']}", 4.8)
            pdf.ln(1)

    # Threat Intelligence
    _section_heading(pdf, f"4. Threat Intelligence Correlations ({len(threat_matches)})")
    if not threat_matches:
        _write_block(pdf, "No threat intelligence correlations in this scan.", 5.2)
    else:
        for idx, m in enumerate(threat_matches, start=1):
            cves = ", ".join(m.get("matched_cves", [])) or "None"
            pdf.set_font("Helvetica", "B", 9.5)
            _write_block(pdf, f"{idx}. {m.get('finding_type', 'query')} -> Matched CVEs: {cves}", 5.2)
            pdf.set_font("Helvetica", "", 9)
            _write_block(pdf, m.get("analysis", ""), 4.8)
            pdf.ln(1)

    # Policy & Compliance
    _section_heading(pdf, f"5. Compliance & Policy Observations ({len(policy_gaps)})")
    pdf.set_font("Helvetica", "I", 8.5)
    _write_block(
        pdf,
        "Note: Automated RAG control mapping highlights relevant ISO 27001 / NIST CSF / SOC 2 excerpts and does not constitute formal certification or a complete audit.",
        4.6,
    )
    pdf.set_font("Helvetica", "", 9)
    if not policy_gaps:
        _write_block(pdf, "No compliance gaps mapped in this scan.", 5.2)
    else:
        for idx, g in enumerate(policy_gaps, start=1):
            ctrls = ", ".join(g.get("matched_controls", [])) or "None"
            pdf.set_font("Helvetica", "B", 9)
            _write_block(pdf, f"{idx}. {g.get('finding_type')} -> Controls: {ctrls}", 5.0)
            pdf.set_font("Helvetica", "", 9)
            _write_block(pdf, f"Recommendation: {g.get('recommendation', '')}", 4.8)

    # Recommended Response Actions
    _section_heading(pdf, "6. Recommended Incident Response Actions")
    for label, key in [
        ("Immediate Containment Actions", "immediate_containment_actions"),
        ("Remediation Steps", "remediation_actions"),
        ("Recovery Procedures", "recovery_procedures"),
        ("Longer-Term Policy Recommendations", "policy_recommendations"),
    ]:
        items = plan.get(key, [])
        pdf.set_font("Helvetica", "B", 9.5)
        _write_block(pdf, f"{label}:", 5.5)
        pdf.set_font("Helvetica", "", 9)
        if not items:
            _write_block(pdf, "  - None required.", 4.8)
        else:
            for i, item in enumerate(items, start=1):
                _write_block(pdf, f"  {i}. {item}", 4.8)
        pdf.ln(1)

    # Agent Execution Trace
    _section_heading(pdf, "7. Multi-Agent Execution Trace")
    if not traces:
        _write_block(pdf, "No agent trace entries recorded.", 5.2)
    else:
        for t in traces:
            line = (
                f"[{t['status'].upper()}] {t['agent_name']} ({t['parallel_group']}) | "
                f"Findings: {t['findings_count']} | Duration: {t['duration_ms']} ms | "
                f"Completed: {t['completed_at']}"
            )
            _write_block(pdf, line, 4.8)
            if t.get("error"):
                _write_block(pdf, f"   Error: {t['error']}", 4.5)

    pdf.output(str(file_path))

    report_row = save_report_record(
        scan_id=scan_id,
        user_id=user["id"],
        title=f"PDF Security Report - {scan['title']} (Scan #{scan_id})",
        file_path=str(file_path),
        overall_severity=scan["overall_severity"],
    )
    return report_row
