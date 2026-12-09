#!/usr/bin/env python3
"""
main.py
--------
Entry point for the Cyber Security AI Agent coursework prototype.

Runs the full LangGraph multi-agent pipeline over the bundled mock data
(sample logs + a mock target application) and prints/saves a consolidated
incident report.

Usage:
    python3 main.py                # demo mode (no API key needed)
    # or set OPENROUTER_API_KEY in .env for live LLM-backed mode
"""

from __future__ import annotations

import json
from pathlib import Path

from agents.llm_utils import get_mode
from orchestrator import build_graph

ROOT = Path(__file__).parent
REPORT_PATH = ROOT / "incident_report.md"


def build_initial_state(log_paths: list[str] | None = None, source_path: str | None = None) -> dict:
    """log_paths/source_path let a caller (e.g. app_gradio.py) point the
    pipeline at dynamically-provided input instead of the bundled mock data.
    Left as None (the CLI default), this is unchanged from before -- the two
    bundled sample log files and the bundled mock target_system/ directory.
    """
    return {
        "log_paths": log_paths or [
            str(ROOT / "data" / "sample_logs" / "auth.log"),
            str(ROOT / "data" / "sample_logs" / "network.log"),
        ],
        "target_system_dir": source_path or str(ROOT / "data" / "target_system"),
        "cve_kb_path": str(ROOT / "data" / "knowledge_base" / "cve_database.json"),
        "compliance_kb_dir": str(ROOT / "data" / "knowledge_base" / "compliance_standards"),
        "ir_playbook_path": str(ROOT / "data" / "knowledge_base" / "ir_playbook.json"),
        "mode": get_mode(),
        "trace": [],
    }


def render_report(final_state: dict) -> str:
    plan = final_state.get("incident_plan", {})
    lines = []
    lines.append("# Cyber Security AI Agent - Incident Report")
    lines.append("")
    lines.append(f"**Mode:** {final_state.get('mode')}  ")
    lines.append(f"**Overall severity:** {final_state.get('overall_severity')}")
    lines.append("")
    lines.append("## Pipeline Trace")
    for line in final_state.get("trace", []):
        lines.append(f"- {line}")
    lines.append("")

    lines.append("## 1. Log Monitor Agent - Detected Events")
    events = final_state.get("detected_events", [])
    if not events:
        lines.append("_No anomalous events detected._")
    for e in events:
        lines.append(f"- **[{e['severity']}] {e['type']}** ({e['source_ip']}): {e['description']}")
    lines.append("")

    lines.append("## 2. Vulnerability Scanner Agent - Findings")
    findings = final_state.get("vuln_findings", [])
    if not findings:
        lines.append("_No vulnerabilities found._")
    for f in findings:
        lines.append(f"- **[{f['severity']}] {f['type']}** ({f['component']}): {f['description']}")
        if f.get("analysis"):
            cves = ", ".join(f.get("matched_cves", [])) or "none"
            lines.append(f"  matched CVEs: {cves}")
            lines.append(f"  {f['analysis']}".replace("\n", "\n  "))
    lines.append("")

    lines.append("## 3. Threat Intelligence Agent - CVE Correlation")
    for m in final_state.get("threat_matches", []):
        lines.append(f"- **{m['finding_type']}** (source: {m['source']}) -> matched CVEs: "
                      f"{', '.join(m['matched_cves']) or 'none'}")
        lines.append(f"  {m['analysis']}".replace("\n", "\n  "))
    lines.append("")

    lines.append("## 4. Policy Checker Agent - Compliance Gaps")
    for g in final_state.get("policy_gaps", []):
        lines.append(f"- **{g['finding_type']}** -> controls: {', '.join(g['matched_controls']) or 'none'}")
        lines.append(f"  {g['analysis']}".replace("\n", "\n  "))
    lines.append("")

    lines.append("## 5. Incident Response Agent - Action Plan")
    lines.append(f"**Executive summary:** {plan.get('executive_summary', '')}")
    lines.append("")
    lines.append("### Immediate Containment Actions")
    for a in plan.get("immediate_containment_actions", []) or ["_None required._"]:
        lines.append(f"1. {a}")
    lines.append("")
    lines.append("### Remediation Actions")
    for a in plan.get("remediation_actions", []) or ["_None required._"]:
        lines.append(f"1. {a}")
    lines.append("")
    lines.append("### Longer-Term Policy Recommendations")
    for a in plan.get("policy_recommendations", []) or ["_None required._"]:
        lines.append(f"1. {a}")

    return "\n".join(lines)


def main():
    initial_state = build_initial_state()
    print(f"Running Cyber Security AI Agent pipeline in '{initial_state['mode']}' mode...\n")

    graph = build_graph()
    final_state = graph.invoke(initial_state)

    report_md = render_report(final_state)
    REPORT_PATH.write_text(report_md)

    print(report_md)
    print(f"\n\nFull report written to: {REPORT_PATH}")

    # also dump raw structured state for debugging / grading transparency
    debug_path = ROOT / "incident_report_raw.json"
    serializable = {k: v for k, v in final_state.items()}
    debug_path.write_text(json.dumps(serializable, indent=2, default=str))
    print(f"Raw structured state written to: {debug_path}")


if __name__ == "__main__":
    main()
