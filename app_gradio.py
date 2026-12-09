#!/usr/bin/env python3
"""
app_gradio.py
--------------
A simple Gradio web UI for the Cyber Security AI Agent pipeline.

This wraps the exact same LangGraph pipeline used by main.py (same agents,
same demo/live mode switch) behind a "Run Security Scan" button, and renders
the results as tables and formatted panels instead of a markdown file.

Beyond main.py, this UI also lets you upload your own input files instead of
using the bundled mock data:

  * Log files       -> any number of .log/.txt files. Each file is checked
                        against both the auth-log heuristics and the
                        network-log heuristics, so you don't need to know
                        which is which.
  * Target system    -> requirements.txt, a Dockerfile, and/or .py source
                        files to run the static vulnerability scan against.
  * (Advanced) a custom CVE/advisory JSON knowledge base and/or custom
    compliance-control markdown files, to replace the bundled RAG corpora.

Anything left empty falls back to the bundled sample data, so the app still
works exactly as before with zero uploads.

Usage:
    python3 app_gradio.py
Then open the local URL it prints (usually http://127.0.0.1:7860).
"""

from __future__ import annotations

import shutil
import tempfile
import traceback
from pathlib import Path

import pandas as pd
import gradio as gr

from agents.llm_utils import get_mode
from orchestrator import build_graph

ROOT = Path(__file__).parent

DEFAULT_LOG_PATHS = [
    str(ROOT / "data" / "sample_logs" / "auth.log"),
    str(ROOT / "data" / "sample_logs" / "network.log"),
]
DEFAULT_TARGET_DIR = str(ROOT / "data" / "target_system")
DEFAULT_CVE_PATH = str(ROOT / "data" / "knowledge_base" / "cve_database.json")
DEFAULT_COMPLIANCE_DIR = str(ROOT / "data" / "knowledge_base" / "compliance_standards")
DEFAULT_IR_PLAYBOOK_PATH = str(ROOT / "data" / "knowledge_base" / "ir_playbook.json")

SEVERITY_EMOJI = {
    "CRITICAL": "🔴 CRITICAL",
    "HIGH": "🟠 HIGH",
    "MEDIUM": "🟡 MEDIUM",
    "LOW": "🟢 LOW",
    "INFO": "⚪ INFO",
}


# --- helpers to resolve uploads (or fall back to bundled defaults) --------

def _resolve_log_paths(files) -> tuple[list[str], bool]:
    """Returns (paths, is_custom)."""
    paths = [f for f in (files or []) if f]
    if not paths:
        return DEFAULT_LOG_PATHS, False
    return paths, True


def _materialize_dir(files, subdir_name: str, default_dir: str) -> tuple[str, bool]:
    """Copy a list of uploaded files into a fresh temp directory (so
    directory-glob-based scanning works regardless of Gradio's internal
    upload paths), or fall back to the bundled default directory if no
    files were uploaded. Returns (dir_path, is_custom).
    """
    uploaded = [f for f in (files or []) if f]
    if not uploaded:
        return default_dir, False
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"cyberagent_{subdir_name}_"))
    for f in uploaded:
        shutil.copy(f, tmp_dir / Path(f).name)
    return str(tmp_dir), True


def _resolve_single(file, default_path: str) -> tuple[str, bool]:
    if not file:
        return default_path, False
    return file, True


# --- render helpers ---------------------------------------------------

def _events_dataframe(events: list[dict]) -> pd.DataFrame:
    if not events:
        return pd.DataFrame(columns=["Severity", "Type", "Source IP", "Description"])
    return pd.DataFrame([
        {
            "Severity": SEVERITY_EMOJI.get(e["severity"], e["severity"]),
            "Type": e["type"],
            "Source IP": e["source_ip"],
            "Description": e["description"],
        }
        for e in events
    ])


def _findings_dataframe(findings: list[dict]) -> pd.DataFrame:
    if not findings:
        return pd.DataFrame(columns=["Severity", "Type", "Component", "Description"])
    return pd.DataFrame([
        {
            "Severity": SEVERITY_EMOJI.get(f["severity"], f["severity"]),
            "Type": f["type"],
            "Component": f["component"],
            "Description": f["description"],
        }
        for f in findings
    ])


def _threat_intel_markdown(matches: list[dict]) -> str:
    if not matches:
        return "_No threat intelligence correlations were produced._"
    lines = []
    for m in matches:
        cves = ", ".join(m["matched_cves"]) or "none"
        lines.append(f"**{m['finding_type']}** (source: {m['source']}) → matched: `{cves}`\n\n"
                      f"> {m['analysis'].splitlines()[0]}\n")
    return "\n\n".join(lines)


def _policy_markdown(gaps: list[dict]) -> str:
    if not gaps:
        return "_No compliance gaps were produced._"
    lines = []
    for g in gaps:
        controls = ", ".join(g["matched_controls"]) or "none"
        lines.append(f"**{g['finding_type']}** → controls: `{controls}`\n\n> {g['recommendation']}\n")
    return "\n\n".join(lines)


def _action_plan_markdown(plan: dict) -> str:
    if not plan:
        return "_No action plan was produced._"

    def _section(title, items):
        if not items:
            return f"### {title}\n_None required._\n"
        body = "\n".join(f"{i + 1}. {item}" for i, item in enumerate(items))
        return f"### {title}\n{body}\n"

    parts = [
        f"**Executive summary:** {plan.get('executive_summary', '')}",
        _section("🚨 Immediate Containment", plan.get("immediate_containment_actions", [])),
        _section("🛠️ Remediation", plan.get("remediation_actions", [])),
        _section("📋 Longer-Term Policy Recommendations", plan.get("policy_recommendations", [])),
    ]
    return "\n\n".join(parts)


def run_pipeline(log_files, target_files, cve_file, compliance_files):
    """Executed when the user clicks 'Run Security Scan'.

    Every argument is optional (may be None / empty). Anything not supplied
    falls back to the bundled mock data so the button always produces a
    result, even with zero uploads.
    """
    log_paths, logs_custom = _resolve_log_paths(log_files)
    target_dir, target_custom = _materialize_dir(target_files, "target", DEFAULT_TARGET_DIR)
    cve_path, cve_custom = _resolve_single(cve_file, DEFAULT_CVE_PATH)
    compliance_dir, compliance_custom = _materialize_dir(compliance_files, "compliance", DEFAULT_COMPLIANCE_DIR)

    initial_state = {
        "log_paths": log_paths,
        "target_system_dir": target_dir,
        "cve_kb_path": cve_path,
        "compliance_kb_dir": compliance_dir,
        "ir_playbook_path": DEFAULT_IR_PLAYBOOK_PATH,
        "mode": get_mode(),
        "trace": [],
    }

    try:
        graph = build_graph()
        final_state = graph.invoke(initial_state)
    except Exception as e:  # noqa: BLE001 - surface any parse/format error to the UI instead of crashing it
        error_md = (
            f"### ⚠️ The scan failed to run\n\n"
            f"```\n{type(e).__name__}: {e}\n```\n\n"
            "This usually means an uploaded file doesn't match the expected format "
            "(see the notes above each upload box, or `README.md` for the exact schema). "
            "Fix the file and try again, or clear the upload to fall back to the bundled sample."
        )
        empty_df = pd.DataFrame()
        return error_md, empty_df, empty_df, "", "", ""

    mode = final_state.get("mode", "demo")
    severity = final_state.get("overall_severity", "INFO")
    plan = final_state.get("incident_plan", {})

    inputs_note = (
        f"Logs: {'📤 uploaded' if logs_custom else '📦 bundled sample'} ({len(log_paths)} file(s)) · "
        f"Target system: {'📤 uploaded' if target_custom else '📦 bundled sample'} · "
        f"CVE KB: {'📤 uploaded' if cve_custom else '📦 bundled default'} · "
        f"Compliance KB: {'📤 uploaded' if compliance_custom else '📦 bundled default'}"
    )

    summary_md = (
        f"### Overall severity: {SEVERITY_EMOJI.get(severity, severity)}\n\n"
        f"**Mode:** `{mode}`  \n"
        f"**Inputs used:** {inputs_note}  \n"
        f"**Log anomalies detected:** {len(final_state.get('detected_events', []))}  \n"
        f"**Vulnerability findings:** {len(final_state.get('vuln_findings', []))}  \n\n"
        f"{plan.get('executive_summary', '')}"
    )

    events_df = _events_dataframe(final_state.get("detected_events", []))
    findings_df = _findings_dataframe(final_state.get("vuln_findings", []))
    threat_md = _threat_intel_markdown(final_state.get("threat_matches", []))
    policy_md = _policy_markdown(final_state.get("policy_gaps", []))
    action_md = _action_plan_markdown(plan)

    return summary_md, events_df, findings_df, threat_md, policy_md, action_md


def build_ui() -> gr.Blocks:
    mode = get_mode()
    mode_note = (
        "✅ Running in **demo mode** — no API key needed, everything below is generated locally."
        if mode == "demo" else
        "🔑 Running in **live mode** — agent synthesis will call a real LLM."
    )

    with gr.Blocks(title="Cyber Security AI Agent", theme=gr.themes.Soft()) as demo:
        gr.Markdown("# 🛡️ Cyber Security AI Agent")
        gr.Markdown(
            "A multi-agent, RAG-augmented pipeline: Log Monitor → Vulnerability Scanner → "
            "Threat Intelligence → Policy Checker → Incident Response."
        )
        gr.Markdown(mode_note)

        gr.Markdown("## 1. Upload files (all optional)")
        with gr.Row():
            log_files_in = gr.File(
                label="Log files (.log / .txt) — auth and/or firewall-style logs",
                file_count="multiple",
            )
            target_files_in = gr.File(
                label="Target system files — requirements.txt, Dockerfile, .py source",
                file_count="multiple",
            )
        gr.Markdown(
            "_Leave a box empty to use the bundled sample data for that input. Log detection is "
            "**rule-based**, not a general-purpose parser — it expects OpenSSH `auth.log`-style and "
            "firewall-style lines similar to `data/sample_logs/`. A very different log format will "
            "simply produce zero detections rather than an error._"
        )

        with gr.Accordion("⚙️ Advanced: replace the RAG knowledge bases", open=False):
            with gr.Row():
                cve_file_in = gr.File(
                    label="Custom CVE / advisory database (.json — same schema as "
                          "data/knowledge_base/cve_database.json)",
                    file_count="single",
                )
                compliance_files_in = gr.File(
                    label="Custom compliance control excerpts (.md files — same schema as "
                          "data/knowledge_base/compliance_standards/)",
                    file_count="multiple",
                )

        gr.Markdown("## 2. Run")
        run_btn = gr.Button("▶️  Run Security Scan", variant="primary")
        summary_out = gr.Markdown(label="Summary")

        with gr.Tabs():
            with gr.Tab("🖥️ Log Monitor"):
                events_out = gr.Dataframe(label="Detected Events", wrap=True)
            with gr.Tab("🔎 Vulnerability Scanner"):
                findings_out = gr.Dataframe(label="Vulnerability Findings", wrap=True)
            with gr.Tab("🌐 Threat Intelligence (RAG)"):
                threat_out = gr.Markdown()
            with gr.Tab("📜 Policy Checker (RAG)"):
                policy_out = gr.Markdown()
            with gr.Tab("🚑 Incident Response Plan"):
                action_out = gr.Markdown()

        run_btn.click(
            fn=run_pipeline,
            inputs=[log_files_in, target_files_in, cve_file_in, compliance_files_in],
            outputs=[summary_out, events_out, findings_out, threat_out, policy_out, action_out],
        )

    return demo


if __name__ == "__main__":
    ui = build_ui()
    ui.launch(server_port=7862)
