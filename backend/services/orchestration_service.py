"""
orchestration_service.py
------------------------
Executes the 5-agent LangGraph StateGraph (with concurrent fan-out of
Log Monitoring and Vulnerability Scanner, joining at Threat Intelligence ->
Policy Checker -> Incident Response) and captures structured per-agent execution
traces with timestamps, durations, findings counts, and error tracking.
"""

from __future__ import annotations

import operator
import time
from datetime import datetime, timezone
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

from agents import (
    incident_response_agent,
    log_monitor_agent,
    policy_checker_agent,
    threat_intel_agent,
    vuln_scanner_agent,
)
from agents.incident_response_agent import (
    calculate_explainable_severity,
    generate_recovery_procedures,
)
from agents.ml_log_detector import run_ml_analysis
from backend.config import (
    DEFAULT_COMPLIANCE_KB_DIR,
    DEFAULT_CVE_KB_PATH,
    DEFAULT_IR_PLAYBOOK_PATH,
    DEFAULT_LOG_PATHS,
    DEFAULT_TARGET_DIR,
    get_effective_mode,
)


class TracedAgentState(TypedDict, total=False):
    log_paths: list[str]
    target_system_dir: str
    cve_kb_path: str
    compliance_kb_dir: str
    ir_playbook_path: str
    mode: str
    detected_events: list[dict[str, Any]]
    vuln_findings: list[dict[str, Any]]
    threat_matches: list[dict[str, Any]]
    policy_gaps: list[dict[str, Any]]
    incident_plan: dict[str, Any]
    overall_severity: str
    trace: Annotated[list[str], operator.add]
    execution_traces: Annotated[list[dict[str, Any]], operator.add]


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_traced_node(
    agent_name: str,
    task_description: str,
    parallel_group: str,
    fn,
    count_fn,
):
    def _wrapped(state: TracedAgentState) -> dict[str, Any]:
        started_at = _iso_now()
        t0 = time.perf_counter()
        try:
            out = fn(state)
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            completed_at = _iso_now()
            trace_entry = {
                "agent_name": agent_name,
                "task_description": task_description,
                "status": "completed",
                "findings_count": int(count_fn(out)),
                "started_at": started_at,
                "completed_at": completed_at,
                "duration_ms": duration_ms,
                "error": None,
                "parallel_group": parallel_group,
            }
            return {**out, "execution_traces": [trace_entry]}
        except Exception as exc:  # noqa: BLE001
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            completed_at = _iso_now()
            trace_entry = {
                "agent_name": agent_name,
                "task_description": task_description,
                "status": "error",
                "findings_count": 0,
                "started_at": started_at,
                "completed_at": completed_at,
                "duration_ms": duration_ms,
                "error": f"{type(exc).__name__}: {exc}",
                "parallel_group": parallel_group,
            }
            return {
                "trace": [f"[{agent_name}] ERROR: {type(exc).__name__}: {exc}"],
                "execution_traces": [trace_entry],
            }

    return _wrapped


def build_traced_graph():
    graph = StateGraph(TracedAgentState)

    graph.add_node(
        "log_monitor",
        _make_traced_node(
            "Log Monitor Agent",
            "Parse authentication and firewall logs for brute-force, privilege escalation, port scans, and exfiltration.",
            "concurrent-fanout",
            log_monitor_agent.run,
            lambda out: len(out.get("detected_events", [])),
        ),
    )
    graph.add_node(
        "vuln_scanner",
        _make_traced_node(
            "Vulnerability Scanner Agent",
            "Statically analyze requirements.txt, Dockerfile, and application source files for security weaknesses.",
            "concurrent-fanout",
            vuln_scanner_agent.run,
            lambda out: len(out.get("vuln_findings", [])),
        ),
    )
    graph.add_node(
        "threat_intel",
        _make_traced_node(
            "Threat Intelligence Agent",
            "Correlate combined log and code findings against the CVE/advisory RAG knowledge base.",
            "fan-in-sequential",
            threat_intel_agent.run,
            lambda out: len(out.get("threat_matches", [])),
        ),
    )
    graph.add_node(
        "policy_checker",
        _make_traced_node(
            "Security Policy Checker Agent",
            "Map detected findings to ISO 27001, NIST CSF, and SOC 2 controls via RAG retrieval.",
            "fan-in-sequential",
            policy_checker_agent.run,
            lambda out: len(out.get("policy_gaps", [])),
        ),
    )
    graph.add_node(
        "incident_response",
        _make_traced_node(
            "Incident Response Agent",
            "Synthesize prioritized containment, remediation, and recovery actions with explainable severity rules.",
            "fan-in-sequential",
            incident_response_agent.run,
            lambda out: len(out.get("incident_plan", {}).get("immediate_containment_actions", []))
            + len(out.get("incident_plan", {}).get("remediation_actions", [])),
        ),
    )

    graph.add_edge(START, "log_monitor")
    graph.add_edge(START, "vuln_scanner")
    graph.add_edge("log_monitor", "threat_intel")
    graph.add_edge("vuln_scanner", "threat_intel")
    graph.add_edge("threat_intel", "policy_checker")
    graph.add_edge("policy_checker", "incident_response")
    graph.add_edge("incident_response", END)

    return graph.compile()


def run_integrated_investigation(
    *,
    log_paths: list[str] | None = None,
    target_system_dir: str | None = None,
    requested_mode: str | None = None,
    include_ml: bool = True,
) -> dict[str, Any]:
    """Run the full 5-agent LangGraph investigation pipeline and return structured output + traces."""
    effective_mode, mode_warning = get_effective_mode(requested_mode)
    resolved_logs = log_paths or DEFAULT_LOG_PATHS
    resolved_target = target_system_dir or DEFAULT_TARGET_DIR

    initial_state: TracedAgentState = {
        "log_paths": resolved_logs,
        "target_system_dir": resolved_target,
        "cve_kb_path": DEFAULT_CVE_KB_PATH,
        "compliance_kb_dir": DEFAULT_COMPLIANCE_KB_DIR,
        "ir_playbook_path": DEFAULT_IR_PLAYBOOK_PATH,
        "mode": effective_mode,
        "trace": [],
        "execution_traces": [],
    }

    graph = build_traced_graph()
    final_state = graph.invoke(initial_state)

    events = final_state.get("detected_events", [])
    vulns = final_state.get("vuln_findings", [])
    threat_matches = final_state.get("threat_matches", [])
    policy_gaps = final_state.get("policy_gaps", [])
    plan = final_state.get("incident_plan", {})

    severity_analysis = calculate_explainable_severity(events, vulns)
    recovery_procedures = generate_recovery_procedures(events, vulns)
    plan["recovery_procedures"] = recovery_procedures

    ml_analysis = None
    if include_ml:
        all_lines: list[str] = []
        for p in resolved_logs:
            all_lines.extend(log_monitor_agent._read_lines(p))
        ml_analysis = run_ml_analysis(all_lines)

    return {
        "mode": effective_mode,
        "mode_warning": mode_warning,
        "overall_severity": final_state.get("overall_severity", severity_analysis["overall_severity"]),
        "severity_analysis": severity_analysis,
        "detected_events": events,
        "vuln_findings": vulns,
        "threat_matches": threat_matches,
        "policy_gaps": policy_gaps,
        "incident_plan": plan,
        "ml_analysis": ml_analysis,
        "trace_messages": final_state.get("trace", []),
        "execution_traces": final_state.get("execution_traces", []),
        "used_sample_logs": log_paths is None,
        "used_sample_target": target_system_dir is None,
        "safety_notice": (
            "Point-in-time investigation completed. CyberGuard AI does not execute destructive "
            "remediation actions automatically."
        ),
    }
