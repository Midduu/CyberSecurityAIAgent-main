"""
incident_response_agent.py
----------------------------
The final synthesis step. Takes everything the other four agents produced
(detected log anomalies, static vulnerability findings, correlated threat
intelligence, and compliance gaps) and produces a single prioritized,
step-by-step incident response action plan -- the deliverable a human
security engineer would actually act on.

Priority ordering: CRITICAL detected_events (active/likely compromise)
first, then CRITICAL vuln_findings, then HIGH, then MEDIUM, with policy
recommendations folded in as longer-term remediation items.

Two backends, matching the project's demo/live mode split:

  DEMO mode -> the action lists come from hardcoded if/elif type-dispatch
               tables below (_immediate_actions / _remediation_actions),
               and the summary is a deterministic template. No network
               calls, fully offline/reproducible.

  LIVE mode -> the action-plan generation is now RAG-based instead of
               type-dispatch: a small incident-response "playbook" knowledge
               base (data/knowledge_base/ir_playbook.json) is embedded into
               LanceDB (agents/vector_store.py), each distinct finding type
               retrieves its most relevant playbook entry via vector
               similarity search, and a single LLM call (JSON-mode) grounds
               the executive summary and both action lists in the retrieved
               playbook guidance -- tailored to this incident's specific
               IPs/accounts/components rather than generic advice. This
               covers finding types beyond whatever was hardcoded, since
               retrieval works over the whole playbook, not a fixed lookup
               table.
"""

from __future__ import annotations

import json as json_module
from typing import Any

from agents import vector_store
from agents.llm_utils import call_llm, get_mode
from agents.state import AgentState

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _overall_severity(events: list[dict], findings: list[dict]) -> str:
    severities = [e.get("severity", "LOW") for e in events] + [f.get("severity", "LOW") for f in findings]
    if not severities:
        return "INFO"
    return min(severities, key=lambda s: SEVERITY_ORDER.get(s, 9))


# ---------- DEMO mode: hardcoded type-dispatch + templated summary ----------

def _immediate_actions(events: list[dict]) -> list[str]:
    actions = []
    for e in sorted(events, key=lambda e: SEVERITY_ORDER.get(e["severity"], 9)):
        if e["type"] == "brute_force_then_success":
            actions.append(
                f"Immediately disable/rotate credentials for the compromised account and block source IP "
                f"{e['source_ip']} at the firewall/WAF. Force re-authentication with MFA for all admin accounts."
            )
        elif e["type"] == "privilege_escalation":
            actions.append(
                f"Audit and revoke any accounts created or modified during the incident window "
                f"(check for accounts like 'svc_backup'). Review sudoers changes on the affected host."
            )
        elif e["type"] == "possible_data_exfiltration":
            actions.append(
                f"Isolate the affected host from the network to stop further outbound transfer, and preserve "
                f"packet captures / flow logs for {e['source_ip']} for forensic review."
            )
        elif e["type"] == "port_scan":
            actions.append(
                f"Block/rate-limit source IP {e['source_ip']} at the perimeter firewall and confirm no internal "
                f"service accepted an unauthorized connection during the scan window."
            )
        elif e["type"] == "brute_force_attempt":
            actions.append(
                f"Enable account lockout / rate limiting for SSH on the affected host and add source IP "
                f"{e['source_ip']} to a watchlist or blocklist."
            )
    return actions


def _remediation_actions(findings: list[dict]) -> list[str]:
    actions = []
    for f in sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9)):
        if f["type"] == "vulnerable_dependency":
            actions.append(f"Upgrade {f['component']} beyond the vulnerable {f['version']} pin and re-run the "
                            f"vulnerability scan to confirm resolution.")
        elif f["type"] == "hardcoded_secret":
            actions.append(f"Remove the hardcoded secret at {f['component']}, rotate the exposed credential "
                            f"immediately, and migrate to a secrets manager (Vault/SSM/etc.).")
        elif f["type"] == "sql_injection_risk":
            actions.append(f"Refactor {f['component']} to use parameterized queries; add a regression test "
                            f"covering injection payloads.")
        elif f["type"] == "container_runs_as_root":
            actions.append("Add a non-root USER instruction to the Dockerfile and rebuild the image.")
        elif f["type"] == "outdated_base_image":
            actions.append(f"Rebuild {f['component']} from a current, digest-pinned, maintained base image.")
    return actions


def _synthesize_summary_demo(events, findings, severity) -> str:
    if not events and not findings:
        return "No anomalies or vulnerabilities were detected in this run. No incident response action required."
    n_crit_events = sum(1 for e in events if e["severity"] == "CRITICAL")
    n_crit_findings = sum(1 for f in findings if f["severity"] == "CRITICAL")
    return (
        f"This run surfaced {len(events)} log-based anomaly/anomalies and {len(findings)} static "
        f"vulnerability finding(s), for an overall severity of {severity}. "
        f"{n_crit_events} event(s) and {n_crit_findings} finding(s) are CRITICAL and indicate a likely "
        f"active compromise pattern (credential brute-force followed by a successful login and privilege "
        f"escalation) combined with exploitable weaknesses in the deployed application/container. "
        f"Immediate containment (credential rotation, IP blocking, host isolation) should be executed "
        f"before remediation and longer-term policy work begins."
    )


# ---------- shared (both modes) ----------

def _policy_recommendations(policy_gaps: list[dict]) -> list[str]:
    seen = set()
    recs = []
    for gap in policy_gaps:
        rec = gap.get("recommendation")
        if rec and rec not in seen:
            seen.add(rec)
            recs.append(rec)
    return recs


# ---------- LIVE mode: playbook RAG + JSON-mode LLM synthesis ----------

def _query_for_event(event: dict[str, Any]) -> str:
    return f"{event['type']} {event['description']}"


def _query_for_finding(finding: dict[str, Any]) -> str:
    return f"{finding['type']} {finding.get('component', '')} {finding['description']}"


def _retrieve_playbook_matches(events: list[dict], findings: list[dict], table) -> list[dict[str, Any]]:
    """Looks up the incident-response playbook once per distinct finding
    TYPE (not once per individual event/finding instance), since multiple
    events of the same type share the same playbook guidance -- keeps
    retrieval bounded regardless of how many raw events were detected."""
    queries_by_type: dict[str, str] = {}
    for e in events:
        queries_by_type.setdefault(e["type"], _query_for_event(e))
    for f in findings:
        queries_by_type.setdefault(f["type"], _query_for_finding(f))

    matches: list[dict[str, Any]] = []
    seen_doc_ids: set[str] = set()
    for query in queries_by_type.values():
        for m in vector_store.search_playbook(table, query, k=1):
            if m["doc_id"] not in seen_doc_ids:
                seen_doc_ids.add(m["doc_id"])
                matches.append(m)
    return matches


def _synthesize_plan_live(events, findings, matches, gaps, playbook_matches: list[dict[str, Any]]) -> dict[str, Any]:
    playbook_context = "\n\n".join(
        f"[{m['category']}] {m['title']}\n"
        f"  Immediate actions: {'; '.join(m['immediate_actions'])}\n"
        f"  Remediation actions: {'; '.join(m['remediation_actions'])}"
        for m in playbook_matches
    ) or "(no playbook entries retrieved)"

    system_prompt = (
        "You are the Incident Response Agent, the final synthesis step in a cybersecurity "
        "multi-agent pipeline. You are given the detected events, vulnerability findings, threat "
        "intel correlations, compliance gaps, and retrieved incident-response playbook guidance for "
        "this specific incident. Respond with a JSON object with exactly these keys: "
        "'executive_summary' (a concise 4-6 sentence executive summary -- what happened, how severe, "
        "overall recommended posture), 'immediate_containment_actions' (a JSON array of strings, one "
        "action per distinct issue, MADE SPECIFIC to this incident -- reference the actual IPs, "
        "accounts, components, or files from the findings, not generic advice), and "
        "'remediation_actions' (a JSON array of strings, same specificity). Ground every action in "
        "the retrieved playbook guidance below where relevant, but tailor it to this incident's "
        "specific details."
    )
    user_prompt = (
        f"Detected events: {events}\n\nVulnerability findings: {findings}\n\n"
        f"Threat intel matches: {matches}\n\nPolicy gaps: {gaps}\n\n"
        f"Retrieved playbook guidance:\n{playbook_context}"
    )
    raw = call_llm(system_prompt, user_prompt, json_mode=True)
    try:
        parsed = json_module.loads(raw)
    except json_module.JSONDecodeError:
        parsed = {}

    return {
        "executive_summary": parsed.get("executive_summary", raw),
        "immediate_containment_actions": parsed.get("immediate_containment_actions", []),
        "remediation_actions": parsed.get("remediation_actions", []),
    }


def run(state: AgentState) -> dict[str, Any]:
    mode = state.get("mode") or get_mode()
    events = state.get("detected_events", [])
    findings = state.get("vuln_findings", [])
    matches = state.get("threat_matches", [])
    gaps = state.get("policy_gaps", [])

    severity = _overall_severity(events, findings)

    if mode == "live":
        table = vector_store.get_playbook_table(state["ir_playbook_path"])
        playbook_matches = _retrieve_playbook_matches(events, findings, table)
        synthesized = _synthesize_plan_live(events, findings, matches, gaps, playbook_matches)
        summary = synthesized["executive_summary"]
        immediate = synthesized["immediate_containment_actions"]
        remediation = synthesized["remediation_actions"]
        backend_note = (f", grounded in {len(playbook_matches)} retrieved playbook entr"
                         f"{'y' if len(playbook_matches) == 1 else 'ies'} via embedding + LanceDB vector search")
    else:
        summary = _synthesize_summary_demo(events, findings, severity)
        immediate = _immediate_actions(events)
        remediation = _remediation_actions(findings)
        backend_note = ""

    plan = {
        "overall_severity": severity,
        "executive_summary": summary,
        "immediate_containment_actions": immediate,
        "remediation_actions": remediation,
        "policy_recommendations": _policy_recommendations(gaps),
    }

    trace_line = (f"[Incident Response Agent] synthesized final action plan ({mode} mode{backend_note}), "
                  f"overall severity={severity}.")

    return {"incident_plan": plan, "overall_severity": severity, "trace": [trace_line]}


SEVERITY_WEIGHTS = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2, "INFO": 0}


def calculate_explainable_severity(events: list[dict], findings: list[dict]) -> dict[str, Any]:
    """Compute an explainable incident priority score and severity level."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for item in events + findings:
        sev = item.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1

    raw_score = sum(counts[k] * SEVERITY_WEIGHTS[k] for k in counts)
    # Cap normalized score at 100 while preserving raw points for transparency
    priority_score = min(100, raw_score)
    overall = _overall_severity(events, findings)

    rules_triggered = []
    if counts["CRITICAL"] > 0:
        rules_triggered.append(
            f"Rule 1 (CRITICAL escalation): {counts['CRITICAL']} CRITICAL finding(s) detected -> overall priority CRITICAL (P1)."
        )
    elif counts["HIGH"] > 0:
        rules_triggered.append(
            f"Rule 2 (HIGH escalation): {counts['HIGH']} HIGH finding(s) detected -> overall priority HIGH (P2)."
        )
    elif counts["MEDIUM"] > 0:
        rules_triggered.append(
            f"Rule 3 (MEDIUM escalation): {counts['MEDIUM']} MEDIUM finding(s) detected -> overall priority MEDIUM (P3)."
        )
    else:
        rules_triggered.append("Rule 4 (Baseline): No HIGH/CRITICAL issues detected -> INFO/LOW priority (P4).")

    event_types = {e.get("type") for e in events}
    if "brute_force_then_success" in event_types and "privilege_escalation" in event_types:
        rules_triggered.append(
            "Kill-chain correlation rule: brute_force_then_success + privilege_escalation indicates active post-compromise progression."
        )
    if "possible_data_exfiltration" in event_types:
        rules_triggered.append(
            "Exfiltration escalation rule: anomalous large outbound transfer to external destination requires immediate host isolation."
        )

    priority_label = {"CRITICAL": "P1 - Immediate", "HIGH": "P2 - Urgent", "MEDIUM": "P3 - Scheduled", "LOW": "P4 - Advisory"}.get(overall, "P4 - Informational")

    return {
        "overall_severity": overall,
        "priority_label": priority_label,
        "priority_score": priority_score,
        "raw_weighted_score": raw_score,
        "severity_counts": counts,
        "rules_triggered": rules_triggered,
    }


def generate_recovery_procedures(events: list[dict], findings: list[dict]) -> list[str]:
    """Generate structured recovery procedures aligned with NIST CSF RC.RP."""
    procedures: list[str] = []
    event_types = {e.get("type") for e in events}
    finding_types = {f.get("type") for f in findings}

    if event_types & {"brute_force_then_success", "privilege_escalation", "possible_data_exfiltration"}:
        procedures.append(
            "Restore affected host from a verified pre-incident clean backup or golden image after forensic capture."
        )
        procedures.append(
            "Reset all local and service account credentials, invalidate active SSH keys/tokens, and enforce MFA before reconnecting."
        )
    if finding_types & {"hardcoded_secret", "sql_injection_risk", "vulnerable_dependency"}:
        procedures.append(
            "Deploy patched application build with rotated secrets and verified dependency lockfile to staging, then promote to production."
        )
    if finding_types & {"container_runs_as_root", "outdated_base_image"}:
        procedures.append(
            "Rebuild and redeploy container workloads using non-root USER privileges and digest-pinned base images."
        )
    if not procedures:
        procedures.append("Verify baseline system integrity, review audit logs, and resume normal monitoring operations.")
    else:
        procedures.append("Conduct post-incident lessons-learned review and re-run CyberGuard AI verification scan to confirm closure.")
    return procedures


def run_incident_response_standalone(
    events: list[dict],
    findings: list[dict],
    threat_matches: list[dict] | None = None,
    policy_gaps: list[dict] | None = None,
    ir_playbook_path: str | None = None,
    mode: str = "demo",
) -> dict[str, Any]:
    """Standalone execution helper for the Incident Response workspace."""
    from pathlib import Path

    playbook_path = ir_playbook_path or str(
        Path(__file__).parent.parent / "data" / "knowledge_base" / "ir_playbook.json"
    )
    state: AgentState = {
        "detected_events": events,
        "vuln_findings": findings,
        "threat_matches": threat_matches or [],
        "policy_gaps": policy_gaps or [],
        "ir_playbook_path": playbook_path,
        "mode": mode,
    }
    res = run(state)
    plan = res["incident_plan"]
    severity_analysis = calculate_explainable_severity(events, findings)
    recovery_procedures = generate_recovery_procedures(events, findings)

    return {
        "mode": mode,
        "overall_severity": res["overall_severity"],
        "severity_analysis": severity_analysis,
        "incident_plan": {
            **plan,
            "recovery_procedures": recovery_procedures,
        },
        "safety_notice": (
            "CyberGuard AI generates advisory containment, remediation, and recovery plans only. "
            "It NEVER automatically executes destructive security actions (such as blocking IPs, "
            "deleting user accounts, or isolating hosts)."
        ),
    }
