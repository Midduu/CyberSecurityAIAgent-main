"""
threat_intel_agent.py
-----------------------
Correlates findings from the Log Monitor Agent and Vulnerability Scanner
Agent against a CVE / threat-advisory knowledge base using Retrieval-
Augmented Generation.

Two retrieval backends are used, matching the project's demo/live mode split:

  DEMO mode -> agents/rag_utils.py's dependency-free TF-IDF retriever
               (no network calls, fully offline/free/reproducible).

  LIVE mode -> agents/vector_store.py's real embedding + LanceDB vector
               similarity search, with metadata filtering (CVE severity /
               affected software) applied alongside the vector search, and
               the retrieved context sent to a real LLM via OpenRouter for
               synthesis.

Either way, each finding is turned into a retrieval query, the retriever
returns the most relevant CVE/advisory entries, and the agent synthesizes a
grounded explanation of why the match is relevant and how severe it is.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agents import vector_store
from agents.llm_utils import call_llm, get_mode
from agents.rag_utils import Document, TfidfRetriever
from agents.state import AgentState
from agents.vuln_scanner_agent import KNOWN_VULNERABLE_PACKAGES


def _load_cve_documents(path: str) -> list[Document]:
    entries = json.loads(Path(path).read_text())
    docs = []
    for e in entries:
        text = " ".join([
            e["id"], e["summary"], " ".join(e.get("affected_software", [])), " ".join(e.get("keywords", []))
        ])
        docs.append(Document(doc_id=e["id"], text=text, metadata=e))
    return docs


def _query_for_event(event: dict[str, Any]) -> str:
    return f"{event['type']} {event['description']}"


def _query_for_finding(finding: dict[str, Any]) -> str:
    return f"{finding['type']} {finding.get('component', '')} {finding['description']}"


# ---------- DEMO mode: TF-IDF retrieval + templated synthesis ----------

def _synthesize_demo(source_label: str, matches: list[tuple[Document, float]]) -> str:
    if not matches:
        return f"No closely related CVE/advisory found in the knowledge base for: {source_label}."
    lines = [f"Correlated '{source_label}' against the threat intelligence knowledge base:"]
    for doc, score in matches:
        cve = doc.metadata
        lines.append(
            f"  - {cve['id']} (CVSS {cve['cvss']}, {cve['severity']}, relevance={score:.2f}): {cve['summary']}"
        )
    return "\n".join(lines)


def _run_demo(state: AgentState) -> list[dict[str, Any]]:
    retriever = TfidfRetriever(_load_cve_documents(state["cve_kb_path"]))
    threat_matches: list[dict[str, Any]] = []

    for event in state.get("detected_events", []):
        query = _query_for_event(event)
        matches = retriever.retrieve(query, k=2)
        threat_matches.append({
            "source": "log_monitor",
            "finding_type": event["type"],
            "finding_description": event["description"],
            "matched_cves": [doc.metadata["id"] for doc, _ in matches],
            "analysis": _synthesize_demo(event["description"], matches),
        })

    for finding in state.get("vuln_findings", []):
        query = _query_for_finding(finding)
        matches = retriever.retrieve(query, k=2)
        threat_matches.append({
            "source": "vuln_scanner",
            "finding_type": finding["type"],
            "finding_description": finding["description"],
            "matched_cves": [doc.metadata["id"] for doc, _ in matches],
            "analysis": _synthesize_demo(finding["description"], matches),
        })

    return threat_matches


# ---------- LIVE mode: embedding + LanceDB vector search + LLM synthesis ----------

def _synthesize_live(source_label: str, matches: list[dict[str, Any]]) -> str:
    context = "\n".join(f"- {m['doc_id']}: {m['summary']}" for m in matches)
    system_prompt = (
        "You are a Threat Intelligence Agent in a cybersecurity multi-agent system. "
        "Given a detected finding and retrieved CVE/advisory context, explain in 2-3 concise "
        "sentences why the finding is concerning and which retrieved CVE(s) are most relevant. "
        "Be precise and avoid speculation beyond the provided context."
    )
    user_prompt = f"Finding: {source_label}\n\nRetrieved context:\n{context}"
    return call_llm(system_prompt, user_prompt)


def _run_live(state: AgentState) -> list[dict[str, Any]]:
    table = vector_store.get_cve_table(state["cve_kb_path"])
    threat_matches: list[dict[str, Any]] = []

    for event in state.get("detected_events", []):
        query = _query_for_event(event)
        matches = vector_store.search_cve(
            table, query, k=2, exclude_low=event.get("severity") in ("CRITICAL", "HIGH"),
        )
        threat_matches.append({
            "source": "log_monitor",
            "finding_type": event["type"],
            "finding_description": event["description"],
            "matched_cves": [m["doc_id"] for m in matches],
            "analysis": _synthesize_live(event["description"], matches) if matches
            else f"No closely related CVE/advisory found in the knowledge base for: {event['description']}.",
        })

    for finding in state.get("vuln_findings", []):
        query = _query_for_finding(finding)
        # only vulnerable_dependency findings have a component that's an actual
        # package name (e.g. "flask") we can filter on; other finding types'
        # component is a location label ("Dockerfile", "app.py:13") that would
        # wrongly zero out results if used as an affected_software filter
        component = finding.get("component")
        software = component if component in KNOWN_VULNERABLE_PACKAGES else None
        matches = vector_store.search_cve(
            table, query, k=2, software=software,
            exclude_low=finding.get("severity") in ("CRITICAL", "HIGH"),
        )
        threat_matches.append({
            "source": "vuln_scanner",
            "finding_type": finding["type"],
            "finding_description": finding["description"],
            "matched_cves": [m["doc_id"] for m in matches],
            "analysis": _synthesize_live(finding["description"], matches) if matches
            else f"No closely related CVE/advisory found in the knowledge base for: {finding['description']}.",
        })

    return threat_matches


def run(state: AgentState) -> dict[str, Any]:
    mode = state.get("mode") or get_mode()
    threat_matches = _run_live(state) if mode == "live" else _run_demo(state)

    backend = "embedding + LanceDB vector search" if mode == "live" else "TF-IDF"
    trace_line = (f"[Threat Intelligence Agent] ran RAG lookup ({mode} mode, {backend}) over the CVE "
                  f"knowledge base for "
                  f"{len(state.get('detected_events', [])) + len(state.get('vuln_findings', []))} finding(s).")

    return {"threat_matches": threat_matches, "trace": [trace_line]}
