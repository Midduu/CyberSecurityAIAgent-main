"""
policy_checker_agent.py
-------------------------
Checks the findings produced elsewhere in the pipeline against a small
knowledge base of ISO 27001 / NIST CSF / SOC 2 control excerpts, again using
RAG: each finding is used as a retrieval query over the chunked compliance
documents, and the agent reports which control(s) are implicated and what
the compliance gap / recommendation is.

Two retrieval backends, matching the project's demo/live mode split (see
threat_intel_agent.py for the same pattern over a different knowledge base):

  DEMO mode -> agents/rag_utils.py's dependency-free TF-IDF retriever.
  LIVE mode -> agents/vector_store.py's embedding + LanceDB vector search,
               with the retrieved control excerpts sent to a real LLM via
               OpenRouter for synthesis.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from agents import vector_store
from agents.llm_utils import call_llm, get_mode
from agents.rag_utils import Document, TfidfRetriever
from agents.state import AgentState

CONTROL_ID_RE = re.compile(
    r"^((?:[A-Z]{1,4}[.\-][A-Za-z0-9.]+)|(?:[A-Z]{1,4}\d+(?:\.\d+)*)):?\s"
)


def _chunk_markdown(path: Path, standard_name: str) -> list[Document]:
    """Split a control-excerpt markdown file into one Document per individual
    control (e.g. one for "PR.AA: ...", one for "PR.PS: ..."), even when
    several controls sit inside the same "## Section Header" block, so
    retrieval can point back to a specific control rather than a whole
    section.
    """
    docs = []
    blocks = [b.strip() for b in path.read_text().split("\n\n") if b.strip()]
    chunk_index = 0
    for block in blocks:
        block_lines = block.splitlines()
        if block_lines[0].startswith("#"):
            block_lines = block_lines[1:]  # drop the "## Section Header" line
        if not block_lines:
            continue  # a block that was ONLY a header, e.g. the document title

        current_id = None
        current_lines: list[str] = []

        def flush():
            nonlocal chunk_index
            if not current_lines:
                return
            content = "\n".join(current_lines).strip()
            control_id = current_id or f"{standard_name}-{chunk_index}"
            chunk_index += 1
            docs.append(Document(
                doc_id=f"{standard_name}:{control_id}:{chunk_index}",
                text=content,
                metadata={"standard": standard_name, "control_id": control_id, "text": content},
            ))

        for line in block_lines:
            m = CONTROL_ID_RE.match(line)
            if m:
                flush()
                current_id = m.group(1)
                current_lines = [line]
            else:
                current_lines.append(line)
        flush()

    return docs


def _load_compliance_documents(kb_dir: str) -> list[Document]:
    docs = []
    for path in sorted(Path(kb_dir).glob("*.md")):
        standard_name = path.stem.upper()
        docs.extend(_chunk_markdown(path, standard_name))
    return docs


# ---------- DEMO mode: TF-IDF retrieval + templated synthesis ----------

def _synthesize_demo(finding_label: str, matches: list[tuple[Document, float]]) -> str:
    if not matches:
        return f"No directly relevant control found for: {finding_label}."
    lines = [f"Compliance controls implicated by '{finding_label}':"]
    for doc, score in matches:
        meta = doc.metadata
        lines.append(f"  - [{meta['standard']}] {meta['control_id']} (relevance={score:.2f}): {meta['text'][:220]}")
    return "\n".join(lines)


def _run_demo(state: AgentState) -> list[dict[str, Any]]:
    retriever = TfidfRetriever(_load_compliance_documents(state["compliance_kb_dir"]))
    policy_gaps: list[dict[str, Any]] = []
    all_findings = (
        [(e["type"], e["description"]) for e in state.get("detected_events", [])]
        + [(f["type"], f["description"]) for f in state.get("vuln_findings", [])]
    )

    for finding_type, description in all_findings:
        matches = retriever.retrieve(f"{finding_type} {description}", k=2)
        top_control = (
            f"{matches[0][0].metadata['standard']} {matches[0][0].metadata['control_id']}" if matches else None
        )
        recommendation = (
            f"Strengthen controls against '{finding_type}' by implementing {top_control}."
            if top_control else f"No mapped control found for '{finding_type}'; review manually against ISO 27001 / NIST CSF / SOC 2."
        )
        policy_gaps.append({
            "finding_type": finding_type,
            "finding_description": description,
            "matched_controls": [f"{d.metadata['standard']} {d.metadata['control_id']}" for d, _ in matches],
            "analysis": _synthesize_demo(description, matches),
            "recommendation": recommendation,
        })

    return policy_gaps


# ---------- LIVE mode: embedding + LanceDB vector search + LLM synthesis ----------

def _synthesize_live(finding_label: str, matches: list[dict[str, Any]]) -> str:
    context = "\n".join(f"- [{m['standard']} {m['control_id']}] {m['text']}" for m in matches)
    system_prompt = (
        "You are a Policy/Compliance Checker Agent. Given a security finding and retrieved control "
        "excerpts from ISO 27001, NIST CSF, and SOC 2, state in 2-3 sentences which control(s) are "
        "implicated, the specific compliance gap, and a concrete remediation recommendation."
    )
    user_prompt = f"Finding: {finding_label}\n\nRetrieved controls:\n{context}"
    return call_llm(system_prompt, user_prompt)


def _run_live(state: AgentState) -> list[dict[str, Any]]:
    table = vector_store.get_compliance_table(state["compliance_kb_dir"])
    policy_gaps: list[dict[str, Any]] = []
    all_findings = (
        [(e["type"], e["description"]) for e in state.get("detected_events", [])]
        + [(f["type"], f["description"]) for f in state.get("vuln_findings", [])]
    )

    for finding_type, description in all_findings:
        matches = vector_store.search_compliance(table, f"{finding_type} {description}", k=2)
        top_control = f"{matches[0]['standard']} {matches[0]['control_id']}" if matches else None
        recommendation = (
            f"Strengthen controls against '{finding_type}' by implementing {top_control}."
            if top_control else f"No mapped control found for '{finding_type}'; review manually against ISO 27001 / NIST CSF / SOC 2."
        )
        policy_gaps.append({
            "finding_type": finding_type,
            "finding_description": description,
            "matched_controls": [f"{m['standard']} {m['control_id']}" for m in matches],
            "analysis": _synthesize_live(description, matches) if matches
            else f"No directly relevant control found for: {description}.",
            "recommendation": recommendation,
        })

    return policy_gaps


def run(state: AgentState) -> dict[str, Any]:
    mode = state.get("mode") or get_mode()
    policy_gaps = _run_live(state) if mode == "live" else _run_demo(state)

    all_findings_count = len(state.get("detected_events", [])) + len(state.get("vuln_findings", []))
    backend = "embedding + LanceDB vector search" if mode == "live" else "TF-IDF"
    trace_line = (f"[Policy Checker Agent] ran RAG lookup ({mode} mode, {backend}) over ISO 27001 / NIST CSF / "
                  f"SOC 2 control excerpts for {all_findings_count} finding(s).")

    return {"policy_gaps": policy_gaps, "trace": [trace_line]}
