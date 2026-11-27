"""
vector_store.py
------------------
Real embedding-based retrieval used in LIVE mode.

Embeds the two knowledge bases (the mock CVE database and the chunked
compliance-standard excerpts) with an OpenRouter-hosted embedding model
(`openai/text-embedding-3-small`), stores the vectors in a local LanceDB
table, and retrieves top-k matches via vector similarity search -- with
optional metadata filtering (CVE severity / affected software) applied
alongside the vector search.

DEMO mode does NOT use this module -- it keeps using the dependency-free
TF-IDF retriever in rag_utils.py, so the demo stays free/offline/reproducible
with no network calls. This module is only imported once get_mode() ==
"live", i.e. once an API key (and therefore network access) is already
required anyway.

The LanceDB table is built once and persisted under data/lancedb/; later
runs reuse it instead of re-embedding the same documents.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import lancedb
from lancedb.pydantic import LanceModel, Vector

from agents.llm_utils import _client

EMBEDDING_MODEL = "openai/text-embedding-3-small"
EMBEDDING_DIMS = 1536
DB_DIR = Path(__file__).parent.parent / "data" / "lancedb"


def embed(texts: list[str]) -> list[list[float]]:
    """Embed a batch of texts via OpenRouter. Only called in LIVE mode, so
    the caller is responsible for making sure a client is configured."""
    if _client is None:
        raise RuntimeError("embed() invoked without OPENROUTER_API_KEY configured")
    response = _client.embeddings.create(model=EMBEDDING_MODEL, input=texts)
    return [item.embedding for item in response.data]


# ---------- table schemas ----------

class CveDoc(LanceModel):
    doc_id: str
    text: str               # id + summary + affected_software + keywords -- embedding source
    summary: str             # clean summary, used for display/LLM context
    severity: str            # metadata: CRITICAL / HIGH / MEDIUM / LOW
    cvss: float               # metadata
    affected_software: str   # metadata, comma-joined for LIKE filtering
    vector: Vector(EMBEDDING_DIMS)


class ComplianceDoc(LanceModel):
    doc_id: str
    text: str            # the control excerpt itself -- embedding source and display text
    standard: str         # metadata: ISO27001 / NIST_CSF / SOC2
    control_id: str        # metadata
    vector: Vector(EMBEDDING_DIMS)


class PlaybookDoc(LanceModel):
    doc_id: str
    text: str                        # title + summary + keywords -- embedding source
    category: str                     # metadata: authentication / access_control / data_protection / ...
    title: str
    immediate_actions: list[str]
    remediation_actions: list[str]
    vector: Vector(EMBEDDING_DIMS)


# ---------- loading + chunking source documents ----------

def _load_cve_rows(cve_kb_path: str) -> list[dict[str, Any]]:
    entries = json.loads(Path(cve_kb_path).read_text())
    rows = []
    for e in entries:
        affected = e.get("affected_software", [])
        text = " ".join([e["id"], e["summary"], " ".join(affected), " ".join(e.get("keywords", []))])
        rows.append({
            "doc_id": e["id"],
            "text": text,
            "summary": e["summary"],
            "severity": e.get("severity", "UNKNOWN"),
            "cvss": float(e.get("cvss", 0.0)),
            "affected_software": ",".join(affected),
        })
    return rows


CONTROL_ID_RE = re.compile(
    r"^((?:[A-Z]{1,4}[.\-][A-Za-z0-9.]+)|(?:[A-Z]{1,4}\d+(?:\.\d+)*)):?\s"
)


def _chunk_markdown(path: Path, standard_name: str) -> list[dict[str, Any]]:
    """Same per-control chunking strategy as policy_checker_agent.py's
    _chunk_markdown (reimplemented here, not imported, to keep this module
    import-order independent of the agent modules)."""
    rows = []
    blocks = [b.strip() for b in path.read_text().split("\n\n") if b.strip()]
    chunk_index = 0
    for block in blocks:
        block_lines = block.splitlines()
        if block_lines[0].startswith("#"):
            block_lines = block_lines[1:]
        if not block_lines:
            continue

        current_id = None
        current_lines: list[str] = []

        def flush():
            nonlocal chunk_index
            if not current_lines:
                return
            content = "\n".join(current_lines).strip()
            control_id = current_id or f"{standard_name}-{chunk_index}"
            chunk_index += 1
            rows.append({
                "doc_id": f"{standard_name}:{control_id}:{chunk_index}",
                "text": content,
                "standard": standard_name,
                "control_id": control_id,
            })

        for line in block_lines:
            m = CONTROL_ID_RE.match(line)
            if m:
                flush()
                current_id = m.group(1)
                current_lines = [line]
            else:
                current_lines.append(line)
        flush()

    return rows


def _load_compliance_rows(kb_dir: str) -> list[dict[str, Any]]:
    rows = []
    for path in sorted(Path(kb_dir).glob("*.md")):
        rows.extend(_chunk_markdown(path, path.stem.upper()))
    return rows


def _load_playbook_rows(playbook_path: str) -> list[dict[str, Any]]:
    entries = json.loads(Path(playbook_path).read_text())
    rows = []
    for e in entries:
        text = " ".join([e["title"], e["summary"], " ".join(e.get("keywords", []))])
        rows.append({
            "doc_id": e["id"],
            "text": text,
            "category": e.get("category", "general"),
            "title": e["title"],
            "immediate_actions": e.get("immediate_actions", []),
            "remediation_actions": e.get("remediation_actions", []),
        })
    return rows


# ---------- LanceDB table build / open (idempotent) ----------

def _get_db():
    DB_DIR.mkdir(parents=True, exist_ok=True)
    return lancedb.connect(str(DB_DIR))


def _ensure_table(db, name: str, schema, rows: list[dict[str, Any]]):
    if name in db.table_names():
        return db.open_table(name)
    vectors = embed([r["text"] for r in rows])
    records = [{**row, "vector": vec} for row, vec in zip(rows, vectors)]
    return db.create_table(name, data=records, schema=schema)


def get_cve_table(cve_kb_path: str):
    db = _get_db()
    return _ensure_table(db, "cve_docs", CveDoc, _load_cve_rows(cve_kb_path))


def get_compliance_table(compliance_kb_dir: str):
    db = _get_db()
    return _ensure_table(db, "compliance_docs", ComplianceDoc, _load_compliance_rows(compliance_kb_dir))


def get_playbook_table(playbook_path: str):
    db = _get_db()
    return _ensure_table(db, "playbook_docs", PlaybookDoc, _load_playbook_rows(playbook_path))


# ---------- vector similarity search, with metadata filtering ----------

def search_cve(table, query: str, k: int = 2, software: str | None = None, exclude_low: bool = False) -> list[dict]:
    """Vector similarity search over the CVE table.

    Metadata filtering (applied alongside the vector search, not after it):
      * exclude_low=True drops LOW-severity CVEs -- used when the finding
        that triggered the search is itself CRITICAL/HIGH, so a low-severity
        advisory is unlikely to be the relevant match.
      * software="flask" restricts results to CVEs whose affected_software
        column mentions that package -- used for vulnerable_dependency
        findings, where we already know the exact component involved.
    """
    (q_vec,) = embed([query])
    search = table.search(q_vec)

    clauses = []
    if exclude_low:
        clauses.append("severity != 'LOW'")
    if software:
        clauses.append(f"affected_software LIKE '%{software}%'")
    if clauses:
        search = search.where(" AND ".join(clauses))

    return search.limit(k).to_list()


def search_compliance(table, query: str, k: int = 2, standard: str | None = None) -> list[dict]:
    """Vector similarity search over the compliance table. `standard`
    optionally restricts the metadata filter to one control set (e.g. only
    'NIST_CSF'); left unset by default so a finding can match whichever
    standard's control excerpt is most semantically relevant."""
    (q_vec,) = embed([query])
    search = table.search(q_vec)
    if standard:
        search = search.where(f"standard = '{standard}'")
    return search.limit(k).to_list()


def search_playbook(table, query: str, k: int = 1, category: str | None = None) -> list[dict]:
    """Vector similarity search over the incident-response playbook table.
    `category` optionally restricts the metadata filter to one playbook
    category (e.g. only 'container_security')."""
    (q_vec,) = embed([query])
    search = table.search(q_vec)
    if category:
        search = search.where(f"category = '{category}'")
    return search.limit(k).to_list()
