"""
vuln_scanner_agent.py
-----------------------
Statically scans the target system's dependency manifest, Dockerfile, and
application source for common weaknesses. This stands in for tools like
`pip-audit`, `trivy`/`docker scan`, and a lightweight SAST pass -- reimplemented
here with simple, explainable pattern matching so the whole demo runs with no
external services.

Checks implemented (detection logic is the same in demo and live mode --
this stays deterministic pattern matching, not a retrieval/similarity
problem):
  * requirements.txt pinned versions cross-referenced against a small known-
    vulnerable-version table (feeds the Threat Intelligence Agent's CVE
    lookup).
  * Dockerfile anti-patterns: outdated base image, running as root
    (no USER directive), secrets baked into ENV instructions.
  * Source code anti-patterns: hardcoded API keys/passwords, SQL built via
    string concatenation (SQL injection risk).

RAG addition (LIVE mode only): once a finding is detected, this agent now
ALSO retrieves relevant CVE/advisory context for it via vector similarity
search over the same CVE knowledge base LanceDB table that
threat_intel_agent.py uses (agents/vector_store.py::search_cve), and asks
the LLM to ground the finding in that context immediately -- rather than
waiting for the separate Threat Intelligence Agent's cross-incident
correlation later in the pipeline. In DEMO mode this step is skipped and
findings look exactly as before (no network calls).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from agents import vector_store
from agents.llm_utils import call_llm, get_mode
from agents.state import AgentState

# name -> (max "safe-ish" version exclusive, note). Deliberately small/mock.
KNOWN_VULNERABLE_PACKAGES = {
    "flask": ("1.1.0", "Old Flask releases predate several security-hardening patches."),
    "requests": ("2.20.0", "Versions before 2.20.0 carry credential-leak-on-redirect issues."),
    "pyyaml": ("5.2", "yaml.load() on untrusted input before 5.2-era hardening allows RCE."),
    "jinja2": ("2.10.1", "Older Jinja2 releases have had sandbox-escape advisories."),
}

SECRET_PATTERN = re.compile(
    r"(API_KEY|SECRET|PASSWORD|TOKEN)\s*[:=]\s*[\"']([A-Za-z0-9_\-!]{6,})[\"']", re.IGNORECASE
)
SQL_CONCAT_PATTERN = re.compile(r"(SELECT|INSERT|UPDATE|DELETE).{0,80}[\"']\s*\+|\+\s*[\"'].{0,10}(SELECT|WHERE)", re.IGNORECASE)
SQL_FSTRING_CONCAT_PATTERN = re.compile(r"[\"'].*(SELECT|WHERE).*[\"']\s*\+\s*\w+|query\s*=\s*[\"'].*[\"']\s*\+")


def _parse_version(v: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", v)
    return tuple(int(p) for p in parts) or (0,)


def scan_requirements(path: Path) -> list[dict[str, Any]]:
    findings = []
    if not path.exists():
        return findings
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or "==" not in line:
            continue
        pkg, _, version = line.partition("==")
        pkg = pkg.strip().lower()
        version = version.strip()
        if pkg in KNOWN_VULNERABLE_PACKAGES:
            max_safe, note = KNOWN_VULNERABLE_PACKAGES[pkg]
            if _parse_version(version) < _parse_version(max_safe):
                findings.append({
                    "type": "vulnerable_dependency",
                    "severity": "HIGH",
                    "component": pkg,
                    "version": version,
                    "description": f"{pkg}=={version} is below the {max_safe} security baseline. {note}",
                })
    return findings


def scan_dockerfile(path: Path) -> list[dict[str, Any]]:
    findings = []
    if not path.exists():
        return findings
    text = path.read_text()
    lines = text.splitlines()

    from_line = next((l for l in lines if l.strip().upper().startswith("FROM")), "")
    if re.search(r":18\.04|:16\.04|:latest\b", from_line):
        findings.append({
            "type": "outdated_base_image",
            "severity": "MEDIUM",
            "component": "Dockerfile",
            "description": f"Base image '{from_line.strip()}' is outdated or unpinned/EOL and should be upgraded to a maintained, digest-pinned image.",
        })

    if not any(l.strip().upper().startswith("USER") for l in lines):
        findings.append({
            "type": "container_runs_as_root",
            "severity": "MEDIUM",
            "component": "Dockerfile",
            "description": "No USER instruction found -- the container runs as root by default, violating least-privilege hardening (CIS Docker Benchmark).",
        })

    for l in lines:
        m = SECRET_PATTERN.search(l)
        if m and l.strip().upper().startswith("ENV"):
            findings.append({
                "type": "hardcoded_secret",
                "severity": "HIGH",
                "component": "Dockerfile",
                "description": f"Secret baked into image layer via ENV instruction: `{l.strip()}`. Secrets should come from a secrets manager / runtime injection, never a committed Dockerfile.",
            })

    return findings


def scan_source(path: Path, label: str | None = None) -> list[dict[str, Any]]:
    findings = []
    if not path.exists():
        return findings
    display_name = label or path.name
    for i, line in enumerate(path.read_text(errors="ignore").splitlines(), start=1):
        m = SECRET_PATTERN.search(line)
        if m:
            findings.append({
                "type": "hardcoded_secret",
                "severity": "HIGH",
                "component": f"{display_name}:{i}",
                "description": f"Hardcoded credential/secret found in source: `{line.strip()}`.",
            })
        if "+ username" in line or ("SELECT" in line.upper() and "+" in line):
            findings.append({
                "type": "sql_injection_risk",
                "severity": "HIGH",
                "component": f"{display_name}:{i}",
                "description": f"SQL query built via string concatenation of user input: `{line.strip()}` -- classic SQL injection pattern (CWE-89).",
            })
    return findings


SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode"}


def scan_source_tree(root: Path) -> list[dict[str, Any]]:
    """Walk a dynamically-provided source folder and scan_source() every
    recognized code file it contains, so this isn't limited to a hardcoded
    'app.py' -- requirements.txt and Dockerfile are excluded here since
    scan_requirements()/scan_dockerfile() already handle those by name."""
    findings: list[dict[str, Any]] = []
    for current_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if name in ("requirements.txt", "Dockerfile"):
                continue
            path = Path(current_root, name)
            if path.suffix.lower() in SOURCE_EXTENSIONS:
                findings += scan_source(path, label=str(path.relative_to(root)))
    return findings


def _query_for_finding(finding: dict[str, Any]) -> str:
    return f"{finding['type']} {finding.get('component', '')} {finding['description']}"


def _synthesize_grounding(finding_label: str, matches: list[dict[str, Any]]) -> str:
    context = "\n".join(f"- {m['doc_id']}: {m['summary']}" for m in matches)
    system_prompt = (
        "You are a code security reviewer (Vulnerability Scanner Agent) in a cybersecurity "
        "multi-agent system. Given a statically-detected finding and retrieved CVE/advisory "
        "context, explain in 2-3 concise sentences why this specific finding is risky and give "
        "one concrete fix. Ground your answer in the retrieved context where relevant; don't "
        "invent CVEs that weren't retrieved."
    )
    user_prompt = f"Finding: {finding_label}\n\nRetrieved CVE context:\n{context}"
    return call_llm(system_prompt, user_prompt)


def _ground_findings_in_live_mode(findings: list[dict[str, Any]], cve_kb_path: str) -> None:
    """LIVE mode only: enriches each finding in place with `matched_cves` and
    `analysis`, retrieved via vector similarity search over the same CVE
    LanceDB table threat_intel_agent.py uses -- reusing that knowledge base
    rather than building a separate one for the scanner."""
    table = vector_store.get_cve_table(cve_kb_path)
    for finding in findings:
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
        finding["matched_cves"] = [m["doc_id"] for m in matches]
        finding["analysis"] = (
            _synthesize_grounding(finding["description"], matches) if matches
            else f"No closely related CVE/advisory found in the knowledge base for: {finding['description']}."
        )


def run(state: AgentState) -> dict[str, Any]:
    target = Path(state["target_system_dir"])
    findings: list[dict[str, Any]] = []

    if target.is_dir():
        findings += scan_requirements(target / "requirements.txt")
        findings += scan_dockerfile(target / "Dockerfile")
        findings += scan_source_tree(target)
        scanned_desc = f"{target} (requirements.txt, Dockerfile, and source files)"
    elif target.name == "requirements.txt":
        findings += scan_requirements(target)
        scanned_desc = str(target)
    elif target.name == "Dockerfile":
        findings += scan_dockerfile(target)
        scanned_desc = str(target)
    else:
        # a single, dynamically-provided source file was given directly
        findings += scan_source(target)
        scanned_desc = str(target)

    mode = state.get("mode") or get_mode()
    grounding_note = ""
    if mode == "live":
        _ground_findings_in_live_mode(findings, state["cve_kb_path"])
        grounding_note = ", grounded each in CVE context via embedding + LanceDB vector search"

    trace_line = (f"[Vulnerability Scanner Agent] scanned {scanned_desc}, "
                  f"found {len(findings)} weakness(es){grounding_note}.")

    return {"vuln_findings": findings, "trace": [trace_line]}


def _remediation_for_finding(finding: dict[str, Any]) -> str:
    ftype = finding.get("type")
    comp = finding.get("component", "target")
    if ftype == "vulnerable_dependency":
        ver = finding.get("version", "")
        return f"Upgrade `{comp}` beyond pinned version `{ver}` to a patched release and verify in CI."
    if ftype == "hardcoded_secret":
        return f"Remove hardcoded credential from `{comp}`, rotate the secret immediately, and inject via a secrets manager."
    if ftype == "sql_injection_risk":
        return f"Refactor `{comp}` to use parameterized SQL queries or an ORM instead of string concatenation."
    if ftype == "container_runs_as_root":
        return "Add a non-root `USER` instruction in `Dockerfile` and rebuild the container image."
    if ftype == "outdated_base_image":
        return "Update the `FROM` base image in `Dockerfile` to a maintained, digest-pinned release."
    return "Review finding manually and apply secure coding / configuration hardening."


def _extract_file_and_line(component: str) -> tuple[str, int | None]:
    if ":" in component:
        file_part, _, line_part = component.rpartition(":")
        if line_part.isdigit():
            return file_part, int(line_part)
    return component, None


def scan_target_standalone(
    target_path: str,
    mode: str = "demo",
    cve_kb_path: str | None = None,
) -> dict[str, Any]:
    """Standalone execution helper for the Vulnerability Scanner workspace."""
    state_input: AgentState = {
        "target_system_dir": target_path,
        "mode": mode,
        "cve_kb_path": cve_kb_path or str(Path(__file__).parent.parent / "data" / "knowledge_base" / "cve_database.json"),
    }
    result = run(state_input)
    raw_findings = result.get("vuln_findings", [])

    enriched: list[dict[str, Any]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    category_counts: dict[str, int] = {}

    for f in raw_findings:
        file_name, line_no = _extract_file_and_line(str(f.get("component", "")))
        sev = f.get("severity", "MEDIUM")
        ftype = f.get("type", "unknown")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        category_counts[ftype] = category_counts.get(ftype, 0) + 1
        enriched.append({
            **f,
            "file": file_name,
            "line_number": line_no,
            "remediation": _remediation_for_finding(f),
        })

    return {
        "target_path": target_path,
        "mode": mode,
        "vuln_findings": enriched,
        "total_findings": len(enriched),
        "severity_counts": severity_counts,
        "category_counts": category_counts,
    }
