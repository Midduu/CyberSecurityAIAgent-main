This is a Hackathon project collaboratively developed by below team:
Krishna Gudipati
https://github.com/murthygk

Samar Das
https://github.com/samarC3R

Sherry Dwelle
https://github.com/Sldwelle

Sachin Gaikwad
https://github.com/amsachin

Prasannasree Kolukula
https://github.com/PassionToCode

# Cyber Security AI Agent

A multi-agent, RAG-augmented cybersecurity system built with LangGraph. Five
specialized agents monitor logs, statically scan source code, correlate
findings against real vector-searched threat intelligence and compliance
knowledge bases, and produce a prioritized incident response plan — either
against the bundled sample data or against log files and source code you
provide yourself.

Two ways to use it: a command-line run (`main.py`) over the bundled mock
data, or a web UI (`app_gradio.py`) where you can upload your own files.

---

## What this project demonstrates

- A **5-agent LangGraph pipeline** with a real fan-out/fan-in shape (two
  agents run concurrently, then the rest run in sequence) — not just a
  straight line of steps.
- **Real Retrieval-Augmented Generation**: an embedding model, a LanceDB
  vector store, similarity search, and metadata filtering — not just an LLM
  guessing from its own knowledge.
- A clean **demo/live mode split**: the entire pipeline runs offline for
  free with deterministic output, or with one API key it calls a real LLM
  through OpenRouter for every synthesis step.
- **Dynamic input**: point it at your own logs and source code (via upload
  in the web UI) instead of only the bundled mock incident.

---

## The 5 agents

| #   | Agent                     | File                                | What it does                                                                                                                                                                                                                                                                                                                             | RAG?                      |
| --- | ------------------------- | ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| 1   | **Log Monitor**           | `agents/log_monitor_agent.py`       | Parses log lines (SSH/auth-style and firewall-style) and flags brute-force logins, brute-force-then-successful-login, privilege escalation, port scans, and possible data exfiltration. Rule-based regex/counting — deliberately _not_ RAG (see [Why isn't Log Monitor RAG-based?](#why-isnt-log-monitor-rag-based)).                    | No                        |
| 2   | **Vulnerability Scanner** | `agents/vuln_scanner_agent.py`      | Statically scans `requirements.txt` (vulnerable pinned versions), a `Dockerfile` (root user, outdated base image, baked-in secrets), and any source files it finds (hardcoded secrets, SQL injection via string concatenation). In live mode, each finding is _additionally_ grounded with a retrieved CVE match and an LLM explanation. | Additive (live mode only) |
| 3   | **Threat Intelligence**   | `agents/threat_intel_agent.py`      | Takes every finding from agents 1 and 2 and retrieves the most relevant CVEs/advisories for it.                                                                                                                                                                                                                                          | Yes                       |
| 4   | **Policy Checker**        | `agents/policy_checker_agent.py`    | Takes every finding and retrieves the ISO 27001 / NIST CSF / SOC 2 control(s) it violates.                                                                                                                                                                                                                                               | Yes                       |
| 5   | **Incident Response**     | `agents/incident_response_agent.py` | Synthesizes everything into one prioritized action plan: immediate containment, remediation, and longer-term policy recommendations.                                                                                                                                                                                                     | Yes (live mode)           |

### Architecture

A LangGraph `StateGraph` with a fan-out/fan-in shape — Log Monitor and
Vulnerability Scanner run concurrently (they read independent data sources),
and everything downstream waits for both to finish:

```
              START
             /      \
    log_monitor      vuln_scanner      <- run concurrently
             \      /
           threat_intel                <- joins once BOTH branches complete
                |
          policy_checker
                |
         incident_response
                |
               END
```

`agents/state.py` defines the shared state every node reads from and writes
to. Because two agents write to the same `trace` field in the same
concurrent step, that field uses a LangGraph _reducer_
(`Annotated[list[str], operator.add]`) so both writes are appended instead of
one silently overwriting the other.

---

## Real RAG: embeddings + LanceDB + vector search + metadata filtering

`agents/vector_store.py` is where this happens, used whenever the pipeline
is in **live mode**:

1. **Embedding model** — `openai/text-embedding-3-small`, called through
   OpenRouter (same API key as the chat model, no extra credential needed).
2. **LanceDB** — three tables, each built once and persisted under
   `data/lancedb/` (embedded on first use, reused on every run after that):
   - `cve_docs` — from `data/knowledge_base/cve_database.json`
   - `compliance_docs` — from `data/knowledge_base/compliance_standards/*.md`, chunked one document per control
   - `playbook_docs` — from `data/knowledge_base/ir_playbook.json`
3. **Vector similarity search** — every query is embedded and matched
   against the stored vectors with LanceDB's nearest-neighbor search
   (`table.search(query_vector)`), not keyword matching.
4. **Metadata filtering**, applied _alongside_ the vector search (not
   after it), for example:
   - CVE search excludes LOW-severity entries when the triggering finding
     is itself CRITICAL/HIGH
   - CVE search restricts to CVEs whose `affected_software` matches a known
     package name, when one is known (e.g. a `vulnerable_dependency` finding
     for `flask`)
5. **Retrieved context → LLM** — the matched rows are formatted into a
   context block and handed to `call_llm()` (OpenRouter), which grounds its
   answer in that retrieved material instead of inventing one.

**Demo mode never touches any of this.** `agents/rag_utils.py` is a small,
dependency-free TF-IDF + cosine-similarity retriever used instead, so the
whole pipeline still runs fully offline, for free, with reproducible output,
and zero network calls.

### Why isn't Log Monitor RAG-based?

Detecting "3 failed SSH logins from the same IP" requires precise parsing,
counting, and thresholding over structured fields (IPs, timestamps, usernames)
— vector similarity can tell you a log line _resembles_ an attack
description, but it can't reliably tell you this is exactly the 3rd failed
attempt from this exact IP. Regex/counting is the right tool for that job,
so it's used as-is in both demo and live mode.

---

## Demo mode vs. live mode

- **Demo mode** (default, no API key needed): every synthesis step uses a
  deterministic templated formatter, and retrieval uses the offline TF-IDF
  retriever. The whole pipeline runs offline, free, and reproducibly —
  ideal for grading/demoing.
- **Live mode**: create a `.env` file with:
  ```
  OPENROUTER_API_KEY=sk-or-...your-key...
  OPENROUTER_MODEL=openai/gpt-4o-mini
  ```
  The same call sites (`agents/llm_utils.py::call_llm`) then invoke a real
  LLM through [OpenRouter](https://openrouter.ai) (one key, many models),
  and retrieval switches to the real embedding + LanceDB vector store
  described above. No code changes are needed to switch modes — it's
  detected automatically from whether the key is present.

---

## Dynamic input: your own logs and source code

By default, everything runs against the bundled mock incident under `data/`.
You're not limited to that:

- **Command line** (`main.py`) — call `build_initial_state(log_paths=[...],
source_path="...")` with your own file paths instead of the no-argument
  default.
- **Web UI** (`app_gradio.py`) — upload your own files directly in the
  browser:
  - **Log files** — any number of `.log`/`.txt` files. You don't need to know
    which is an auth log and which is a firewall log; every file is checked
    against both rule sets, and non-matching lines are silently ignored.
  - **Target system files** — a `requirements.txt`, a `Dockerfile`, and/or
    any `.py`/`.js`/`.ts`/etc. source files, in any combination. Every
    recognized source file gets scanned, not just a hardcoded filename.
  - **(Advanced)** you can even swap out the CVE database or the compliance
    control excerpts for your own, in the same JSON/Markdown schema as the
    bundled ones.
  - Leaving any box empty falls back to the bundled sample for that input,
    so the button always produces a result.

**Note on "real-time":** every run — CLI or UI — is a single, one-shot pass
over whatever log/source data exists _at that moment_. There's no
file-watcher, scheduler, or streaming ingestion; it's point-in-time analysis
("did something bad already happen, based on the evidence I have right
now"), not continuous live monitoring of a running system.

---

## Running it

### Command line

```bash
pip install -r requirements.txt
python3 main.py
```

Output: a human-readable report printed to stdout and saved to
`incident_report.md`, plus the raw structured pipeline state in
`incident_report_raw.json`.

### Web UI

```bash
pip install -r requirements.txt
python3 app_gradio.py
```

Then open the local URL it prints (usually `http://127.0.0.1:7862`). Upload
your own log/source files, or just click **Run Security Scan** to try it
against the bundled sample incident.

---

## Mock data

Everything under `data/` (except `lancedb/`, which is generated) is
synthetic, built for this project:

- **`data/sample_logs/`** — `auth.log` and `network.log`, containing a
  scripted brute-force-then-compromise + privilege-escalation + port-scan +
  data-exfiltration scenario.
- **`data/target_system/`** — a small mock Flask app + `Dockerfile` +
  `requirements.txt` with deliberately planted weaknesses (outdated pinned
  dependencies, hardcoded secrets, SQL injection, a root container).
- **`data/knowledge_base/`**:
  - `cve_database.json` — a small mock set of real, named CVEs and general
    advisories (e.g. `CVE-2023-38408`, plus MITRE ATT&CK-referencing
    advisories for patterns like brute force).
  - `compliance_standards/*.md` — paraphrased ISO 27001 / NIST CSF / SOC 2
    control excerpts.
  - `ir_playbook.json` — a small incident-response playbook: one entry per
    attack/finding category (credential brute-force, privilege escalation,
    data exfiltration, port scan, vulnerable dependency, hardcoded secret,
    SQL injection, container hardening), each with recommended immediate and
    remediation actions.
- **`data/lancedb/`** — generated on first live-mode run; the persisted
  vector store tables described above. Safe to delete — it will be rebuilt
  automatically the next time live mode runs.

---

## Project structure

```
main.py                          CLI entry point
orchestrator.py                  builds the LangGraph StateGraph
app_gradio.py                    web UI (file uploads, live/demo mode)
requirements.txt

agents/
  state.py                       shared AgentState (TypedDict)
  llm_utils.py                   demo/live mode switch + OpenRouter chat client
  vector_store.py                embeddings + LanceDB tables + vector/metadata search
  rag_utils.py                   dependency-free TF-IDF retriever (demo mode)
  log_monitor_agent.py           agent 1
  vuln_scanner_agent.py          agent 2
  threat_intel_agent.py          agent 3
  policy_checker_agent.py        agent 4
  incident_response_agent.py     agent 5

data/
  sample_logs/                   bundled mock auth/network logs
  target_system/                 bundled mock vulnerable app
  knowledge_base/                CVE database, compliance excerpts, IR playbook
  lancedb/                       generated vector store (live mode)
```

---

## Known limitations

- **Point-in-time, not real-time** — see the note under
  [Dynamic input](#dynamic-input-your-own-logs-and-source-code) above; there
  is no continuous/streaming monitoring capability.
- **TF-IDF (demo mode) is a simplified stand-in** for the real embedding-based
  vector store used in live mode; its relevance scores are keyword-overlap
  based, not semantic.
- **Log/vulnerability detection uses explainable heuristics/regex**, not
  statistical baselining or a trained classifier — deliberately, so every
  detection is traceable to a specific rule.
- **Demo-mode synthesis is templated, not generative**; live mode requires an
  OpenRouter API key and network access.
- **The mock CVE/compliance/playbook knowledge bases are intentionally small**
  — a handful of entries each, enough to demonstrate the RAG mechanism, not a
  production-scale corpus.
