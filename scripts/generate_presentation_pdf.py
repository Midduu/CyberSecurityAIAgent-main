#!/usr/bin/env python3
"""
generate_presentation_pdf.py
----------------------------
Generates a 16:9 presentation-style PDF deck (CYBERGUARD_AI_Presentation.pdf)
summarizing the actual verified implementation documented in
PROJECT_TECHNICAL_DOCUMENTATION.md.
"""

from __future__ import annotations

from pathlib import Path
from fpdf import FPDF
from fpdf.enums import XPos, YPos

ROOT = Path(__file__).resolve().parent.parent
OUT_PDF = ROOT / "CYBERGUARD_AI_Presentation.pdf"

# CyberGuard AI Pastel Colour Palette (RGB)
BG_LIGHT = (240, 242, 250)      # #F0F2FA
WHITE = (255, 255, 255)         # #FFFFFF
NAVY = (34, 45, 80)             # #222D50
MUTED = (93, 104, 138)          # #5D688A
LAVENDER = (230, 235, 255)      # #E6EBFF
BLUE_PASTEL = (229, 238, 255)   # #E5EEFF
TEAL_PASTEL = (221, 245, 240)   # #DDF5F0
PEACH_PASTEL = (255, 240, 220)  # #FFF0DC
PINK_PASTEL = (252, 231, 237)   # #FCE7ED
TEAL_DARK = (17, 94, 89)
PINK_DARK = (157, 23, 77)
AMBER_DARK = (154, 52, 18)
BORDER = (214, 220, 238)


def safe(text: str) -> str:
    rep = {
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
    for k, v in rep.items():
        text = text.replace(k, v)
    return text.encode("latin-1", errors="replace").decode("latin-1")


class DeckPDF(FPDF):
    def __init__(self):
        # 16:9 widescreen slide dimensions (297mm x 167mm)
        super().__init__(orientation="L", unit="mm", format=(167, 297))
        self.set_auto_page_break(auto=False)

    def new_slide(self, title: str, subtitle: str = "", badge: str = "") -> None:
        self.add_page()
        # Slide background #F0F2FA
        self.set_fill_color(*BG_LIGHT)
        self.rect(0, 0, 297, 167, "F")

        # Top subtle accent bar
        self.set_fill_color(*NAVY)
        self.rect(0, 0, 297, 2.5, "F")

        # Header area
        if badge:
            self.set_fill_color(*LAVENDER)
            self.set_text_color(*NAVY)
            self.set_font("Helvetica", "B", 8)
            bw = max(36, self.get_string_width(safe(badge)) + 8)
            self.set_xy(14, 9)
            self.cell(bw, 5.5, safe(badge), fill=True, align="C")

        self.set_xy(14, 16 if badge else 10)
        self.set_text_color(*NAVY)
        self.set_font("Helvetica", "B", 19)
        self.cell(269, 9, safe(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        if subtitle:
            self.set_x(14)
            self.set_text_color(*MUTED)
            self.set_font("Helvetica", "", 10)
            self.cell(269, 5.5, safe(subtitle), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        # Footer
        self.set_xy(14, 157.5)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*MUTED)
        self.cell(200, 5, "CYBERGUARD AI - Intelligent Security Operations  |  Verified Technical Overview")
        self.set_xy(240, 157.5)
        self.cell(43, 5, f"Slide {self.page_no()}", align="R")

    def card(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        *,
        fill: tuple[int, int, int] = WHITE,
        title: str | None = None,
        pill: str | None = None,
        pill_bg: tuple[int, int, int] = LAVENDER,
        pill_fg: tuple[int, int, int] = NAVY,
    ) -> float:
        """Draw a rounded-style card with border and optional header; returns content start Y."""
        self.set_fill_color(*fill)
        self.set_draw_color(*BORDER)
        self.set_line_width(0.35)
        self.rect(x, y, w, h, "DF")

        cur_y = y + 4.5
        if pill:
            self.set_fill_color(*pill_bg)
            self.set_text_color(*pill_fg)
            self.set_font("Helvetica", "B", 7.5)
            pw = min(w - 8, max(24, self.get_string_width(safe(pill)) + 6))
            self.set_xy(x + 4.5, cur_y)
            self.cell(pw, 5, safe(pill), fill=True, align="C")
            cur_y += 6.5

        if title:
            self.set_xy(x + 4.5, cur_y)
            self.set_text_color(*NAVY)
            self.set_font("Helvetica", "B", 11.5)
            self.cell(w - 9, 6, safe(title))
            cur_y += 7.0

        return cur_y

    def bullets(
        self,
        x: float,
        y: float,
        w: float,
        items: list[str],
        *,
        font_size: float = 9.0,
        line_h: float = 4.6,
        gap: float = 1.6,
        color: tuple[int, int, int] = NAVY,
    ) -> float:
        self.set_text_color(*color)
        self.set_font("Helvetica", "", font_size)
        cur_y = y
        for item in items:
            self.set_xy(x, cur_y)
            self.multi_cell(w, line_h, safe(f"* {item}"))
            cur_y = self.get_y() + gap
        return cur_y

    def pill_badge(
        self,
        x: float,
        y: float,
        text: str,
        bg: tuple[int, int, int],
        fg: tuple[int, int, int],
        w: float | None = None,
    ) -> None:
        self.set_fill_color(*bg)
        self.set_text_color(*fg)
        self.set_font("Helvetica", "B", 7.5)
        width = w or (self.get_string_width(safe(text)) + 6)
        self.set_xy(x, y)
        self.cell(width, 5.2, safe(text), fill=True, align="C")


def build_deck() -> None:
    pdf = DeckPDF()

    # ---------------- SLIDE 1: TITLE SLIDE ----------------
    pdf.add_page()
    pdf.set_fill_color(*BG_LIGHT)
    pdf.rect(0, 0, 297, 167, "F")
    pdf.set_fill_color(*NAVY)
    pdf.rect(0, 0, 297, 4, "F")

    # Main white hero card
    pdf.card(18, 18, 261, 130, fill=WHITE)
    pdf.pill_badge(30, 31, "MCA MAJOR PROJECT  |  TECHNICAL ARCHITECTURE DECK", LAVENDER, NAVY, w=96)

    pdf.set_xy(30, 44)
    pdf.set_text_color(*NAVY)
    pdf.set_font("Helvetica", "B", 28)
    pdf.cell(236, 12, "CYBERGUARD AI", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_xy(30, 57)
    pdf.set_text_color(*MUTED)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(236, 8, "Intelligent Security Operations")

    pdf.set_xy(30, 70)
    pdf.set_text_color(*NAVY)
    pdf.set_font("Helvetica", "", 12)
    pdf.multi_cell(
        230,
        6.5,
        "Autonomous Multi-Agent AI Framework for Cybersecurity Threat Detection, Investigation, and Incident Response",
    )

    # Bottom workspace pastel chips on Title slide
    chips = [
        ("1. Log Monitor + ML", LAVENDER),
        ("2. Vuln Scanner (SAST)", BLUE_PASTEL),
        ("3. Threat Intel (RAG)", TEAL_PASTEL),
        ("4. Policy Checker", PEACH_PASTEL),
        ("5. Incident Response", PINK_PASTEL),
    ]
    cx = 30
    for label, bg in chips:
        pdf.pill_badge(cx, 98, label, bg, NAVY, w=45)
        cx += 48

    pdf.set_xy(30, 116)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(*MUTED)
    pdf.multi_cell(
        235,
        5.5,
        "Built on CyberSecurityAIAgent (branch: feature/cyberguard-ai)  |  React 18 + FastAPI + LangGraph + SQLite + scikit-learn + fpdf2\n"
        "Source of Truth: PROJECT_TECHNICAL_DOCUMENTATION.md (strictly verified implementation only)",
    )

    # ---------------- SLIDE 2: FEATURE IMPLEMENTATION STATUS ----------------
    pdf.new_slide(
        "Implementation Status Matrix",
        "Honest distinction between verified implemented components, partial capabilities, and intentional non-goals",
        "VERIFIED SCOPE",
    )
    rows = [
        ("React SPA (14 routes) & Pastel UI", "Fully implemented", TEAL_PASTEL, TEAL_DARK, "frontend/src/App.tsx; Vite build -> frontend/dist/"),
        ("FastAPI API + scrypt Auth + SQLite", "Fully implemented", TEAL_PASTEL, TEAL_DARK, "21 endpoints; 7 tables in data/cyberguard.db"),
        ("LangGraph 5-Agent Fan-Out/Fan-In", "Fully implemented", TEAL_PASTEL, TEAL_DARK, "orchestrator.py & orchestration_service.py"),
        ("Agent 1 ML Anomaly Detection", "Fully implemented", TEAL_PASTEL, TEAL_DARK, "RandomForest (synthetic 290-row bench) + IsolationForest"),
        ("PDF Security Report Export (fpdf2)", "Fully implemented", TEAL_PASTEL, TEAL_DARK, "backend/services/report_service.py (7 sections)"),
        ("Live LLM + LanceDB Vector Search", "Partially implemented", PEACH_PASTEL, AMBER_DARK, "Code & local tables ready; needs OPENROUTER_API_KEY"),
        ("Real-Time Tail / Auto-Containment", "Not implemented", PINK_PASTEL, PINK_DARK, "Point-in-time batch analysis & advisory-only IR plans"),
    ]
    y = 33
    pdf.card(14, 30, 269, 122, fill=WHITE)
    pdf.set_xy(20, y)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*MUTED)
    pdf.cell(82, 6, "Capability")
    pdf.cell(44, 6, "Status")
    pdf.cell(130, 6, "Actual Implementation Evidence")
    y += 8
    for cap, status, s_bg, s_fg, ev in rows:
        pdf.set_draw_color(*BORDER)
        pdf.line(20, y - 1, 276, y - 1)
        pdf.set_xy(20, y + 1.5)
        pdf.set_text_color(*NAVY)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(82, 6, safe(cap))
        pdf.pill_badge(102, y + 1.8, status, s_bg, s_fg, w=38)
        pdf.set_xy(146, y + 1.5)
        pdf.set_text_color(*MUTED)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.cell(130, 6, safe(ev))
        y += 15.5

    # ---------------- SLIDE 3: ARCHITECTURE & TECH STACK ----------------
    pdf.new_slide(
        "System Architecture & Technology Stack",
        "Preserves original CLI (main.py) & Gradio (app_gradio.py) while adding FastAPI + React + SQLite",
        "SECTION 1 & 2",
    )
    y1 = pdf.card(14, 32, 86, 118, fill=WHITE, title="Frontend Layer (frontend/)", pill="REACT 18 + VITE", pill_bg=LAVENDER)
    pdf.bullets(18.5, y1 + 1, 77, [
        "React 18.3 + TypeScript 5.6 + Vite",
        "react-router-dom v6 (14 routes)",
        "Tailwind CSS 3.4 light pastel palette",
        "lucide-react icons + AuthContext",
        "Typed fetch client (api/client.ts)",
        "Built into frontend/dist/ and served by FastAPI SPA fallback",
    ])

    y2 = pdf.card(105.5, 32, 86, 118, fill=WHITE, title="Backend & Data (backend/)", pill="FASTAPI + SQLITE", pill_bg=BLUE_PASTEL)
    pdf.bullets(110, y2 + 1, 77, [
        "FastAPI 0.165 + Uvicorn 0.54 (server.py)",
        "3 routers: auth, agents, dashboard",
        "scrypt salted hashes + HMAC tokens",
        "SQLite data/cyberguard.db (7 tables)",
        "Temp upload handling in data/uploads/",
        "fpdf2 PDF export in data/reports/",
    ])

    y3 = pdf.card(197, 32, 86, 118, fill=WHITE, title="AI Agents & Storage (agents/)", pill="LANGGRAPH + RAG + ML", pill_bg=TEAL_PASTEL)
    pdf.bullets(201.5, y3 + 1, 77, [
        "LangGraph 1.2 StateGraph workflow",
        "scikit-learn 1.9 (RF + IsolationForest)",
        "Demo mode: TF-IDF cosine (rag_utils.py)",
        "Live mode: LanceDB + OpenRouter API",
        "Knowledge bases: CVE JSON, ISO/NIST/SOC2 MD, IR Playbook JSON",
        "5 pytest integration tests passing",
    ])

    # ---------------- SLIDE 4: FRONTEND ROUTING & DESIGN SYSTEM ----------------
    pdf.new_slide(
        "Frontend Architecture, Routing & Design System",
        "Clean light-theme SaaS interface matching the CyberGuard AI visual reference (no dark hacker clichés)",
        "SECTION 3",
    )
    y1 = pdf.card(14, 32, 131, 66, fill=WHITE, title="Public Routes (4 Pages)", pill="UNAUTHENTICATED", pill_bg=LAVENDER)
    pdf.bullets(18.5, y1 + 1, 122, [
        "/  (LandingPage.tsx): Command Centre hero, 6 workspace preview cards, architecture summary",
        "/about  (AboutPage.tsx): Fan-out/fan-in diagram, Demo vs Live & safety disclosures",
        "/login  (LoginPage.tsx) & /signup  (SignupPage.tsx): Email/password auth + analyst profile",
    ], font_size=8.8)

    y2 = pdf.card(14, 103, 131, 47, fill=WHITE, title="CyberGuard AI Pastel Palette", pill="TAILWIND TOKENS", pill_bg=PEACH_PASTEL)
    swatches = [
        ("#F0F2FA", "Background", BG_LIGHT),
        ("#FFFFFF", "Cards", WHITE),
        ("#222D50", "Primary Navy", NAVY),
        ("#E6EBFF", "Lavender", LAVENDER),
        ("#DDF5F0", "Teal", TEAL_PASTEL),
        ("#FFF0DC", "Peach", PEACH_PASTEL),
        ("#FCE7ED", "Pink", PINK_PASTEL),
    ]
    sx = 18.5
    for hex_c, name, rgb in swatches:
        pdf.set_fill_color(*rgb)
        pdf.set_draw_color(*BORDER)
        pdf.rect(sx, y2 + 2, 15, 8, "DF")
        pdf.set_xy(sx, y2 + 11.5)
        pdf.set_font("Helvetica", "B", 6.8)
        pdf.set_text_color(*NAVY)
        pdf.cell(16, 3.5, hex_c)
        pdf.set_xy(sx, y2 + 15)
        pdf.set_font("Helvetica", "", 6.5)
        pdf.set_text_color(*MUTED)
        pdf.cell(16, 3.5, name)
        sx += 17.5

    y3 = pdf.card(151, 32, 132, 118, fill=WHITE, title="Protected Routes (10 Separate Pages)", pill="PROTECTEDROUTE GUARD", pill_bg=TEAL_PASTEL)
    pdf.bullets(155.5, y3 + 1, 123, [
        "/dashboard: Command Centre KPIs, 6 workspace cards, recent history & agent stats",
        "/agents/log-monitoring: Log upload, rule detections, suspicious IPs, ML metrics",
        "/agents/vulnerability-scanner: Code/Dockerfile/deps SAST with file & line numbers",
        "/agents/threat-intelligence: CVE ID, IP, threat description & scan-linked RAG",
        "/agents/policy-checker: Selectable ISO 27001, NIST CSF 2.0 & SOC 2 mapping",
        "/agents/incident-response: Standalone IR & full 5-agent LangGraph runner + trace",
        "/analytics: Severity bars, vuln categories, agent stats, daily trends, inspector",
        "/reports: Generate & download fpdf2 PDF reports from saved scans",
        "/profile & /settings: Edit analyst metadata, preferred mode, default frameworks",
    ], font_size=8.4, line_h=4.3, gap=1.3)

    # ---------------- SLIDE 5: BACKEND, AUTH & DATABASE ----------------
    pdf.new_slide(
        "Backend API, Authentication & SQLite Persistence",
        "21 REST endpoints with server-side session revocation and per-user data isolation",
        "SECTION 4 & 5",
    )
    y1 = pdf.card(14, 32, 131, 118, fill=WHITE, title="Authentication & Security (backend/auth/security.py)", pill="SCRYPT + HMAC-SHA256", pill_bg=LAVENDER)
    pdf.bullets(18.5, y1 + 1, 122, [
        "Password Hashing: hash_password() uses random 16-byte salt + hashlib.scrypt (n=16384, r=8, p=1, dklen=32); verified with hmac.compare_digest().",
        "Session Tokens: create_session_token() writes token_id to SQLite sessions (7-day TTL) and signs JSON payload with HMAC-SHA256 using data/.secret_key.",
        "Transport: Returned as Bearer token (localStorage) AND HttpOnly SameSite=lax cookie.",
        "Logout & Revocation: POST /api/auth/logout deletes the token_id row from SQLite.",
        "Route Protection: FastAPI Depends(get_current_user) guards all /api/agents/*, /api/orchestrate, /api/dashboard/*, /api/analytics, /api/scans, /api/reports/*.",
        "API Routers: auth_router.py (7 routes), agents_router.py (6 routes), dashboard_router.py (8 routes).",
    ], font_size=8.6)

    y2 = pdf.card(151, 32, 132, 118, fill=WHITE, title="SQLite Schema (data/cyberguard.db)", pill="7 RELATIONAL TABLES", pill_bg=BLUE_PASTEL)
    pdf.bullets(155.5, y2 + 1, 123, [
        "users: id, full_name, email (UNIQUE), password_hash, role, organization, created_at",
        "sessions: token_id (PK), user_id (FK), expires_at, created_at",
        "user_settings: user_id (PK), preferred_mode, default_standards_json, include_ml_detection",
        "scans: id, user_id, scan_type, agent_name, mode, overall_severity, priority_score, title, summary, events_count, vulns_count, input_summary, payload_json",
        "findings: id, scan_id (FK), user_id, agent_name, category, finding_type, severity, source_or_component, description, evidence_json",
        "agent_traces: id, scan_id (FK), agent_name, task_description, status, findings_count, started_at, completed_at, duration_ms, error, parallel_group",
        "reports: id, scan_id (FK), user_id, title, file_path, overall_severity, created_at",
    ], font_size=8.4, line_h=4.3)

    # ---------------- SLIDE 6: LANGGRAPH ORCHESTRATION ----------------
    pdf.new_slide(
        "LangGraph Multi-Agent Orchestration & Execution Trace",
        "Concurrent fan-out of Log Monitor & Vulnerability Scanner joining into sequential RAG & IR synthesis",
        "SECTION 11",
    )
    # Left: Visual Graph Box
    pdf.card(14, 32, 155, 118, fill=WHITE, title="StateGraph Topology (orchestrator.py & orchestration_service.py)", pill="LANGGRAPH STATEGRAPH", pill_bg=LAVENDER)

    def node_box(x: float, y: float, w: float, h: float, title: str, sub: str, bg: tuple[int, int, int]):
        pdf.set_fill_color(*bg)
        pdf.set_draw_color(*NAVY)
        pdf.set_line_width(0.3)
        pdf.rect(x, y, w, h, "DF")
        pdf.set_xy(x, y + 2)
        pdf.set_text_color(*NAVY)
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(w, 4.5, safe(title), align="C")
        pdf.set_xy(x, y + 6.5)
        pdf.set_font("Helvetica", "", 7.2)
        pdf.set_text_color(*MUTED)
        pdf.cell(w, 4, safe(sub), align="C")

    node_box(74, 48, 35, 12, "START", "Initial TracedAgentState", BG_LIGHT)
    node_box(24, 70, 62, 14, "1. log_monitor", "Concurrent branch (auth+net)", LAVENDER)
    node_box(97, 70, 62, 14, "2. vuln_scanner", "Concurrent branch (SAST)", BLUE_PASTEL)
    node_box(54, 94, 75, 14, "3. threat_intel", "Fan-in barrier -> CVE RAG", TEAL_PASTEL)
    node_box(54, 114, 75, 13, "4. policy_checker", "ISO 27001 / NIST CSF / SOC 2", PEACH_PASTEL)
    node_box(54, 133, 75, 13, "5. incident_response", "Action Plan + Priority -> END", PINK_PASTEL)

    # Arrows/lines
    pdf.set_draw_color(*NAVY)
    pdf.line(83, 60, 55, 70)
    pdf.line(100, 60, 128, 70)
    pdf.line(55, 84, 78, 94)
    pdf.line(128, 84, 105, 94)
    pdf.line(91.5, 108, 91.5, 114)
    pdf.line(91.5, 127, 91.5, 133)

    # Right: Instrumentation Details
    y2 = pdf.card(175, 32, 108, 118, fill=WHITE, title="State & Execution Tracing", pill="TRACEABILITY", pill_bg=TEAL_PASTEL)
    pdf.bullets(179.5, y2 + 1, 99, [
        "Shared State (agents/state.py & TracedAgentState): passes log_paths, target_system_dir, KB paths, mode, and outputs.",
        "Concurrent Reducer: trace and execution_traces use Annotated[list[...], operator.add] so parallel branches merge cleanly without overwriting.",
        "_make_traced_node(): wraps each node with UTC started_at/completed_at, perf_counter duration_ms, findings_count, status, parallel_group, and error capture.",
        "Both standalone agent execution and full 5-agent orchestration persist traces to agent_traces.",
    ], font_size=8.6)

    # ---------------- SLIDE 7: AGENT 1 & ML ANOMALY DETECTION ----------------
    pdf.new_slide(
        "Agent 1: Log Monitoring & ML Anomaly Detection",
        "Preserves deterministic regex/threshold detection and adds scikit-learn supervised + unsupervised models",
        "AGENT 1 + ML",
    )
    y1 = pdf.card(14, 32, 131, 118, fill=WHITE, title="Rule-Based Engine (agents/log_monitor_agent.py)", pill="REGEX + THRESHOLDS", pill_bg=LAVENDER)
    pdf.bullets(18.5, y1 + 1, 122, [
        "Input: .log/.txt files via analyze_logs_standalone() or run(state). Checks all lines against both auth & firewall patterns.",
        "Brute Force & Compromise: FAILED_RE counts failed SSH attempts per IP (FAILED_THRESHOLD = 3). ACCEPTED_PW_RE after >= 3 failures -> brute_force_then_success (CRITICAL); else brute_force_attempt (HIGH).",
        "Privilege Escalation: SUDO_RE flags sudo commands by users from flagged brute-force sessions -> privilege_escalation (CRITICAL).",
        "Port Scan: FIREWALL_DENY_RE flags >= 5 distinct denied ports from one IP -> port_scan (HIGH).",
        "Data Exfiltration: FIREWALL_ALLOW_RE flags >= 50,000,000 bytes outbound to non-internal IP -> possible_data_exfiltration (CRITICAL).",
    ], font_size=8.5)

    y2 = pdf.card(151, 32, 132, 118, fill=WHITE, title="ML Enhancement (agents/ml_log_detector.py)", pill="SCIKIT-LEARN 1.9", pill_bg=TEAL_PASTEL)
    pdf.bullets(155.5, y2 + 1, 123, [
        "12 Numeric Features (extract_features): event flags, is_priv_cmd, is_external_ip, ln(1+bytes), normalized port, per-IP fail count, per-IP denied ports.",
        "Supervised Model: RandomForestClassifier(n_estimators=60, max_depth=6) trained & evaluated on a 290-sample deterministic synthetic benchmark (70/30 stratified split: 203 train / 87 test).",
        "Real Evaluation Metrics: computes accuracy, precision, recall, f1_score, confusion_matrix, and top 6 feature_importances_.",
        "Unsupervised Model: IsolationForest(contamination=0.25) fitted directly on uploaded log batches (>= 5 parsed lines) to score outliers.",
        "ML Severity: RF prob >= 0.85 CRITICAL, >= 0.55 HIGH, else MEDIUM.",
    ], font_size=8.5)

    # ---------------- SLIDE 8: AGENT 2 & AGENT 3 ----------------
    pdf.new_slide(
        "Agent 2 (Vulnerability Scanner) & Agent 3 (Threat Intelligence)",
        "Static security testing with file/line tracking paired with RAG-grounded CVE correlation",
        "AGENT 2 & AGENT 3",
    )
    y1 = pdf.card(14, 32, 131, 118, fill=WHITE, title="Agent 2: Vulnerability Scanner (vuln_scanner_agent.py)", pill="STATIC SAST + DEPS", pill_bg=BLUE_PASTEL)
    pdf.bullets(18.5, y1 + 1, 122, [
        "Dependencies (scan_requirements): Checks pinned == versions against KNOWN_VULNERABLE_PACKAGES (flask < 1.1.0, requests < 2.20.0, pyyaml < 5.2, jinja2 < 2.10.1) -> HIGH.",
        "Dockerfile (scan_dockerfile): Flags FROM :18.04/:16.04/:latest (MEDIUM), missing USER root default (MEDIUM), and secrets in ENV instructions (HIGH).",
        "Source Code (scan_source, scan_source_tree): Scans .py/.js/.ts/.java/.go/.rb/.php for SECRET_PATTERN (API_KEY/SECRET/PASSWORD/TOKEN) and SQL string concatenation -> HIGH with <file>:<line>.",
        "Standalone Helper: scan_target_standalone() adds line numbers and remediation guidance.",
    ], font_size=8.6)

    y2 = pdf.card(151, 32, 132, 118, fill=WHITE, title="Agent 3: Threat Intelligence (threat_intel_agent.py)", pill="CURATED CVE RAG", pill_bg=TEAL_PASTEL)
    pdf.bullets(155.5, y2 + 1, 123, [
        "Inputs: Upstream log/vuln findings in pipeline, or CVE ID, suspicious IP, threat description, and linked scan_id via investigate_threat_standalone().",
        "Knowledge Base: data/knowledge_base/cve_database.json (13 records with id, cvss, severity, affected_software, keywords, published, summary).",
        "Lookup Strategy: Exact CVE ID match checked first in standalone mode; otherwise queries TfidfRetriever (demo) or LanceDB search_cve (live).",
        "Honest Scope Disclosure: Returns explicit disclaimer that offline KB does NOT query live external threat feeds or real-time IP reputation APIs.",
    ], font_size=8.6)

    # ---------------- SLIDE 9: AGENT 4, AGENT 5 & SEVERITY RULES ----------------
    pdf.new_slide(
        "Agent 4 (Policy Checker), Agent 5 (Incident Response) & Severity Rules",
        "Compliance control mapping, explainable priority scoring, and non-destructive action planning",
        "AGENT 4 & AGENT 5",
    )
    y1 = pdf.card(14, 32, 131, 118, fill=WHITE, title="Agent 4: Security Policy Checker", pill="ISO 27001 / NIST CSF / SOC 2", pill_bg=PEACH_PASTEL)
    pdf.bullets(18.5, y1 + 1, 122, [
        "Corpus (compliance_standards/*.md): 9 ISO/IEC 27001:2022 controls, 10 NIST CSF 2.0 controls, 7 SOC 2 controls (26 total), chunked per control via CONTROL_ID_RE.",
        "Selectable Frameworks: check_compliance_standalone() filters documents to user-selected standards before TF-IDF or LanceDB retrieval.",
        "Outputs: Matched control IDs, full control descriptions, gap recommendations, per-standard counts.",
        "Disclaimer: Clearly distinguishes automated RAG mapping from formal certification or external audit.",
    ], font_size=8.6)

    y2 = pdf.card(151, 32, 132, 118, fill=WHITE, title="Agent 5: Incident Response & Severity Calculation", pill="EXPLAINABLE PRIORITY", pill_bg=PINK_PASTEL)
    pdf.bullets(155.5, y2 + 1, 123, [
        "Overall Severity (_overall_severity): Highest severity across all detected_events and vuln_findings (INFO if none).",
        "Explainable Score (calculate_explainable_severity): Weights CRITICAL=25, HIGH=12, MEDIUM=5, LOW=2; priority_score = min(100, raw_weighted_score) with P1-P4 label & rules_triggered.",
        "Action Plan: Immediate containment, remediation steps, recovery procedures (generate_recovery_procedures), and policy recommendations.",
        "Safety Guarantee: Advisory-only output; never executes firewall blocks, host isolation, or user changes.",
    ], font_size=8.6)

    # ---------------- SLIDE 10: DUAL RAG ARCHITECTURE ----------------
    pdf.new_slide(
        "Dual RAG Implementation: Demo Mode vs. Live Mode",
        "Identical retrieval interface backed by offline TF-IDF (verified) or LanceDB + OpenRouter (API-key gated)",
        "SECTION 10",
    )
    y1 = pdf.card(14, 32, 131, 118, fill=WHITE, title="Demo Mode (Offline TF-IDF — Fully Verified)", pill="DEFAULT / NO API KEY", pill_bg=LAVENDER)
    pdf.bullets(18.5, y1 + 1, 122, [
        "Module: agents/rag_utils.py (Document + TfidfRetriever), zero external dependencies.",
        "Tokenization: lowercase alphanumeric regex [a-z0-9]+.",
        "Weighting: Smoothed IDF ln((1 + N) / (1 + df)) + 1.0 with L2-normalized document vectors.",
        "Retrieval: Cosine similarity returning top-k matches with score > 0.",
        "Synthesis: Deterministic, reproducible templates across Agents 3, 4, and 5.",
        "Verified end-to-end across CLI, Gradio, FastAPI, and 5/5 pytest tests.",
    ], font_size=8.7)

    y2 = pdf.card(151, 32, 132, 118, fill=WHITE, title="Live Mode (LanceDB + OpenRouter — Key Required)", pill="OPENROUTER_API_KEY", pill_bg=TEAL_PASTEL)
    pdf.bullets(155.5, y2 + 1, 123, [
        "Module: agents/vector_store.py + agents/llm_utils.py.",
        "Embedding Model: openai/text-embedding-3-small (1536 dimensions) via OpenRouter.",
        "LanceDB Tables (data/lancedb/): cve_docs, compliance_docs, playbook_docs (pre-built .lance data present on disk).",
        "Metadata Filtering: search_cve() filters severity != 'LOW' and affected_software LIKE '%pkg%'; search_compliance() filters by standard.",
        "Chat Model: OPENROUTER_MODEL (default openai/gpt-4o-mini); IR uses json_mode=True.",
        "Fallback: get_effective_mode() safely reverts to demo mode with a warning if key is absent.",
    ], font_size=8.6)

    # ---------------- SLIDE 11: ANALYTICS, PDF REPORTS & TESTING ----------------
    pdf.new_slide(
        "Analytics, PDF Report Generation & Automated Verification",
        "Persistent investigation history, multi-chart analytics, fpdf2 PDF export, and pytest coverage",
        "SECTION 14 & 15",
    )
    y1 = pdf.card(14, 32, 131, 118, fill=WHITE, title="PDF Reports (backend/services/report_service.py)", pill="FPDF2 2.9.0", pill_bg=BLUE_PASTEL)
    pdf.bullets(18.5, y1 + 1, 122, [
        "generate_pdf_report(scan_id, user) builds a CyberGuardPDF report stored in data/reports/ and registered in SQLite reports.",
        "7 Structured Sections: (1) Scan Metadata & Executive Overview, (2) Detected Log Events + Evidence, (3) Static Vulnerabilities + Remediation, (4) Threat Intel Correlations, (5) Compliance Observations + Disclaimer, (6) IR Actions, (7) Agent Execution Trace.",
        "Latin-1 sanitization (_safe_text) + WrapMode.CHAR prevent wrapping crashes on long secrets/paths.",
        "Streamed via GET /api/reports/{id}/download with application/pdf MIME type.",
    ], font_size=8.6)

    y2 = pdf.card(151, 32, 132, 118, fill=WHITE, title="Analytics & Pytest Verification (tests/test_backend.py)", pill="5 / 5 TESTS PASSING", pill_bg=TEAL_PASTEL)
    pdf.bullets(155.5, y2 + 1, 123, [
        "Dashboard & Analytics SQL Queries: total_scans, events, vulns, critical incidents, severity/category breakdowns, agent stats, daily trends.",
        "Test 1: Original LangGraph pipeline (6 events, 11 vulns, 17 threats, 17 gaps, CRITICAL).",
        "Test 2: Auth signup, 409 duplicate check, 401 guard, login, logout revocation.",
        "Test 3 & 4: Agent 1 & 2 file uploads, 400 invalid extension rejection, ML F1 > 0.80.",
        "Test 5: Agents 3-5, /api/orchestrate (5 traces), analytics, and PDF %PDF byte check.",
    ], font_size=8.6)

    # ---------------- SLIDE 12: LIMITATIONS & HOW TO RUN ----------------
    pdf.new_slide(
        "Limitations & Instructions for Running the Application",
        "Clear engineering boundaries and verified commands for local execution and MCA evaluation",
        "SECTION 16 & 17",
    )
    y1 = pdf.card(14, 32, 131, 118, fill=WHITE, title="Known Limitations & Scope", pill="TRANSPARENCY", pill_bg=PINK_PASTEL)
    pdf.bullets(18.5, y1 + 1, 122, [
        "Point-in-time batch analysis only (no continuous daemon or live log streaming).",
        "Log Monitor targets OpenSSH & firewall TCP formats; arbitrary log schemas yield 0 rule matches.",
        "Vuln Scanner uses regex & a 4-package table (not full AST taint analysis or PyPI CVE feeds).",
        "ML supervised evaluation uses a 290-sample synthetic dataset; IsolationForest needs >= 5 lines.",
        "Local CVE/Compliance/Playbook KBs are small demo corpora; no live external threat feeds.",
        "Live OpenRouter mode unverified locally without an API key; no password-reset/SSO flow.",
    ], font_size=8.5)

    y2 = pdf.card(151, 32, 132, 118, fill=WHITE, title="Verified Commands to Run", pill="LOCAL EXECUTION", pill_bg=LAVENDER)
    pdf.bullets(155.5, y2 + 1, 123, [
        "1. CyberGuard AI Web Platform (FastAPI + React SPA):\n   .\\.venv\\Scripts\\python.exe server.py  ->  http://127.0.0.1:8000",
        "2. Original CLI Pipeline (Demo Mode):\n   .\\.venv\\Scripts\\python.exe main.py  ->  incident_report.md",
        "3. Original Gradio Web UI:\n   .\\.venv\\Scripts\\python.exe app_gradio.py  ->  http://127.0.0.1:7862",
        "4. Automated Test Suite:\n   .\\.venv\\Scripts\\python.exe -m pytest tests\\test_backend.py -v",
        "5. Rebuild Frontend (if edited):\n   cd frontend && npm install && npm run build",
    ], font_size=8.5, line_h=4.4)

    pdf.output(str(OUT_PDF))
    print(f"Generated {OUT_PDF} ({pdf.page_no()} slides, {OUT_PDF.stat().st_size} bytes)")


if __name__ == "__main__":
    build_deck()
