#!/usr/bin/env python3
"""
generate_architecture_diagram.py
-----------------------------------
Regenerates architecture_diagram.png in the same visual style as the
original (matplotlib, same color palette), updated to reflect the current
implementation:
  * Vulnerability Scanner now ALSO does additive RAG (live mode) against the
    CVE knowledge base, not just the Threat Intelligence Agent.
  * Threat Intelligence / Policy Checker retrieval is now real embedding +
    LanceDB vector search (with metadata filtering) in live mode, falling
    back to the original TF-IDF retriever in demo mode.
  * Incident Response Agent now also does RAG, against a new IR Playbook
    knowledge base.
  * Log Monitor Agent is explicitly labeled rule-based / not RAG, by design.

Run: venv/bin/python scripts/generate_architecture_diagram.py
"""

import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from matplotlib.patches import FancyArrowPatch

BLUE = "#2C5F8A"
GOLD = "#B8863B"
GRAY = "#555555"
WHITE = "#FFFFFF"
DARK = "#1A1A1A"

fig, ax = plt.subplots(figsize=(20, 16.6))
ax.set_xlim(0, 20)
ax.set_ylim(0, 16.6)
ax.axis("off")
ax.invert_yaxis()


def box(cx, cy, w, h, color, title, subtitle=None, title_size=15, sub_size=11.5):
    patch = FancyBboxPatch(
        (cx - w / 2, cy - h / 2), w, h,
        boxstyle="round,pad=0,rounding_size=0.12",
        linewidth=1.6, edgecolor="black", facecolor=color, zorder=3,
    )
    ax.add_patch(patch)
    if subtitle:
        # subtitle may be a single string or a list of lines -- multi-line
        # subtitles get an explicit newline per entry rather than relying on
        # matplotlib's unreliable auto-wrap, so long text never overflows the box
        lines = subtitle if isinstance(subtitle, list) else [subtitle]
        title_y = cy - h * (0.30 if len(lines) > 1 else 0.14)
        ax.text(cx, title_y, title, ha="center", va="center",
                 fontsize=title_size, fontweight="bold", color="white", zorder=4)
        line_gap = h * 0.24
        start_y = title_y + h * 0.30
        for i, line in enumerate(lines):
            ax.text(cx, start_y + i * line_gap, line, ha="center", va="center",
                     fontsize=sub_size, style="italic", color="white", zorder=4)
    else:
        ax.text(cx, cy, title, ha="center", va="center",
                 fontsize=title_size, fontweight="bold", color="white", zorder=4)
    return patch


def arrow(p1, p2, color="black", style="-", lw=1.6, connectionstyle="arc3,rad=0.0", label=None, label_pos=0.5):
    a = FancyArrowPatch(
        p1, p2, arrowstyle="-|>", mutation_scale=18, linewidth=lw,
        color=color, linestyle=style, connectionstyle=connectionstyle, zorder=2,
    )
    ax.add_patch(a)
    if label:
        lx = p1[0] + (p2[0] - p1[0]) * label_pos
        ly = p1[1] + (p2[1] - p1[1]) * label_pos
        ax.text(lx, ly - 0.18, label, ha="center", va="center", fontsize=9.5,
                 color=color, style="italic", zorder=4)


# ---------- title ----------
ax.text(10, 0.55, "Cyber Security AI Agent — Multi-Agent Architecture (LangGraph)",
         ha="center", va="center", fontsize=21, fontweight="bold", color=DARK)
ax.text(10, 1.15,
         "Fan-out / fan-in StateGraph over a shared AgentState — real embedding + LanceDB vector search "
         "with metadata filtering (live mode) or TF-IDF (demo mode)",
         ha="center", va="center", fontsize=13, color="#606060")

# ---------- nodes ----------
START = (10, 2.1)
box(*START, 2.6, 0.9, GRAY, "START", title_size=14)

N1 = (4.6, 4.05)
box(*N1, 7.6, 2.0, BLUE, "1. Log Monitor Agent",
    ["parses log files (auth + firewall style) → anomalies", "rule-based — NOT RAG (see README)"])

N2 = (15.4, 4.05)
box(*N2, 7.6, 2.0, BLUE, "2. Vulnerability Scanner Agent",
    ["scans deps / Dockerfile / any source file → findings", "live mode: RAG-grounds each finding"])

N3 = (7.2, 7.15)
box(*N3, 9.2, 1.55, BLUE, "3. Threat Intelligence Agent",
    "RAG: vector-searches CVE/advisory KB for every finding")

CVE_KB = (17, 7.15)
box(*CVE_KB, 5.2, 1.35, GOLD, "CVE / Advisory\nKnowledge Base", title_size=13.5)

N4 = (7.2, 9.6)
box(*N4, 9.2, 1.55, BLUE, "4. Policy Checker Agent",
    "RAG: vector-searches ISO 27001 / NIST CSF / SOC 2 controls")

COMPLIANCE_KB = (17, 9.6)
box(*COMPLIANCE_KB, 5.2, 1.35, GOLD, "Compliance Control\nKnowledge Base", title_size=13.5)

N5 = (7.2, 12.05)
box(*N5, 9.2, 1.55, BLUE, "5. Incident Response Agent",
    "RAG: vector-searches IR playbook → synthesizes action plan + severity")

PLAYBOOK_KB = (17, 12.05)
box(*PLAYBOOK_KB, 5.2, 1.35, GOLD, "IR Playbook\nKnowledge Base", title_size=13.5)

END = (7.2, 14.35)
box(*END, 2.6, 0.9, GRAY, "END", title_size=14)

# ---------- edges ----------
# fan-out
arrow((START[0] - 0.3, START[1] + 0.45), (N1[0] + 2.2, N1[1] - 0.9), connectionstyle="arc3,rad=-0.15")
arrow((START[0] + 0.3, START[1] + 0.45), (N2[0] - 2.2, N2[1] - 0.9), connectionstyle="arc3,rad=0.15")

# fan-in to threat intel
arrow((N1[0] + 1.6, N1[1] + 1.0), (N3[0] - 2.2, N3[1] - 0.78), connectionstyle="arc3,rad=0.15")
arrow((N2[0] - 1.6, N2[1] + 1.0), (N3[0] + 2.2, N3[1] - 0.78), connectionstyle="arc3,rad=-0.15")

# straight chain
arrow((N3[0], N3[1] + 0.78), (N4[0], N4[1] - 0.78))
arrow((N4[0], N4[1] + 0.78), (N5[0], N5[1] - 0.78))
arrow((N5[0], N5[1] + 0.78), (END[0], END[1] - 0.45))

# RAG knowledge base lookups (solid = primary correlation)
arrow((CVE_KB[0] - 2.6, CVE_KB[1]), (N3[0] + 4.6, N3[1]), color=GOLD, lw=2)
arrow((COMPLIANCE_KB[0] - 2.6, COMPLIANCE_KB[1]), (N4[0] + 4.6, N4[1]), color=GOLD, lw=2)
arrow((PLAYBOOK_KB[0] - 2.6, PLAYBOOK_KB[1]), (N5[0] + 4.6, N5[1]), color=GOLD, lw=2)

# additive RAG: CVE KB also grounds Vulnerability Scanner findings directly (live mode only)
arrow((CVE_KB[0] + 0.4, CVE_KB[1] - 0.68), (N2[0] + 1.2, N2[1] + 1.0),
      color=GOLD, style="--", lw=1.6, connectionstyle="arc3,rad=0.25",
      label="live mode: per-finding grounding", label_pos=0.5)

# ---------- legend ----------
legend_y0 = 15.1
items = [
    (BLUE, "LangGraph agent node"),
    (GOLD, "RAG knowledge base — embedding + LanceDB vector search w/ metadata filtering (live) or TF-IDF (demo)"),
    (GRAY, "Graph START / END"),
]
for i, (color, label) in enumerate(items):
    y = legend_y0 + i * 0.42
    ax.add_patch(plt.Rectangle((0.4, y - 0.14), 0.5, 0.28, facecolor=color, edgecolor="none"))
    ax.text(1.05, y, label, ha="left", va="center", fontsize=11, color=DARK)

y = legend_y0 + len(items) * 0.42
ax.add_patch(FancyArrowPatch((0.4, y), (0.9, y), arrowstyle="-|>", mutation_scale=14,
                              linewidth=1.6, color=GOLD, linestyle="--"))
ax.text(1.05, y, "additive RAG lookup (live mode only)", ha="left", va="center", fontsize=11, color=DARK)

plt.tight_layout()
plt.savefig("architecture_diagram.png", dpi=110, facecolor="white", bbox_inches="tight")
print("Saved architecture_diagram.png")
