"""
config.py
---------
Central configuration for CyberGuard AI backend, paths, and runtime mode.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from agents.llm_utils import get_mode

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DB_PATH = DATA_DIR / "cyberguard.db"
UPLOAD_DIR = DATA_DIR / "uploads"
REPORT_DIR = DATA_DIR / "reports"
FRONTEND_DIST_DIR = ROOT_DIR / "frontend" / "dist"

DEFAULT_LOG_PATHS = [
    str(DATA_DIR / "sample_logs" / "auth.log"),
    str(DATA_DIR / "sample_logs" / "network.log"),
]
DEFAULT_TARGET_DIR = str(DATA_DIR / "target_system")
DEFAULT_CVE_KB_PATH = str(DATA_DIR / "knowledge_base" / "cve_database.json")
DEFAULT_COMPLIANCE_KB_DIR = str(DATA_DIR / "knowledge_base" / "compliance_standards")
DEFAULT_IR_PLAYBOOK_PATH = str(DATA_DIR / "knowledge_base" / "ir_playbook.json")

SESSION_TTL_HOURS = 24 * 7


def get_secret_key() -> str:
    env_key = os.environ.get("CYBERGUARD_SECRET_KEY")
    if env_key:
        return env_key
    secret_file = DATA_DIR / ".secret_key"
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        return secret_file.read_text().strip()
    generated = secrets.token_hex(32)
    secret_file.write_text(generated)
    return generated


def get_effective_mode(requested_mode: str | None = None) -> tuple[str, str | None]:
    """Resolve effective execution mode ('demo' or 'live') safely.
    Live mode is only possible if OPENROUTER_API_KEY is configured."""
    env_mode = get_mode()  # 'live' if OPENROUTER_API_KEY is set, else 'demo'
    if requested_mode == "live" and env_mode != "live":
        return "demo", (
            "Live LLM mode requested, but OPENROUTER_API_KEY is not configured in .env; "
            "safely running in offline demo mode."
        )
    if requested_mode in ("demo", "live"):
        return requested_mode, None
    return env_mode, None
