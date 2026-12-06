"""
security.py
-----------
Password hashing (scrypt + random salt), signed HMAC session tokens backed by
SQLite session records (supporting logout revocation), and FastAPI route guards.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from backend.config import SESSION_TTL_HOURS, get_secret_key
from backend.db.database import get_connection
from backend.db.models import get_user_by_id, utc_now_iso


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _sign_payload(payload_b64: str) -> str:
    sig = hmac.new(
        get_secret_key().encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(sig).decode().rstrip("=")


def create_session_token(user_id: int, db_path: Path | None = None) -> str:
    token_id = secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=SESSION_TTL_HOURS)

    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO sessions (token_id, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
            (token_id, user_id, expires.isoformat(), now.isoformat()),
        )

    payload = json.dumps({"tid": token_id, "uid": user_id, "exp": int(expires.timestamp())}).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    sig = _sign_payload(payload_b64)
    return f"{payload_b64}.{sig}"


def verify_session_token(token: str, db_path: Path | None = None) -> dict[str, Any] | None:
    try:
        payload_b64, sig = token.split(".", 1)
    except ValueError:
        return None

    expected_sig = _sign_payload(payload_b64)
    if not hmac.compare_digest(sig, expected_sig):
        return None

    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
        token_id = data["tid"]
        user_id = int(data["uid"])
    except Exception:
        return None

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT token_id, user_id, expires_at FROM sessions WHERE token_id = ? AND user_id = ?",
            (token_id, user_id),
        ).fetchone()
        if not row:
            return None
        expires_at = datetime.fromisoformat(row["expires_at"])
        if expires_at <= datetime.now(timezone.utc):
            conn.execute("DELETE FROM sessions WHERE token_id = ?", (token_id,))
            return None

    user = get_user_by_id(user_id, db_path=db_path)
    if not user:
        return None
    return {"user": user, "token_id": token_id, "checked_at": utc_now_iso()}


def revoke_session_token(token: str, db_path: Path | None = None) -> None:
    try:
        payload_b64, _ = token.split(".", 1)
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
        token_id = data.get("tid")
    except Exception:
        return
    if token_id:
        with get_connection(db_path) as conn:
            conn.execute("DELETE FROM sessions WHERE token_id = ?", (token_id,))


def extract_token_from_request(request: Request) -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    cookie_token = request.cookies.get("cyberguard_token")
    if cookie_token:
        return cookie_token.strip()
    return None


def get_current_user(request: Request) -> dict[str, Any]:
    token = extract_token_from_request(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in to access CyberGuard AI.",
        )
    verified = verify_session_token(token)
    if not verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session. Please log in again.",
        )
    return verified["user"]
