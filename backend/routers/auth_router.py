"""
auth_router.py
--------------
User registration, login, logout, profile management, and user preferences API.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from backend.auth.security import (
    create_session_token,
    extract_token_from_request,
    get_current_user,
    hash_password,
    revoke_session_token,
    verify_password,
)
from backend.db.models import (
    create_user,
    get_user_by_email,
    get_user_settings,
    update_user_profile,
    update_user_settings,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class SignupRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="Security Analyst", max_length=80)
    organization: str = Field(default="CyberGuard SOC", max_length=120)


class LoginRequest(BaseModel):
    email: str
    password: str


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    role: str = Field(..., min_length=2, max_length=80)
    organization: str = Field(..., min_length=2, max_length=120)


class SettingsUpdateRequest(BaseModel):
    preferred_mode: str = Field(default="demo")
    default_standards: list[str] = Field(default=["ISO27001", "NIST_CSF", "SOC2"])
    include_ml_detection: bool = Field(default=True)


@router.post("/signup", status_code=status.HTTP_201_CREATED)
def signup(payload: SignupRequest, response: Response):
    if not _EMAIL_RE.match(payload.email.strip()):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    if get_user_by_email(payload.email):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    pw_hash = hash_password(payload.password)
    user = create_user(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=pw_hash,
        role=payload.role,
        organization=payload.organization,
    )
    token = create_session_token(user["id"])
    response.set_cookie(
        key="cyberguard_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    settings = get_user_settings(user["id"])
    return {"token": token, "user": user, "settings": settings}


@router.post("/login")
def login(payload: LoginRequest, response: Response):
    user_row = get_user_by_email(payload.email)
    if not user_row or not verify_password(payload.password, user_row["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    token = create_session_token(user_row["id"])
    response.set_cookie(
        key="cyberguard_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 7,
    )
    safe_user = {
        "id": user_row["id"],
        "full_name": user_row["full_name"],
        "email": user_row["email"],
        "role": user_row["role"],
        "organization": user_row["organization"],
        "created_at": user_row["created_at"],
    }
    settings = get_user_settings(user_row["id"])
    return {"token": token, "user": safe_user, "settings": settings}


@router.post("/logout")
def logout(request: Request, response: Response):
    token = extract_token_from_request(request)
    if token:
        revoke_session_token(token)
    response.delete_cookie("cyberguard_token")
    return {"status": "logged_out"}


@router.get("/me")
def me(user: dict = Depends(get_current_user)):
    settings = get_user_settings(user["id"])
    return {"user": user, "settings": settings}


@router.put("/profile")
def update_profile(payload: ProfileUpdateRequest, user: dict = Depends(get_current_user)):
    updated = update_user_profile(
        user_id=user["id"],
        full_name=payload.full_name,
        role=payload.role,
        organization=payload.organization,
    )
    return {"user": updated}


@router.get("/settings")
def get_settings(user: dict = Depends(get_current_user)):
    return {"settings": get_user_settings(user["id"])}


@router.put("/settings")
def save_settings(payload: SettingsUpdateRequest, user: dict = Depends(get_current_user)):
    mode = payload.preferred_mode if payload.preferred_mode in ("demo", "live") else "demo"
    valid_stds = [s for s in payload.default_standards if s in ("ISO27001", "NIST_CSF", "SOC2")]
    updated = update_user_settings(
        user_id=user["id"],
        preferred_mode=mode,
        default_standards=valid_stds or ["ISO27001", "NIST_CSF", "SOC2"],
        include_ml_detection=payload.include_ml_detection,
    )
    return {"settings": updated}
