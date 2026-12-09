"""
app.py
------
Main FastAPI application for CYBERGUARD AI - Intelligent Security Operations.
Serves the REST API (/api/*) and the built React SPA frontend (frontend/dist).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.config import FRONTEND_DIST_DIR, REPORT_DIR, UPLOAD_DIR
from backend.db.database import init_db
from backend.routers import agents_router, auth_router, dashboard_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(
    title="CYBERGUARD AI - Intelligent Security Operations",
    version="2.0.0",
    description="Autonomous Multi-Agent AI Framework for Cybersecurity Threat Detection, Investigation, and Incident Response.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router.router)
app.include_router(agents_router.router)
app.include_router(dashboard_router.router)

assets_dir = FRONTEND_DIST_DIR / "assets"
if assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found.")

    index_file = FRONTEND_DIST_DIR / "index.html"
    if not index_file.exists():
        return {
            "application": "CYBERGUARD AI - Intelligent Security Operations",
            "status": "backend_running",
            "message": "Frontend build not found at frontend/dist. Run 'npm run build' in frontend/.",
        }

    candidate = FRONTEND_DIST_DIR / full_path
    if full_path and candidate.is_file() and FRONTEND_DIST_DIR in candidate.resolve().parents:
        return FileResponse(str(candidate))
    return FileResponse(str(index_file))
