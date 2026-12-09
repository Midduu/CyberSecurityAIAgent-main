#!/usr/bin/env python3
"""
server.py
---------
Entry point to run the CYBERGUARD AI web platform (FastAPI + React SPA) on localhost.
Usage:
    python server.py
Then open http://127.0.0.1:8000 in your browser.
"""

from __future__ import annotations

import uvicorn

if __name__ == "__main__":
    uvicorn.run("backend.app:app", host="127.0.0.1", port=8000, reload=False)
