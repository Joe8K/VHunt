#!/usr/bin/env python3
"""
V Hunt - Cyber Threat Intelligence Fusion & Prediction Platform
Backend API Server
"""

from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import uvicorn
import asyncio
import json
import os
import sys
from pathlib import Path
from datetime import datetime
import logging

# Add parent dir to path
sys.path.insert(0, str(Path(__file__).parent))

from routers import ioc, predict, actors, feeds, reports, blog, dashboard, auth, mitre
from core.config import settings
from core.database import init_db
from core.scheduler import start_scheduler

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("vhunt.log")
    ]
)
logger = logging.getLogger("vhunt")

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="V Hunt CTI Platform API",
    description="Cyber Threat Intelligence Fusion & Prediction Platform",
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(auth.router,      prefix="/api/auth",      tags=["Authentication"])
app.include_router(dashboard.router, prefix="/api/dashboard", tags=["Dashboard"])
app.include_router(ioc.router,       prefix="/api/ioc",       tags=["IOC Hunter"])
app.include_router(predict.router,   prefix="/api/predict",   tags=["AI Predictor"])
app.include_router(actors.router,    prefix="/api/actors",    tags=["Threat Actors"])
app.include_router(feeds.router,     prefix="/api/feeds",     tags=["Intel Feeds"])
app.include_router(mitre.router,     prefix="/api/mitre",     tags=["MITRE ATT&CK"])
app.include_router(reports.router,   prefix="/api/reports",   tags=["Reports"])
app.include_router(blog.router,      prefix="/api/blog",      tags=["Intel Blog"])

# ── Static frontend ───────────────────────────────────────────────────────────
frontend_path = Path(__file__).parent.parent / "frontend" / "dist"
if frontend_path.exists():
    app.mount("/assets", StaticFiles(directory=str(frontend_path / "assets")), name="assets")

@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    index = frontend_path / "index.html"
    if index.exists():
        return index.read_text()
    return HTMLResponse("<h1>V Hunt API Running. Frontend not built yet.</h1>")

@app.get("/api/health")
async def health():
    return {
        "status": "operational",
        "version": "2.0.0",
        "timestamp": datetime.utcnow().isoformat(),
        "platform": "V Hunt CTI Fusion Platform"
    }

# ── Startup ───────────────────────────────────────────────────────────────────
@app.on_event("startup")
async def startup():
    logger.info("═" * 60)
    logger.info("  V HUNT CTI PLATFORM — INITIALIZING")
    logger.info("═" * 60)
    await init_db()
    await start_scheduler()
    logger.info("  All systems operational. V Hunt is live.")
    logger.info("═" * 60)

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
        log_level="info"
    )
