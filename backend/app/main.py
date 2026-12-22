from __future__ import annotations

import platform
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    admin_reports,
    applications,
    auth,
    dashboard,
    detection_ops,
    evidence_events,
    incidents_network,
    inspection_analysis,
)
from app.core.config import ensure_storage_dirs, settings
from app.database.seed import seed_database
from app.database.session import SessionLocal, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_storage_dirs()
    init_db()
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="CODEEYE — Obsidian Forensic Intelligence API",
    description=(
        "Spyware Detection and Prevention Review Using Software Behaviour Analysis "
        "and Security Event Correlation (MSBTE Project Bank Topic 18)."
    ),
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(applications.router)
app.include_router(inspection_analysis.router)
app.include_router(evidence_events.router)
app.include_router(detection_ops.router)
app.include_router(incidents_network.router)
app.include_router(admin_reports.router)


@app.get("/api/health", tags=["Health"])
def health_check():
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "platform": platform.system(),
        "database_backend": "postgresql" if "postgres" in settings.get_database_url() else "sqlite",
    }
