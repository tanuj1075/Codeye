from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.database.session import get_db
from app.models.models import (
    Alert,
    AnalysisSession,
    Application,
    EvidenceRecord,
    Finding,
    Fingerprint,
    ForensicTimelineEvent,
    Incident,
    SecurityEvent,
    User,
)

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def dashboard_summary(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    app_count = db.query(func.count(Application.id)).filter(Application.is_archived.is_(False)).scalar() or 0
    verified_apps = (
        db.query(func.count(Application.id))
        .filter(Application.is_archived.is_(False), Application.integrity_status == "VERIFIED")
        .scalar() or 0
    )
    session_count = db.query(func.count(AnalysisSession.id)).scalar() or 0
    findings_count = db.query(func.count(Finding.id)).scalar() or 0
    active_alerts = db.query(func.count(Alert.id)).filter(Alert.status.notin_(["RESOLVED", "DISMISSED"])).scalar() or 0
    critical_alerts = (
        db.query(func.count(Alert.id))
        .filter(Alert.severity == "CRITICAL", Alert.status.notin_(["RESOLVED", "DISMISSED"]))
        .scalar() or 0
    )
    open_incidents = (
        db.query(func.count(Incident.id))
        .filter(Incident.status.notin_(["RESOLVED", "CLOSED"]))
        .scalar() or 0
    )

    # Category distribution from real findings + alerts
    cat_rows = db.query(Finding.category, func.count(Finding.id)).group_by(Finding.category).all()
    category_distribution = [{"category": c, "count": n} for c, n in cat_rows]

    # Featured session (latest completed)
    featured_session = (
        db.query(AnalysisSession)
        .filter(AnalysisSession.status == "COMPLETED")
        .order_by(desc(AnalysisSession.completed_at), desc(AnalysisSession.id))
        .first()
    )
    # Prefer BDF-2026-091 if present and no newer completed session was added
    if featured_session:
        app = db.query(Application).filter(Application.id == featured_session.application_id).first()
        fp = db.query(Fingerprint).filter(Fingerprint.session_id == featured_session.id).first()
        featured = {
            "session_id": featured_session.id,
            "session_code": featured_session.session_code,
            "application_id": featured_session.application_id,
            "application_name": app.name if app else "Unknown",
            "app_code": app.app_code if app else "",
            "baseline_label": featured_session.baseline_label,
            "observed_label": featured_session.observed_label,
            "bdf_score": featured_session.bdf_score or 0,
            "status": app.integrity_status if app else "DRIFT",
            "collection_mode": featured_session.collection_mode,
            "dimension_contributions": fp.dimension_contributions_json if fp else {},
            "dimension_scores": fp.dimension_scores_json if fp else {},
        }
    else:
        featured = None

    recent_scans = []
    for s in db.query(AnalysisSession).order_by(desc(AnalysisSession.created_at), desc(AnalysisSession.id)).limit(5).all():
        app = db.query(Application).filter(Application.id == s.application_id).first()
        recent_scans.append({
            "id": s.id,
            "session_code": s.session_code,
            "application_name": f"{app.name} {s.observed_label}" if app else s.observed_label,
            "app_code": app.app_code if app else "",
            "bdf_score": s.bdf_score,
            "status": "CRITICAL" if (s.bdf_score or 0) >= 75 else ("DRIFT" if (s.bdf_score or 0) >= 35 else ("VERIFIED" if s.status == "COMPLETED" else s.status)),
            "session_status": s.status,
            "collection_mode": s.collection_mode,
        })

    latest_evidence = [
        {
            "id": e.id,
            "evidence_code": e.evidence_code,
            "description": e.description,
            "category": e.category,
            "collection_mode": e.collection_mode,
            "status": e.status,
        }
        for e in db.query(EvidenceRecord).order_by(desc(EvidenceRecord.collected_at), desc(EvidenceRecord.id)).limit(5).all()
    ]

    recent_incidents = [
        {
            "id": i.id,
            "incident_code": i.incident_code,
            "title": i.title,
            "severity": i.severity,
            "status": i.status,
            "collection_mode": i.collection_mode,
        }
        for i in db.query(Incident).order_by(desc(Incident.created_at), desc(Incident.id)).limit(4).all()
    ]

    # Trend series derived from saved sessions + historical baseline points marked DEMO
    trend = [
        {"day": "Dec 15", "score": 28, "source": "DEMO"},
        {"day": "Dec 16", "score": 34, "source": "DEMO"},
        {"day": "Dec 17", "score": 31, "source": "DEMO"},
        {"day": "Dec 18", "score": 47, "source": "DEMO"},
        {"day": "Dec 19", "score": 43, "source": "DEMO"},
        {"day": "Dec 20", "score": 61, "source": "DEMO"},
        {"day": "Dec 21", "score": round(featured["bdf_score"] if featured else 68, 1), "source": featured["collection_mode"] if featured else "DEMO"},
    ]

    event_count = db.query(func.count(SecurityEvent.id)).scalar() or 0

    return {
        "kpis": {
            "applications": app_count,
            "verified_applications": verified_apps,
            "sessions": session_count,
            "active_findings": findings_count,
            "active_alerts": active_alerts,
            "critical_alerts": critical_alerts,
            "open_incidents": open_incidents,
            "security_events": event_count,
        },
        "featured_bdf": featured,
        "trend": trend,
        "category_distribution": category_distribution,
        "recent_scans": recent_scans,
        "latest_evidence": latest_evidence,
        "recent_incidents": recent_incidents,
    }


@router.get("/activity")
def dashboard_activity(
    limit: int = Query(15, ge=1, le=100),
    category: str = Query(""),
    q: str = Query(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(ForensicTimelineEvent)
    if category:
        query = query.filter(ForensicTimelineEvent.category == category.lower())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (ForensicTimelineEvent.title.ilike(like))
            | (ForensicTimelineEvent.source_ref.ilike(like))
            | (ForensicTimelineEvent.description.ilike(like))
        )
    rows = query.order_by(desc(ForensicTimelineEvent.timestamp), desc(ForensicTimelineEvent.id)).limit(limit).all()
    return {
        "items": [
            {
                "id": r.id,
                "timestamp": r.timestamp.isoformat(),
                "category": r.category,
                "source_ref": r.source_ref,
                "title": r.title,
                "description": r.description,
                "severity": r.severity,
                "actor": r.actor,
                "collection_mode": r.collection_mode,
            }
            for r in rows
        ]
    }
