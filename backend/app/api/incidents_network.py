from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.deps import get_client_ip, get_current_user, require_roles
from app.database.session import get_db
from app.models.models import (
    Alert,
    Application,
    ForensicTimelineEvent,
    Incident,
    InvestigationNote,
    NetworkIndicator,
    User,
)
from app.schemas.schemas import (
    IncidentCreateRequest,
    IncidentNoteCreateRequest,
    IncidentUpdateRequest,
    NetworkIndicatorUpdateRequest,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/api", tags=["Incidents & Network Intelligence"])

VALID_STATUS_FLOW = ["NEW", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"]
ALLOWED_TRANSITIONS = {
    "NEW": {"NEW", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"},
    "INVESTIGATING": {"NEW", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"},
    "CONTAINED": {"INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"},
    "RESOLVED": {"INVESTIGATING", "RESOLVED", "CLOSED"},
    "CLOSED": {"INVESTIGATING", "CLOSED"},
}


def _find_incident(db: Session, ref: str) -> Incident:
    inc = db.query(Incident).filter(Incident.incident_code == ref).first()
    if not inc and ref.isdigit():
        inc = db.query(Incident).filter(Incident.id == int(ref)).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return inc


def _serialize_incident(inc: Incident, db: Session) -> dict:
    alerts = db.query(Alert).filter(Alert.incident_id == inc.id).all()
    notes = (
        db.query(InvestigationNote)
        .filter(InvestigationNote.incident_id == inc.id)
        .order_by(desc(InvestigationNote.created_at))
        .all()
    )
    timeline = (
        db.query(ForensicTimelineEvent)
        .filter(ForensicTimelineEvent.incident_id == inc.id)
        .order_by(desc(ForensicTimelineEvent.timestamp))
        .all()
    )
    return {
        "id": inc.id,
        "incident_code": inc.incident_code,
        "title": inc.title,
        "description": inc.description,
        "severity": inc.severity,
        "status": inc.status,
        "assigned_to_id": inc.assigned_to_id,
        "assigned_analyst_name": inc.assigned_analyst_name,
        "application_id": inc.application_id,
        "resolution": inc.resolution,
        "evidence_refs": inc.evidence_refs_json or [],
        "response_actions": inc.response_actions_json or [],
        "collection_mode": inc.collection_mode,
        "created_at": inc.created_at.isoformat(),
        "updated_at": inc.updated_at.isoformat(),
        "related_alerts": [
            {"id": a.id, "alert_code": a.alert_code, "rule_code": a.rule_code, "title": a.title, "severity": a.severity, "status": a.status}
            for a in alerts
        ],
        "notes": [
            {"id": n.id, "author_name": n.author_name, "content": n.content, "created_at": n.created_at.isoformat()}
            for n in notes
        ],
        "timeline": [
            {"id": t.id, "timestamp": t.timestamp.isoformat(), "category": t.category, "source_ref": t.source_ref, "title": t.title, "severity": t.severity, "actor": t.actor}
            for t in timeline
        ],
    }


@router.get("/incidents")
def list_incidents(
    status: str = Query(""),
    severity: str = Query(""),
    q: str = Query(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Incident)
    if status and status.upper() != "ALL":
        query = query.filter(Incident.status == status.upper())
    if severity and severity.upper() != "ALL":
        query = query.filter(Incident.severity == severity.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Incident.incident_code.ilike(like))
            | (Incident.title.ilike(like))
            | (Incident.description.ilike(like))
        )
    rows = query.order_by(desc(Incident.created_at), desc(Incident.id)).all()
    return {"items": [_serialize_incident(i, db) for i in rows]}


@router.post("/incidents", status_code=201)
def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    code = f"INC-{uuid.uuid4().hex[:4].upper()}"
    assignee_name = user.full_name
    assignee_id = user.id
    if payload.assigned_to_id:
        u = db.query(User).filter(User.id == payload.assigned_to_id).first()
        if u:
            assignee_id, assignee_name = u.id, u.full_name

    inc = Incident(
        incident_code=code,
        title=payload.title.strip(),
        description=payload.description,
        severity=payload.severity.upper(),
        status="NEW",
        assigned_to_id=assignee_id,
        assigned_analyst_name=assignee_name,
        application_id=payload.application_id,
        evidence_refs_json=payload.evidence_refs,
        response_actions_json=[
            {"id": "act-1", "label": "Validate correlated evidence hashes", "completed": False},
            {"id": "act-2", "label": "Confirm baseline version rollback plan", "completed": False},
        ],
        collection_mode="IMPORTED",
    )
    db.add(inc)
    db.flush()

    for ac in payload.alert_codes:
        a = db.query(Alert).filter(Alert.alert_code == ac).first()
        if a:
            a.incident_id = inc.id

    db.add(ForensicTimelineEvent(
        timestamp=datetime.now(timezone.utc),
        category="incident",
        source_ref=code,
        title=f"{user.full_name} opened incident {code}: {inc.title}",
        severity=inc.severity,
        actor=user.full_name,
        incident_id=inc.id,
        application_id=inc.application_id,
        collection_mode="IMPORTED",
    ))

    record_audit(
        db, action="INCIDENT.CREATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="incident", target_id=code,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return _serialize_incident(inc, db)


@router.get("/incidents/{inc_ref}")
def get_incident(inc_ref: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    inc = _find_incident(db, inc_ref)
    return _serialize_incident(inc, db)


@router.put("/incidents/{inc_ref}")
def update_incident(
    inc_ref: str,
    payload: IncidentUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    inc = _find_incident(db, inc_ref)
    if payload.status:
        new_status = payload.status.upper()
        if new_status not in VALID_STATUS_FLOW:
            raise HTTPException(status_code=400, detail=f"Invalid status '{new_status}'.")
        if new_status not in ALLOWED_TRANSITIONS.get(inc.status, set()):
            raise HTTPException(
                status_code=400,
                detail=f"Transition from {inc.status} to {new_status} is not permitted.",
            )
        if new_status != inc.status:
            inc.status = new_status
            db.add(ForensicTimelineEvent(
                timestamp=datetime.now(timezone.utc),
                category="incident",
                source_ref=inc.incident_code,
                title=f"{user.full_name} transitioned {inc.incident_code} to {new_status}",
                severity=inc.severity,
                actor=user.full_name,
                incident_id=inc.id,
                collection_mode=inc.collection_mode,
            ))

    if payload.title is not None:
        inc.title = payload.title
    if payload.description is not None:
        inc.description = payload.description
    if payload.severity is not None:
        inc.severity = payload.severity.upper()
    if payload.resolution is not None:
        inc.resolution = payload.resolution
    if payload.response_actions is not None:
        inc.response_actions_json = payload.response_actions
    if payload.evidence_refs is not None:
        inc.evidence_refs_json = payload.evidence_refs
    if payload.assigned_to_id is not None:
        u = db.query(User).filter(User.id == payload.assigned_to_id).first()
        if not u:
            raise HTTPException(status_code=404, detail="Assigned analyst not found.")
        inc.assigned_to_id = u.id
        inc.assigned_analyst_name = u.full_name

    record_audit(
        db, action="INCIDENT.UPDATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="incident", target_id=inc.incident_code,
        source_ip=get_client_ip(request), metadata={"status": inc.status},
    )
    db.commit()
    return _serialize_incident(inc, db)


@router.post("/incidents/{inc_ref}/notes", status_code=201)
def add_incident_note(
    inc_ref: str,
    payload: IncidentNoteCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    inc = _find_incident(db, inc_ref)
    note = InvestigationNote(
        incident_id=inc.id,
        author_id=user.id,
        author_name=user.full_name,
        content=payload.content.strip(),
    )
    db.add(note)
    db.add(ForensicTimelineEvent(
        timestamp=datetime.now(timezone.utc),
        category="note",
        source_ref=inc.incident_code,
        title=f"Note added by {user.full_name}",
        description=payload.content.strip()[:200],
        severity="INFO",
        actor=user.full_name,
        incident_id=inc.id,
        collection_mode=inc.collection_mode,
    ))
    record_audit(
        db, action="INCIDENT.NOTE_ADD", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="incident", target_id=inc.incident_code,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return _serialize_incident(inc, db)


@router.get("/network-indicators")
def list_network_indicators(
    q: str = Query(""),
    review_status: str = Query(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(NetworkIndicator)
    if review_status and review_status.upper() != "ALL":
        query = query.filter(NetworkIndicator.review_status == review_status.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (NetworkIndicator.value.ilike(like))
            | (NetworkIndicator.application_name.ilike(like))
            | (NetworkIndicator.indicator_code.ilike(like))
        )
    rows = query.order_by(desc(NetworkIndicator.last_seen)).all()

    # Build bipartite graph edges for visual mapping
    apps = list({r.application_name for r in rows})
    return {
        "apps": apps,
        "items": [
            {
                "id": r.id,
                "indicator_code": r.indicator_code,
                "value": r.value,
                "indicator_type": r.indicator_type,
                "protocol": r.protocol,
                "port": r.port,
                "application_id": r.application_id,
                "application_name": r.application_name,
                "first_seen": r.first_seen.isoformat(),
                "last_seen": r.last_seen.isoformat(),
                "event_count": r.event_count,
                "source_event_code": r.source_event_code,
                "related_alert_codes": r.related_alert_codes_json or [],
                "review_status": r.review_status,
                "analyst_notes": r.analyst_notes,
                "collection_mode": r.collection_mode,
            }
            for r in rows
        ],
    }


@router.put("/network-indicators/{ind_ref}")
def update_network_indicator(
    ind_ref: str,
    payload: NetworkIndicatorUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    ind = db.query(NetworkIndicator).filter(NetworkIndicator.indicator_code == ind_ref).first()
    if not ind and ind_ref.isdigit():
        ind = db.query(NetworkIndicator).filter(NetworkIndicator.id == int(ind_ref)).first()
    if not ind:
        raise HTTPException(status_code=404, detail="Network indicator not found.")

    if payload.review_status:
        allowed = {"UNTRUSTED EGRESS", "REVIEW REQUIRED", "ALLOWLISTED"}
        if payload.review_status.upper() not in allowed:
            raise HTTPException(status_code=400, detail=f"Invalid review status. Must be one of {sorted(allowed)}.")
        ind.review_status = payload.review_status.upper()
    if payload.analyst_notes is not None:
        ind.analyst_notes = payload.analyst_notes

    record_audit(
        db, action="NETWORK.FLAG_UPDATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="network_indicator", target_id=ind.indicator_code,
        source_ip=get_client_ip(request), metadata={"review_status": ind.review_status},
    )
    db.commit()
    return {"indicator_code": ind.indicator_code, "review_status": ind.review_status, "analyst_notes": ind.analyst_notes}
