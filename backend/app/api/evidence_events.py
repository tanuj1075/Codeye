from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.deps import get_client_ip, get_current_user, require_roles
from app.database.session import get_db
from app.models.models import (
    Application,
    EventImportBatch,
    EvidenceCustodyRecord,
    EvidenceRecord,
    ForensicTimelineEvent,
    NetworkIndicator,
    SecurityEvent,
    User,
)
from app.schemas.schemas import EvidenceCustodyNoteRequest
from app.services.audit import record_audit
from app.services.event_parser import parse_events_file

router = APIRouter(prefix="/api", tags=["Evidence & Events"])


def _find_evidence(db: Session, ref: str) -> EvidenceRecord:
    ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_code == ref).first()
    if not ev and ref.isdigit():
        ev = db.query(EvidenceRecord).filter(EvidenceRecord.id == int(ref)).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence record not found.")
    return ev


@router.get("/evidence")
def list_evidence(
    q: str = Query(""),
    mode: str = Query(""),
    category: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(EvidenceRecord)
    if mode and mode.upper() != "ALL":
        query = query.filter(EvidenceRecord.collection_mode == mode.upper())
    if category and category.upper() != "ALL":
        query = query.filter(EvidenceRecord.category.ilike(f"%{category}%"))
    if q:
        like = f"%{q}%"
        query = query.filter(
            (EvidenceRecord.evidence_code.ilike(like))
            | (EvidenceRecord.description.ilike(like))
            | (EvidenceRecord.source.ilike(like))
            | (EvidenceRecord.sha256.ilike(like))
        )

    total = query.count()
    rows = query.order_by(desc(EvidenceRecord.collected_at), desc(EvidenceRecord.id)).offset((page - 1) * page_size).limit(page_size).all()

    app_map = {a.id: a.name for a in db.query(Application).all()}
    items = []
    for e in rows:
        items.append({
            "id": e.id,
            "evidence_code": e.evidence_code,
            "source": e.source,
            "category": e.category,
            "evidence_type": e.evidence_type,
            "collection_mode": e.collection_mode,
            "status": e.status,
            "sha256": e.sha256,
            "description": e.description,
            "metadata": e.metadata_json or {},
            "application_id": e.application_id,
            "application_name": app_map.get(e.application_id, "System"),
            "session_id": e.session_id,
            "related_alert_code": e.related_alert_code,
            "related_event_code": e.related_event_code,
            "related_incident_code": e.related_incident_code,
            "collected_at": e.collected_at.isoformat(),
            "imported_at": e.imported_at.isoformat(),
            "analyst_email": e.analyst_email,
        })
    return {"total": total, "page": page, "page_size": page_size, "items": items}


@router.get("/evidence/{ev_ref}")
def get_evidence_detail(ev_ref: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    e = _find_evidence(db, ev_ref)
    app = db.query(Application).filter(Application.id == e.application_id).first() if e.application_id else None
    custody = (
        db.query(EvidenceCustodyRecord)
        .filter(EvidenceCustodyRecord.evidence_id == e.id)
        .order_by(EvidenceCustodyRecord.created_at)
        .all()
    )
    return {
        "id": e.id,
        "evidence_code": e.evidence_code,
        "source": e.source,
        "category": e.category,
        "evidence_type": e.evidence_type,
        "collection_mode": e.collection_mode,
        "status": e.status,
        "sha256": e.sha256,
        "description": e.description,
        "metadata": e.metadata_json or {},
        "application_id": e.application_id,
        "application_name": app.name if app else "System",
        "related_alert_code": e.related_alert_code,
        "related_event_code": e.related_event_code,
        "related_incident_code": e.related_incident_code,
        "collected_at": e.collected_at.isoformat(),
        "imported_at": e.imported_at.isoformat(),
        "analyst_email": e.analyst_email,
        "custody_chain": [
            {
                "id": c.id,
                "action": c.action,
                "actor_email": c.actor_email,
                "collection_method": c.collection_method,
                "integrity_status": c.integrity_status,
                "sha256_snapshot": c.sha256_snapshot,
                "notes": c.notes,
                "created_at": c.created_at.isoformat(),
            }
            for c in custody
        ],
    }


@router.post("/evidence/{ev_ref}/custody")
def add_custody_entry(
    ev_ref: str,
    payload: EvidenceCustodyNoteRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    e = _find_evidence(db, ev_ref)
    entry = EvidenceCustodyRecord(
        evidence_id=e.id,
        action=payload.action.upper()[:64],
        actor_id=user.id,
        actor_email=user.email,
        collection_method="Analyst Integrity Verification",
        integrity_status="VERIFIED",
        sha256_snapshot=e.sha256,
        notes=payload.notes,
    )
    db.add(entry)
    record_audit(
        db, action="EVIDENCE.CUSTODY_APPEND", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="evidence", target_id=e.evidence_code,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return {"message": "Chain-of-custody record appended.", "evidence_code": e.evidence_code}


@router.post("/events/import")
async def import_security_events(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    content = await file.read()
    max_bytes = settings.MAX_EVENT_IMPORT_SIZE_MB * 1024 * 1024
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail=f"Event file exceeds max size ({settings.MAX_EVENT_IMPORT_SIZE_MB} MB).")

    filename = file.filename or "events.jsonl"
    existing_hashes = {
        h[0] for h in db.query(SecurityEvent.dedupe_hash).filter(SecurityEvent.dedupe_hash.isnot(None)).all()
    }
    parsed = parse_events_file(filename, content, existing_hashes=existing_hashes)

    batch_code = f"IMP-{uuid.uuid4().hex[:6].upper()}"
    batch = EventImportBatch(
        batch_code=batch_code,
        filename=filename,
        file_format=parsed["file_format"],
        collection_mode="IMPORTED",
        total_rows=parsed["total_rows"],
        parsed_rows=parsed["parsed_rows"],
        failed_rows=parsed["failed_rows"],
        duplicate_rows=parsed["duplicate_rows"],
        error_details_json=parsed["errors"][:50],
        imported_by=user.email,
    )
    db.add(batch)
    db.flush()

    apps_by_name = {a.name.lower(): a.id for a in db.query(Application).all()}
    created_events = 0

    for rec in parsed["records"]:
        ev_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
        app_id = apps_by_name.get(rec["application_name"].lower())
        se = SecurityEvent(
            event_code=ev_code,
            timestamp=rec["timestamp"],
            event_type=rec["event_type"],
            category=rec["category"],
            source=rec["source"],
            application_name=rec["application_name"],
            application_id=app_id,
            user_label=rec["user_label"],
            src_ip=rec["src_ip"],
            dst_ip=rec["dst_ip"],
            port=rec["port"],
            protocol=rec["protocol"],
            result=rec["result"],
            severity=rec["severity"],
            description=rec["description"],
            parsing_status=rec["parsing_status"],
            error_reason=rec["error_reason"],
            raw_payload=rec["raw_payload"],
            dedupe_hash=rec["dedupe_hash"],
            collection_mode="IMPORTED",
            import_batch_id=batch.id,
        )
        db.add(se)
        created_events += 1

        # Extract network indicator if dst_ip present and parsed cleanly
        if rec["parsing_status"] == "PARSED" and rec["dst_ip"]:
            existing_ind = db.query(NetworkIndicator).filter(NetworkIndicator.value == rec["dst_ip"]).first()
            if existing_ind:
                existing_ind.event_count += 1
                existing_ind.last_seen = rec["timestamp"]
            else:
                is_ip = all(part.isdigit() for part in rec["dst_ip"].split(".")) and len(rec["dst_ip"].split(".")) == 4
                db.add(NetworkIndicator(
                    indicator_code=f"NET-{uuid.uuid4().hex[:5].upper()}",
                    value=rec["dst_ip"],
                    indicator_type="IP" if is_ip else "DOMAIN",
                    protocol=rec["protocol"] or "TCP",
                    port=rec["port"] or 443,
                    application_id=app_id,
                    application_name=rec["application_name"],
                    first_seen=rec["timestamp"],
                    last_seen=rec["timestamp"],
                    event_count=1,
                    source_event_code=ev_code,
                    review_status="REVIEW REQUIRED",
                    collection_mode="IMPORTED",
                ))

    db.add(ForensicTimelineEvent(
        timestamp=datetime.now(timezone.utc),
        category="siem",
        source_ref=batch_code,
        title=f"Imported {parsed['parsed_rows']}/{parsed['total_rows']} security events from {filename}",
        description=f"Failed: {parsed['failed_rows']}, Duplicates: {parsed['duplicate_rows']}",
        severity="WARNING" if parsed["failed_rows"] > 0 else "INFO",
        actor=user.full_name,
        collection_mode="IMPORTED",
    ))

    record_audit(
        db, action="EVENTS.IMPORT", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="event_import_batch", target_id=batch_code,
        source_ip=get_client_ip(request),
        metadata={"filename": filename, "parsed": parsed["parsed_rows"], "failed": parsed["failed_rows"]},
    )
    db.commit()

    return {
        "batch_code": batch_code,
        "filename": filename,
        "file_format": parsed["file_format"],
        "total_rows": parsed["total_rows"],
        "parsed_rows": parsed["parsed_rows"],
        "failed_rows": parsed["failed_rows"],
        "duplicate_rows": parsed["duplicate_rows"],
        "errors": parsed["errors"],
    }


@router.get("/events")
def list_security_events(
    q: str = Query(""),
    severity: str = Query(""),
    source: str = Query(""),
    category: str = Query(""),
    parsing_status: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if severity and severity.upper() != "ALL":
        query = query.filter(SecurityEvent.severity == severity.upper())
    if source and source.upper() != "ALL":
        query = query.filter(SecurityEvent.source.ilike(f"%{source}%"))
    if category and category.upper() != "ALL":
        query = query.filter(SecurityEvent.category == category.lower())
    if parsing_status and parsing_status.upper() != "ALL":
        query = query.filter(SecurityEvent.parsing_status == parsing_status.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (SecurityEvent.event_code.ilike(like))
            | (SecurityEvent.event_type.ilike(like))
            | (SecurityEvent.application_name.ilike(like))
            | (SecurityEvent.dst_ip.ilike(like))
            | (SecurityEvent.src_ip.ilike(like))
            | (SecurityEvent.description.ilike(like))
        )

    total = query.count()
    rows = query.order_by(desc(SecurityEvent.timestamp), desc(SecurityEvent.id)).offset((page - 1) * page_size).limit(page_size).all()
    batches = db.query(EventImportBatch).order_by(desc(EventImportBatch.created_at)).limit(10).all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": e.id,
                "event_code": e.event_code,
                "timestamp": e.timestamp.isoformat(),
                "event_type": e.event_type,
                "category": e.category,
                "source": e.source,
                "application_name": e.application_name,
                "user_label": e.user_label,
                "src_ip": e.src_ip,
                "dst_ip": e.dst_ip,
                "port": e.port,
                "protocol": e.protocol,
                "result": e.result,
                "severity": e.severity,
                "description": e.description,
                "parsing_status": e.parsing_status,
                "error_reason": e.error_reason,
                "evidence_ref": e.evidence_ref,
                "collection_mode": e.collection_mode,
            }
            for e in rows
        ],
        "import_history": [
            {
                "batch_code": b.batch_code,
                "filename": b.filename,
                "file_format": b.file_format,
                "collection_mode": b.collection_mode,
                "total_rows": b.total_rows,
                "parsed_rows": b.parsed_rows,
                "failed_rows": b.failed_rows,
                "duplicate_rows": b.duplicate_rows,
                "errors": b.error_details_json or [],
                "imported_by": b.imported_by,
                "created_at": b.created_at.isoformat(),
            }
            for b in batches
        ],
    }


@router.get("/events/{event_ref}")
def get_security_event(event_ref: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    e = db.query(SecurityEvent).filter(SecurityEvent.event_code == event_ref).first()
    if not e and event_ref.isdigit():
        e = db.query(SecurityEvent).filter(SecurityEvent.id == int(event_ref)).first()
    if not e:
        raise HTTPException(status_code=404, detail="Security event not found.")
    return {
        "id": e.id,
        "event_code": e.event_code,
        "timestamp": e.timestamp.isoformat(),
        "event_type": e.event_type,
        "category": e.category,
        "source": e.source,
        "application_name": e.application_name,
        "user_label": e.user_label,
        "src_ip": e.src_ip,
        "dst_ip": e.dst_ip,
        "port": e.port,
        "protocol": e.protocol,
        "result": e.result,
        "severity": e.severity,
        "description": e.description,
        "parsing_status": e.parsing_status,
        "error_reason": e.error_reason,
        "raw_payload": e.raw_payload,
        "evidence_ref": e.evidence_ref,
        "collection_mode": e.collection_mode,
    }
