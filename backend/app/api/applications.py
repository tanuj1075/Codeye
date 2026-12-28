from __future__ import annotations

import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import asc, desc, func
from sqlalchemy.orm import Session

from app.core.deps import get_client_ip, get_current_user, require_roles
from app.database.session import get_db
from app.models.models import (
    AnalysisSession,
    Application,
    EvidenceRecord,
    FileRecord,
    Finding,
    Report,
    SoftwareVersion,
    User,
)
from app.schemas.schemas import (
    ApplicationCreateRequest,
    ApplicationUpdateRequest,
    VersionCreateRequest,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/api/applications", tags=["Applications"])


def _serialize_app(app: Application, db: Session) -> dict:
    versions = db.query(SoftwareVersion).filter(SoftwareVersion.application_id == app.id).order_by(desc(SoftwareVersion.created_at)).all()
    base_v = next((v for v in versions if v.id == app.baseline_version_id), None)
    obs_v = next((v for v in versions if v.id == app.observed_version_id), None)
    scan_count = db.query(func.count(AnalysisSession.id)).filter(AnalysisSession.application_id == app.id).scalar() or 0
    return {
        "id": app.id,
        "app_code": app.app_code,
        "name": app.name,
        "bundle_id": app.bundle_id,
        "publisher": app.publisher,
        "publisher_verified": app.publisher_verified,
        "description": app.description,
        "category": app.category,
        "platform": app.platform,
        "signature_status": app.signature_status,
        "integrity_status": app.integrity_status,
        "latest_bdf_score": app.latest_bdf_score,
        "collection_mode": app.collection_mode,
        "is_archived": app.is_archived,
        "baseline_version_id": app.baseline_version_id,
        "observed_version_id": app.observed_version_id,
        "baseline_version": base_v.version if base_v else None,
        "observed_version": obs_v.version if obs_v else (versions[0].version if versions else None),
        "latest_sha256": obs_v.sha256 if obs_v else None,
        "scan_count": scan_count,
        "updated_at": app.updated_at.isoformat() if app.updated_at else None,
        "created_at": app.created_at.isoformat() if app.created_at else None,
    }


@router.get("")
def list_applications(
    q: str = Query(""),
    integrity: str = Query(""),
    signature: str = Query(""),
    include_archived: bool = Query(False),
    sort_by: str = Query("updated_at"),
    sort_dir: str = Query("desc"),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Application)
    if not include_archived:
        query = query.filter(Application.is_archived.is_(False))
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Application.name.ilike(like))
            | (Application.app_code.ilike(like))
            | (Application.publisher.ilike(like))
            | (Application.bundle_id.ilike(like))
        )
    if integrity and integrity.upper() != "ALL":
        query = query.filter(Application.integrity_status == integrity.upper())
    if signature and signature.upper() != "ALL":
        query = query.filter(Application.signature_status == signature.upper())

    col = getattr(Application, sort_by, Application.updated_at)
    query = query.order_by(asc(col) if sort_dir.lower() == "asc" else desc(col))
    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_serialize_app(a, db) for a in items],
    }


@router.post("", status_code=201)
def create_application(
    payload: ApplicationCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    count = db.query(func.count(Application.id)).scalar() or 0
    app_code = f"APP-{1050 + count + 1}"
    while db.query(Application).filter(Application.app_code == app_code).first():
        app_code = f"APP-{uuid.uuid4().hex[:4].upper()}"

    mode = payload.collection_mode.upper() if payload.collection_mode.upper() in ("IMPORTED", "LIVE", "DEMO") else "IMPORTED"
    app = Application(
        app_code=app_code,
        name=payload.name.strip(),
        bundle_id=payload.bundle_id,
        publisher=payload.publisher.strip() if payload.publisher else None,
        publisher_verified=bool(payload.publisher_verified and payload.publisher),
        description=payload.description,
        category=payload.category,
        platform=payload.platform,
        signature_status="VERIFICATION UNAVAILABLE",
        integrity_status="UNSCANNED",
        collection_mode=mode,
    )
    db.add(app)
    db.flush()

    if payload.baseline_version:
        bv = SoftwareVersion(
            application_id=app.id,
            version=payload.baseline_version.strip(),
            label="Baseline",
            is_baseline=True,
            publisher=app.publisher,
            signature_status="VERIFICATION UNAVAILABLE",
            collection_mode=mode,
        )
        db.add(bv)
        db.flush()
        app.baseline_version_id = bv.id

    if payload.observed_version and payload.observed_version.strip() != (payload.baseline_version or "").strip():
        ov = SoftwareVersion(
            application_id=app.id,
            version=payload.observed_version.strip(),
            label="Observed",
            is_baseline=False,
            publisher=app.publisher,
            signature_status="VERIFICATION UNAVAILABLE",
            collection_mode=mode,
        )
        db.add(ov)
        db.flush()
        app.observed_version_id = ov.id

    record_audit(
        db, action="APPLICATION.CREATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="application", target_id=app.app_code,
        source_ip=get_client_ip(request), metadata={"name": app.name},
    )
    db.commit()
    return _serialize_app(app, db)


@router.get("/{app_id}")
def get_application(app_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    app = db.query(Application).filter(Application.app_code == app_id).first()
    if not app and app_id.isdigit():
        app = db.query(Application).filter(Application.id == int(app_id)).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    data = _serialize_app(app, db)
    versions = db.query(SoftwareVersion).filter(SoftwareVersion.application_id == app.id).order_by(desc(SoftwareVersion.created_at)).all()
    sessions = db.query(AnalysisSession).filter(AnalysisSession.application_id == app.id).order_by(desc(AnalysisSession.created_at)).all()
    files = db.query(FileRecord).filter(FileRecord.application_id == app.id).order_by(desc(FileRecord.inspected_at)).limit(50).all()
    findings = db.query(Finding).filter(Finding.application_id == app.id).order_by(desc(Finding.created_at)).all()
    evidence = db.query(EvidenceRecord).filter(EvidenceRecord.application_id == app.id).order_by(desc(EvidenceRecord.collected_at)).all()
    reports = db.query(Report).filter(Report.application_id == app.id).order_by(desc(Report.created_at)).all()

    data["versions"] = [
        {
            "id": v.id, "version": v.version, "label": v.label, "is_baseline": v.is_baseline,
            "sha256": v.sha256, "publisher": v.publisher, "signature_subject": v.signature_subject,
            "signature_status": v.signature_status, "file_count": v.file_count,
            "collection_mode": v.collection_mode,
            "released_at": v.released_at.isoformat() if v.released_at else None,
            "created_at": v.created_at.isoformat(),
        }
        for v in versions
    ]
    data["sessions"] = [
        {
            "id": s.id, "session_code": s.session_code, "baseline_label": s.baseline_label,
            "observed_label": s.observed_label, "bdf_score": s.bdf_score,
            "status": s.status, "findings_count": s.findings_count,
            "created_at": s.created_at.isoformat(),
        }
        for s in sessions
    ]
    data["files"] = [
        {
            "id": f.id, "version_id": f.version_id, "filename": f.filename, "rel_path": f.rel_path,
            "size_bytes": f.size_bytes, "sha256": f.sha256, "executable_format": f.executable_format,
            "signature_status": f.signature_status, "category": f.category, "collection_mode": f.collection_mode,
        }
        for f in files
    ]
    data["findings"] = [
        {
            "id": f.id, "finding_code": f.finding_code, "rule_code": f.rule_code, "severity": f.severity,
            "category": f.category, "title": f.title, "description": f.description, "evidence_refs": f.evidence_refs_json,
        }
        for f in findings
    ]
    data["evidence"] = [
        {
            "id": e.id, "evidence_code": e.evidence_code, "category": e.category, "status": e.status,
            "collection_mode": e.collection_mode, "description": e.description, "sha256": e.sha256,
            "collected_at": e.collected_at.isoformat(),
        }
        for e in evidence
    ]
    data["reports"] = [
        {"id": r.id, "report_code": r.report_code, "title": r.title, "report_type": r.report_type, "created_at": r.created_at.isoformat()}
        for r in reports
    ]
    return data


@router.put("/{app_id}")
def update_application(
    app_id: str,
    payload: ApplicationUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    app = db.query(Application).filter(Application.app_code == app_id).first()
    if not app and app_id.isdigit():
        app = db.query(Application).filter(Application.id == int(app_id)).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    for field, val in payload.model_dump(exclude_unset=True).items():
        setattr(app, field, val)

    record_audit(
        db, action="APPLICATION.UPDATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="application", target_id=app.app_code,
        source_ip=get_client_ip(request), metadata=payload.model_dump(exclude_unset=True),
    )
    db.commit()
    return _serialize_app(app, db)


@router.delete("/{app_id}")
def archive_application(
    app_id: str,
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    app = db.query(Application).filter(Application.app_code == app_id).first()
    if not app and app_id.isdigit():
        app = db.query(Application).filter(Application.id == int(app_id)).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    app.is_archived = True
    record_audit(
        db, action="APPLICATION.ARCHIVE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="application", target_id=app.app_code,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return {"message": f"Application {app.app_code} archived safely.", "app_code": app.app_code}


@router.post("/{app_id}/versions", status_code=201)
def create_version(
    app_id: str,
    payload: VersionCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    app = db.query(Application).filter(Application.app_code == app_id).first()
    if not app and app_id.isdigit():
        app = db.query(Application).filter(Application.id == int(app_id)).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    existing = db.query(SoftwareVersion).filter(
        SoftwareVersion.application_id == app.id,
        SoftwareVersion.version == payload.version.strip(),
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Version {payload.version} already exists for this application.")

    ver = SoftwareVersion(
        application_id=app.id,
        version=payload.version.strip(),
        label="Baseline" if payload.is_baseline else payload.label,
        is_baseline=payload.is_baseline,
        publisher=payload.publisher or app.publisher,
        signature_status="VERIFICATION UNAVAILABLE",
        notes=payload.notes,
        collection_mode="IMPORTED",
    )
    db.add(ver)
    db.flush()
    if payload.is_baseline:
        app.baseline_version_id = ver.id
    else:
        app.observed_version_id = ver.id

    record_audit(
        db, action="VERSION.CREATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="software_version", target_id=f"{app.app_code}:{ver.version}",
        source_ip=get_client_ip(request),
    )
    db.commit()
    return {"id": ver.id, "version": ver.version, "label": ver.label, "is_baseline": ver.is_baseline}
