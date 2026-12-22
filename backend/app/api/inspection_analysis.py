from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Request, UploadFile
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.deps import get_client_ip, get_current_user, require_roles
from app.database.session import get_db
from app.engines.detection import scan_bytes_with_yara_rules
from app.engines.inspection import inspect_uploaded_bytes
from app.models.models import (
    AnalysisSession,
    Application,
    EvidenceCustodyRecord,
    EvidenceRecord,
    FileRecord,
    Finding,
    Fingerprint,
    FingerprintDifference,
    Report,
    SoftwareVersion,
    User,
    YaraRule,
)
from app.schemas.schemas import AnalysisCreateRequest
from app.services.analysis_runner import run_analysis_pipeline
from app.services.audit import record_audit
from app.services.local_inspect import inspect_local_snapshot

router = APIRouter(prefix="/api", tags=["Inspection & Analysis"])


@router.post("/inspection/upload")
async def upload_and_inspect(
    request: Request,
    files: List[UploadFile] = File(...),
    application_id: Optional[int] = Form(None),
    version_id: Optional[int] = Form(None),
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    if not files:
        raise HTTPException(status_code=400, detail="No files provided.")

    yara_rules = [
        {"name": r.name, "rule_text": r.rule_text, "severity": r.severity, "enabled": r.enabled}
        for r in db.query(YaraRule).filter(YaraRule.enabled.is_(True)).all()
    ]

    results = []
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    for up in files:
        data = await up.read()
        if len(data) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File '{up.filename}' exceeds max upload size ({settings.MAX_UPLOAD_SIZE_MB} MB).",
            )
        try:
            meta = inspect_uploaded_bytes(
                filename=up.filename or "artifact.bin",
                rel_path=up.filename,
                data=data,
                save_to_disk=True,
                inspection_source="upload",
                collection_mode="IMPORTED",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        yara_res = scan_bytes_with_yara_rules(data, yara_rules)

        fr = FileRecord(
            application_id=application_id,
            version_id=version_id,
            filename=meta["filename"],
            rel_path=meta["rel_path"],
            extension=meta["extension"],
            size_bytes=meta["size_bytes"],
            mime_type=meta["mime_type"],
            mime_mismatch=meta["mime_mismatch"],
            sha256=meta["sha256"],
            header_signature=meta["header_signature"],
            executable_format=meta["executable_format"],
            is_executable=meta["is_executable"],
            signature_status=meta["signature_status"],
            category=meta["category"],
            static_indicators=meta["static_indicators"],
            stored_path=meta["stored_path"],
            inspection_source="upload",
            collection_mode="IMPORTED",
        )
        db.add(fr)
        db.flush()

        if version_id:
            ver = db.query(SoftwareVersion).filter(SoftwareVersion.id == version_id).first()
            if ver:
                ver.file_count = (ver.file_count or 0) + 1
                ver.sha256 = meta["sha256"]

        ev_code = f"EVD-{uuid.uuid4().hex[:6].upper()}"
        ev = EvidenceRecord(
            evidence_code=ev_code,
            source="Manual File Upload (Read-Only)",
            category=meta["category"].replace("_", " ").title(),
            evidence_type="Uploaded Artifact",
            collection_mode="IMPORTED",
            status="FLAGGED" if meta["static_indicators"] or meta["mime_mismatch"] else "COLLECTED",
            sha256=meta["sha256"],
            description=f"Static read-only inspection of {meta['filename']} ({meta['executable_format']})",
            metadata_json={"size_bytes": meta["size_bytes"], "mime_mismatch": meta["mime_mismatch"], "yara": yara_res},
            application_id=application_id,
            stored_path=meta["stored_path"],
            analyst_email=user.email,
        )
        db.add(ev)
        db.flush()
        db.add(EvidenceCustodyRecord(
            evidence_id=ev.id,
            action="UPLOAD_INGESTION",
            actor_id=user.id,
            actor_email=user.email,
            collection_method="Read-Only Static Upload (No Execution)",
            integrity_status="VERIFIED",
            sha256_snapshot=meta["sha256"],
            notes=f"File {meta['filename']} saved read-only.",
        ))

        record_audit(
            db, action="INSPECTION.UPLOAD", actor_id=user.id, actor_email=user.email,
            actor_name=user.full_name, target_entity="file_record", target_id=ev_code,
            source_ip=get_client_ip(request), metadata={"filename": meta["filename"], "sha256": meta["sha256"]},
        )
        results.append({
            "id": fr.id,
            "evidence_code": ev_code,
            "filename": meta["filename"],
            "rel_path": meta["rel_path"],
            "extension": meta["extension"],
            "size_bytes": meta["size_bytes"],
            "mime_type": meta["mime_type"],
            "mime_mismatch": meta["mime_mismatch"],
            "sha256": meta["sha256"],
            "header_signature": meta["header_signature"],
            "executable_format": meta["executable_format"],
            "is_executable": meta["is_executable"],
            "signature_status": meta["signature_status"],
            "category": meta["category"],
            "static_indicators": meta["static_indicators"],
            "yara_scan": yara_res,
            "collection_mode": "IMPORTED",
            "inspected_at": meta["inspected_at"].isoformat(),
        })

    db.commit()
    return {"count": len(results), "items": results}


@router.get("/inspection/files")
def list_inspected_files(
    limit: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(FileRecord).order_by(desc(FileRecord.inspected_at)).limit(limit).all()
    return {
        "items": [
            {
                "id": f.id, "filename": f.filename, "rel_path": f.rel_path, "size_bytes": f.size_bytes,
                "sha256": f.sha256, "mime_type": f.mime_type, "mime_mismatch": f.mime_mismatch,
                "executable_format": f.executable_format, "signature_status": f.signature_status,
                "category": f.category, "static_indicators": f.static_indicators or [],
                "collection_mode": f.collection_mode, "inspected_at": f.inspected_at.isoformat(),
            }
            for f in rows
        ]
    }


@router.post("/inspection/local-snapshot")
def local_snapshot(
    request: Request,
    include_processes: bool = True,
    include_startup: bool = True,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    snap = inspect_local_snapshot(include_processes=include_processes, include_startup=include_startup)
    record_audit(
        db, action="INSPECTION.LOCAL_SNAPSHOT", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="host", target_id=snap["platform"],
        source_ip=get_client_ip(request), metadata={"processes": len(snap.get("processes", [])), "startup": len(snap.get("startup_entries", []))},
    )
    db.commit()
    return snap


@router.post("/analysis", status_code=202)
def start_analysis(
    payload: AnalysisCreateRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    app = db.query(Application).filter(Application.id == payload.application_id).first()
    if not app:
        raise HTTPException(status_code=404, detail="Application not found.")

    base_id = payload.baseline_version_id or app.baseline_version_id
    obs_id = payload.observed_version_id or app.observed_version_id
    base_v = db.query(SoftwareVersion).filter(SoftwareVersion.id == base_id).first() if base_id else None
    obs_v = db.query(SoftwareVersion).filter(SoftwareVersion.id == obs_id).first() if obs_id else None

    code = f"BDF-2026-{uuid.uuid4().hex[:3].upper()}"
    while db.query(AnalysisSession).filter(AnalysisSession.session_code == code).first():
        code = f"BDF-2026-{uuid.uuid4().hex[:4].upper()}"

    session = AnalysisSession(
        session_code=code,
        application_id=app.id,
        baseline_version_id=base_v.id if base_v else None,
        observed_version_id=obs_v.id if obs_v else None,
        baseline_label=base_v.version if base_v else "Empty",
        observed_label=obs_v.version if obs_v else "Current",
        status="QUEUED",
        progress_pct=0,
        current_stage="Queued",
        selected_dimensions_json=payload.selected_dimensions,
        collection_mode=app.collection_mode,
        created_by_id=user.id,
        created_by_name=user.full_name,
    )
    db.add(session)
    db.flush()

    record_audit(
        db, action="ANALYSIS.START", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="analysis_session", target_id=session.session_code,
        source_ip=get_client_ip(request), metadata={"application": app.app_code},
    )
    db.commit()

    background_tasks.add_task(run_analysis_pipeline, session.id)

    return {
        "id": session.id,
        "session_code": session.session_code,
        "status": session.status,
        "application_id": app.id,
        "baseline_label": session.baseline_label,
        "observed_label": session.observed_label,
    }


def _find_session(db: Session, session_ref: str) -> AnalysisSession:
    s = db.query(AnalysisSession).filter(AnalysisSession.session_code == session_ref).first()
    if not s and session_ref.isdigit():
        s = db.query(AnalysisSession).filter(AnalysisSession.id == int(session_ref)).first()
    if not s:
        raise HTTPException(status_code=404, detail="Analysis session not found.")
    return s


@router.get("/analysis")
def list_analysis_sessions(
    q: str = Query(""),
    status: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(AnalysisSession)
    if status and status.upper() != "ALL":
        query = query.filter(AnalysisSession.status == status.upper())
    if q:
        like = f"%{q}%"
        app_ids = [a.id for a in db.query(Application.id).filter(Application.name.ilike(like)).all()]
        query = query.filter(
            (AnalysisSession.session_code.ilike(like))
            | (AnalysisSession.application_id.in_(app_ids or [-1]))
        )
    total = query.count()
    rows = query.order_by(desc(AnalysisSession.created_at), desc(AnalysisSession.id)).offset((page - 1) * page_size).limit(page_size).all()
    items = []
    for s in rows:
        app = db.query(Application).filter(Application.id == s.application_id).first()
        items.append({
            "id": s.id,
            "session_code": s.session_code,
            "application_id": s.application_id,
            "application_name": app.name if app else "Unknown",
            "app_code": app.app_code if app else "",
            "baseline_label": s.baseline_label,
            "observed_label": s.observed_label,
            "status": s.status,
            "progress_pct": s.progress_pct,
            "bdf_score": s.bdf_score,
            "findings_count": s.findings_count,
            "created_by_name": s.created_by_name,
            "collection_mode": s.collection_mode,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            "created_at": s.created_at.isoformat(),
        })
    return {"total": total, "page": page, "page_size": page_size, "items": items}


@router.get("/analysis/{session_ref}")
def get_analysis_session(session_ref: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _find_session(db, session_ref)
    app = db.query(Application).filter(Application.id == s.application_id).first()
    return {
        "id": s.id,
        "session_code": s.session_code,
        "application_id": s.application_id,
        "application_name": app.name if app else "Unknown",
        "app_code": app.app_code if app else "",
        "baseline_label": s.baseline_label,
        "observed_label": s.observed_label,
        "status": s.status,
        "progress_pct": s.progress_pct,
        "current_stage": s.current_stage,
        "stages": s.stages_json or [],
        "activity_log": s.activity_log_json or [],
        "bdf_score": s.bdf_score,
        "findings_count": s.findings_count,
        "collection_mode": s.collection_mode,
        "error_message": s.error_message,
        "created_by_name": s.created_by_name,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "created_at": s.created_at.isoformat(),
    }


@router.get("/analysis/{session_ref}/progress")
def get_analysis_progress(session_ref: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _find_session(db, session_ref)
    return {
        "session_code": s.session_code,
        "status": s.status,
        "progress_pct": s.progress_pct,
        "current_stage": s.current_stage,
        "stages": s.stages_json or [],
        "activity_log": s.activity_log_json or [],
        "bdf_score": s.bdf_score,
        "error_message": s.error_message,
    }


@router.post("/analysis/{session_ref}/cancel")
def cancel_analysis(
    session_ref: str,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    s = _find_session(db, session_ref)
    if s.status in ("QUEUED", "RUNNING"):
        s.status = "CANCELLED"
        s.completed_at = datetime.now(timezone.utc)
        db.commit()
    return {"session_code": s.session_code, "status": s.status}


@router.get("/analysis/{session_ref}/bdf")
def get_analysis_bdf(session_ref: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _find_session(db, session_ref)
    app = db.query(Application).filter(Application.id == s.application_id).first()
    fp = db.query(Fingerprint).filter(Fingerprint.session_id == s.id).first()
    if not fp:
        raise HTTPException(status_code=404, detail="BDF fingerprint not yet computed for this session.")

    diffs = db.query(FingerprintDifference).filter(FingerprintDifference.session_id == s.id).all()
    evidence_by_dim = {}
    for d in diffs:
        if d.change_type == "UNCHANGED":
            continue
        evidence_by_dim.setdefault(d.dimension, []).append({
            "evidence_ref": d.evidence_ref or "N/A",
            "change_type": d.change_type,
            "severity": d.severity,
            "item_path": d.item_path,
            "description": d.description,
            "baseline_value": d.baseline_value,
            "observed_value": d.observed_value,
        })

    return {
        "session_code": s.session_code,
        "application_name": app.name if app else "Unknown",
        "app_code": app.app_code if app else "",
        "baseline_ref": fp.baseline_ref,
        "observed_ref": fp.observed_ref,
        "total_score": fp.total_score,
        "dimension_scores": fp.dimension_scores_json,
        "dimension_weights": fp.dimension_weights_json,
        "dimension_contributions": fp.dimension_contributions_json,
        "dimension_details": fp.dimension_details_json,
        "counts": {
            "added": fp.added_count,
            "removed": fp.removed_count,
            "modified": fp.modified_count,
            "unchanged": fp.unchanged_count,
            "new_indicators": fp.new_indicators_count,
        },
        "evidence_by_dimension": evidence_by_dim,
        "evidence_refs": fp.evidence_refs_json,
        "calculation_version": fp.calculation_version,
        "calculated_at": fp.calculated_at.isoformat(),
        "collection_mode": s.collection_mode,
        "disclaimer": "BDF is a weighted structural and behavioural drift indicator — NOT malware probability, virus percentage, or proof of malicious activity.",
    }


@router.get("/analysis/{session_ref}/comparison")
def get_analysis_comparison(
    session_ref: str,
    dimension: str = Query(""),
    change_type: str = Query(""),
    q: str = Query(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    s = _find_session(db, session_ref)
    app = db.query(Application).filter(Application.id == s.application_id).first()
    fp = db.query(Fingerprint).filter(Fingerprint.session_id == s.id).first()
    query = db.query(FingerprintDifference).filter(FingerprintDifference.session_id == s.id)
    if dimension and dimension.upper() != "ALL":
        query = query.filter(FingerprintDifference.dimension == dimension.lower())
    if change_type and change_type.upper() != "ALL":
        query = query.filter(FingerprintDifference.change_type == change_type.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (FingerprintDifference.item_path.ilike(like))
            | (FingerprintDifference.description.ilike(like))
            | (FingerprintDifference.evidence_ref.ilike(like))
        )
    rows = query.all()
    return {
        "session_code": s.session_code,
        "application_name": app.name if app else "Unknown",
        "baseline_label": s.baseline_label,
        "observed_label": s.observed_label,
        "collection_mode": s.collection_mode,
        "counts": {
            "added": fp.added_count if fp else sum(1 for r in rows if r.change_type == "ADDED"),
            "removed": fp.removed_count if fp else sum(1 for r in rows if r.change_type == "REMOVED"),
            "modified": fp.modified_count if fp else sum(1 for r in rows if r.change_type == "MODIFIED"),
            "unchanged": fp.unchanged_count if fp else sum(1 for r in rows if r.change_type == "UNCHANGED"),
        },
        "items": [
            {
                "id": r.id, "dimension": r.dimension, "change_type": r.change_type,
                "item_path": r.item_path, "item_type": r.item_type,
                "baseline_value": r.baseline_value, "observed_value": r.observed_value,
                "baseline_hash": r.baseline_hash, "observed_hash": r.observed_hash,
                "description": r.description, "severity": r.severity,
                "evidence_ref": r.evidence_ref, "metadata": r.metadata_json or {},
            }
            for r in rows
        ],
    }


@router.get("/analysis/{session_ref}/report")
def get_analysis_report(session_ref: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = _find_session(db, session_ref)
    app = db.query(Application).filter(Application.id == s.application_id).first()
    fp = db.query(Fingerprint).filter(Fingerprint.session_id == s.id).first()
    findings = db.query(Finding).filter(Finding.session_id == s.id).order_by(desc(Finding.id)).all()
    report = db.query(Report).filter(Report.session_id == s.id).order_by(desc(Report.id)).first()

    return {
        "session_code": s.session_code,
        "application_name": app.name if app else "Unknown",
        "app_code": app.app_code if app else "",
        "baseline_label": s.baseline_label,
        "observed_label": s.observed_label,
        "status": s.status,
        "bdf_score": s.bdf_score,
        "collection_mode": s.collection_mode,
        "report_code": report.report_code if report else None,
        "report_id": report.id if report else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "created_by_name": s.created_by_name,
        "bdf": {
            "total_score": fp.total_score,
            "dimension_scores": fp.dimension_scores_json,
            "dimension_weights": fp.dimension_weights_json,
            "dimension_contributions": fp.dimension_contributions_json,
            "added_count": fp.added_count,
            "removed_count": fp.removed_count,
            "modified_count": fp.modified_count,
            "unchanged_count": fp.unchanged_count,
        } if fp else None,
        "findings": [
            {
                "id": f.id, "finding_code": f.finding_code, "rule_code": f.rule_code,
                "category": f.category, "severity": f.severity, "title": f.title,
                "description": f.description, "reason": f.reason,
                "recommended_action": f.recommended_action,
                "evidence_refs": f.evidence_refs_json or [],
                "mitre_technique": f.mitre_technique,
                "mitre_rationale": f.mitre_rationale,
            }
            for f in findings
        ],
        "disclaimer": "BDF is a structural and behavioural drift index — NOT malware probability or proof of malicious activity.",
    }


@router.get("/history")
def scan_history(
    q: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_analysis_sessions(q=q, status="ALL", page=page, page_size=page_size, user=user, db=db)
