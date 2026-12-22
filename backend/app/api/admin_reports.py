from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import desc
from sqlalchemy.orm import Session, joinedload

from app.core.deps import get_client_ip, get_current_user, require_roles
from app.core.security import hash_password, validate_password_strength
from app.database.session import get_db
from app.engines.bdf import DEFAULT_BDF_WEIGHTS, validate_weights
from app.models.models import (
    AnalysisSession,
    Application,
    ApplicationSetting,
    AuditLog,
    EvidenceRecord,
    Finding,
    Fingerprint,
    FingerprintDifference,
    Incident,
    Report,
    Role,
    SecurityEvent,
    User,
)
from app.schemas.schemas import (
    ReportCreateRequest,
    SettingsUpdateRequest,
    UserCreateRequest,
    UserUpdateRequest,
)
from app.services.audit import record_audit
from app.services.reports import (
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
    save_report_file,
)

router = APIRouter(prefix="/api", tags=["Reports, Users, Audit & Settings"])


def _build_report_payload(report: Report, db: Session) -> dict:
    app = db.query(Application).filter(Application.id == report.application_id).first() if report.application_id else None
    session = db.query(AnalysisSession).filter(AnalysisSession.id == report.session_id).first() if report.session_id else None
    fp = db.query(Fingerprint).filter(Fingerprint.session_id == session.id).first() if session else None

    findings_q = db.query(Finding)
    if session:
        findings_q = findings_q.filter(Finding.session_id == session.id)
    elif app:
        findings_q = findings_q.filter(Finding.application_id == app.id)
    findings = findings_q.order_by(desc(Finding.id)).limit(50).all()

    diffs = (
        db.query(FingerprintDifference).filter(FingerprintDifference.session_id == session.id).all()
        if session
        else []
    )

    return {
        "report_code": report.report_code,
        "report_type": report.report_type,
        "title": report.title,
        "generated_at": report.created_at.isoformat(),
        "generated_by": report.generated_by,
        "collection_mode": report.collection_mode,
        "application": f"{app.name} ({app.app_code})" if app else "Workspace-Wide",
        "session_code": session.session_code if session else (report.payload_json or {}).get("session_code", "N/A"),
        "summary_text": report.summary_text,
        "evidence_refs": report.evidence_refs_json or [],
        "bdf": {
            "total_score": fp.total_score,
            "dimension_scores": fp.dimension_scores_json,
            "dimension_weights": fp.dimension_weights_json,
            "dimension_contributions": fp.dimension_contributions_json,
            "calculation_version": fp.calculation_version,
        } if fp else None,
        "findings": [
            {
                "finding_code": f.finding_code,
                "rule_code": f.rule_code,
                "category": f.category,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "evidence_refs": f.evidence_refs_json or [],
                "mitre_technique": f.mitre_technique,
            }
            for f in findings
        ],
        "differences": [
            {
                "dimension": d.dimension,
                "change_type": d.change_type,
                "item_path": d.item_path,
                "severity": d.severity,
                "baseline_hash": d.baseline_hash,
                "observed_hash": d.observed_hash,
                "description": d.description,
            }
            for d in diffs
        ],
        "limitations": (
            "BDF is a structural and behavioural drift indicator — NOT malware probability or proof of malicious activity."
        ),
    }


@router.get("/reports")
def list_reports(
    q: str = Query(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Report)
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Report.report_code.ilike(like))
            | (Report.title.ilike(like))
            | (Report.report_type.ilike(like))
        )
    rows = query.order_by(desc(Report.created_at), desc(Report.id)).all()
    return {
        "items": [
            {
                "id": r.id,
                "report_code": r.report_code,
                "report_type": r.report_type,
                "title": r.title,
                "available_formats": r.available_formats_json or ["PDF", "CSV", "JSON"],
                "primary_format": r.primary_format,
                "application_id": r.application_id,
                "session_id": r.session_id,
                "incident_id": r.incident_id,
                "generated_by": r.generated_by,
                "collection_mode": r.collection_mode,
                "summary_text": r.summary_text,
                "evidence_refs": r.evidence_refs_json or [],
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/reports", status_code=201)
def create_report(
    payload: ReportCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    code = f"RPT-{uuid.uuid4().hex[:5].upper()}"
    app_id = payload.application_id
    summary = f"Generated {payload.report_type} from persisted CODEEYE database records."
    ev_refs = []
    mode = "IMPORTED"

    if payload.session_id:
        s = db.query(AnalysisSession).filter(AnalysisSession.id == payload.session_id).first()
        if s:
            app_id = s.application_id
            mode = s.collection_mode
            app = db.query(Application).filter(Application.id == s.application_id).first()
            title = payload.title or f"{app.name if app else 'Application'} ({s.baseline_label} vs {s.observed_label})"
            summary = f"Session {s.session_code} Behavioural Drift Score: {s.bdf_score}/100 with {s.findings_count} finding(s)."
            fp = db.query(Fingerprint).filter(Fingerprint.session_id == s.id).first()
            if fp:
                ev_refs = fp.evidence_refs_json or []
        else:
            title = payload.title or payload.report_type
    elif payload.incident_id:
        inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        title = payload.title or (f"{inc.incident_code}: {inc.title}" if inc else payload.report_type)
        if inc:
            app_id = inc.application_id
            ev_refs = inc.evidence_refs_json or []
            mode = inc.collection_mode
            summary = f"Incident {inc.incident_code} ({inc.status}, {inc.severity}): {inc.description}"
    else:
        title = payload.title or f"{payload.report_type} · {datetime.now(timezone.utc).strftime('%Y-%m-%d')}"
        if payload.report_type == "Evidence Integrity Report":
            evs = db.query(EvidenceRecord).order_by(desc(EvidenceRecord.collected_at)).limit(10).all()
            ev_refs = [e.evidence_code for e in evs]
            summary = f"Evidence chain-of-custody ledger covering {len(evs)} recent artifact(s)."
        elif payload.report_type == "Security Event Report":
            cnt = db.query(SecurityEvent).count()
            summary = f"SIEM security event summary covering {cnt} persisted log record(s)."

    rpt = Report(
        report_code=code,
        report_type=payload.report_type,
        title=title,
        available_formats_json=["PDF", "CSV", "JSON"],
        primary_format=payload.primary_format.upper(),
        application_id=app_id,
        session_id=payload.session_id,
        incident_id=payload.incident_id,
        generated_by=user.full_name,
        collection_mode=mode,
        summary_text=summary,
        evidence_refs_json=ev_refs,
    )
    db.add(rpt)
    record_audit(
        db, action="REPORT.GENERATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="report", target_id=code,
        source_ip=get_client_ip(request), metadata={"type": payload.report_type},
    )
    db.commit()
    return {
        "id": rpt.id, "report_code": rpt.report_code, "report_type": rpt.report_type,
        "title": rpt.title, "summary_text": rpt.summary_text, "evidence_refs": rpt.evidence_refs_json,
        "available_formats": rpt.available_formats_json, "created_at": rpt.created_at.isoformat(),
    }


@router.get("/reports/{report_ref}/download")
def download_report(
    report_ref: str,
    format: str = Query("PDF"),
    request: Request = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rpt = db.query(Report).filter(Report.report_code == report_ref).first()
    if not rpt and report_ref.isdigit():
        rpt = db.query(Report).filter(Report.id == int(report_ref)).first()
    if not rpt:
        raise HTTPException(status_code=404, detail="Report not found.")

    fmt = format.strip().upper()
    if fmt not in ("PDF", "CSV", "JSON"):
        raise HTTPException(status_code=400, detail="Unsupported format. Choose PDF, CSV, or JSON.")

    data = _build_report_payload(rpt, db)
    if fmt == "PDF":
        content = generate_pdf_report(data)
        media_type = "application/pdf"
    elif fmt == "CSV":
        content = generate_csv_report(data)
        media_type = "text/csv; charset=utf-8"
    else:
        content = generate_json_report(data)
        media_type = "application/json"

    path = save_report_file(rpt.report_code, fmt, content)
    rpt.file_path = str(path)
    rpt.file_size_bytes = len(content)

    record_audit(
        db, action="REPORT.DOWNLOAD", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="report", target_id=f"{rpt.report_code}.{fmt.lower()}",
        source_ip=get_client_ip(request) if request else "127.0.0.1",
    )
    db.commit()

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{rpt.report_code}.{fmt.lower()}"'},
    )


# --- User Management (ADMIN ONLY for writes; analysts/viewers can list basic assignees) ---

@router.get("/users")
def list_users(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(User).options(joinedload(User.role_rel)).order_by(User.id).all()
    if user.role.upper() != "ADMIN":
        return {
            "items": [
                {"id": u.id, "full_name": u.full_name, "initials": u.initials, "role": u.role, "is_active": u.is_active}
                for u in rows if u.is_active
            ]
        }
    return {
        "items": [
            {
                "id": u.id,
                "email": u.email,
                "full_name": u.full_name,
                "initials": u.initials,
                "title": u.title,
                "role": u.role,
                "permissions": u.role_rel.permissions_json if u.role_rel else [],
                "is_active": u.is_active,
                "must_change_password": u.must_change_password,
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
                "created_at": u.created_at.isoformat(),
            }
            for u in rows
        ]
    }


@router.post("/users", status_code=201)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    email = payload.email.strip().lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="A user with this email already exists.")
    err = validate_password_strength(payload.password)
    if err:
        raise HTTPException(status_code=400, detail=err)

    role = db.query(Role).filter(Role.name == payload.role.upper()).first()
    if not role:
        raise HTTPException(status_code=400, detail="Invalid role. Choose ADMIN, ANALYST, or VIEWER.")

    parts = [p[0].upper() for p in payload.full_name.strip().split() if p]
    initials = "".join(parts[:2]) or "CE"

    new_u = User(
        email=email,
        full_name=payload.full_name.strip(),
        initials=initials,
        title=payload.title,
        password_hash=hash_password(payload.password),
        role_id=role.id,
        is_active=payload.is_active,
    )
    db.add(new_u)
    db.flush()
    record_audit(
        db, action="USER.CREATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="user", target_id=email,
        source_ip=get_client_ip(request), metadata={"role": role.name},
    )
    db.commit()
    return {"id": new_u.id, "email": new_u.email, "full_name": new_u.full_name, "role": role.name, "is_active": new_u.is_active}


@router.put("/users/{target_id}")
def update_user(
    target_id: int,
    payload: UserUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    target = db.query(User).options(joinedload(User.role_rel)).filter(User.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    if payload.full_name is not None:
        target.full_name = payload.full_name.strip()
    if payload.title is not None:
        target.title = payload.title
    if payload.is_active is not None:
        if target.id == user.id and not payload.is_active:
            raise HTTPException(status_code=400, detail="Administrators cannot disable their own active account.")
        target.is_active = payload.is_active
    if payload.role is not None:
        role = db.query(Role).filter(Role.name == payload.role.upper()).first()
        if not role:
            raise HTTPException(status_code=400, detail="Invalid role.")
        target.role_id = role.id
    if payload.reset_password:
        err = validate_password_strength(payload.reset_password)
        if err:
            raise HTTPException(status_code=400, detail=err)
        target.password_hash = hash_password(payload.reset_password)
        target.must_change_password = True
    if payload.onboarding_completed is not None:
        target.onboarding_completed = payload.onboarding_completed

    record_audit(
        db, action="USER.UPDATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="user", target_id=target.email,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return {"id": target.id, "email": target.email, "role": target.role, "is_active": target.is_active}


# --- Append-only Audit Logs ---

@router.get("/audit-logs")
def list_audit_logs(
    q: str = Query(""),
    result: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    query = db.query(AuditLog)
    if result and result.upper() != "ALL":
        query = query.filter(AuditLog.result == result.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (AuditLog.audit_code.ilike(like))
            | (AuditLog.actor_name.ilike(like))
            | (AuditLog.action.ilike(like))
            | (AuditLog.target_id.ilike(like))
        )
    total = query.count()
    rows = query.order_by(desc(AuditLog.created_at), desc(AuditLog.id)).offset((page - 1) * page_size).limit(page_size).all()
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": a.id,
                "audit_code": a.audit_code,
                "timestamp": a.created_at.isoformat(),
                "actor_email": a.actor_email,
                "actor_name": a.actor_name,
                "action": a.action,
                "target_entity": a.target_entity,
                "target_id": a.target_id,
                "source_ip": a.source_ip,
                "result": a.result,
                "metadata": a.metadata_json or {},
            }
            for a in rows
        ],
    }


# --- Platform Settings ---

@router.get("/settings")
def get_settings(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    cfg_row = db.query(ApplicationSetting).filter(ApplicationSetting.key == "platform_config").first()
    w_row = db.query(ApplicationSetting).filter(ApplicationSetting.key == "bdf_weights").first()
    cfg = dict(cfg_row.value_json) if cfg_row else {}
    weights = dict(w_row.value_json) if w_row else dict(DEFAULT_BDF_WEIGHTS)
    return {**cfg, "bdf_weights": weights}


@router.put("/settings")
def update_settings(
    payload: SettingsUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    cfg_row = db.query(ApplicationSetting).filter(ApplicationSetting.key == "platform_config").first()
    if not cfg_row:
        cfg_row = ApplicationSetting(key="platform_config", value_json={}, updated_by=user.email)
        db.add(cfg_row)

    cfg = dict(cfg_row.value_json or {})
    updates = payload.model_dump(exclude_unset=True)
    bdf_weights = updates.pop("bdf_weights", None)

    if bdf_weights is not None:
        ok, msg = validate_weights(bdf_weights)
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        w_row = db.query(ApplicationSetting).filter(ApplicationSetting.key == "bdf_weights").first()
        if not w_row:
            w_row = ApplicationSetting(key="bdf_weights", value_json=bdf_weights, updated_by=user.email)
            db.add(w_row)
        else:
            w_row.value_json = bdf_weights
            w_row.updated_by = user.email

    cfg.update(updates)
    cfg_row.value_json = cfg
    cfg_row.updated_by = user.email

    record_audit(
        db, action="SETTINGS.UPDATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="settings", target_id="platform_config",
        source_ip=get_client_ip(request),
    )
    db.commit()
    return get_settings(user=user, db=db)
