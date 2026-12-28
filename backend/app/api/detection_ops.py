from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.core.deps import get_client_ip, get_current_user, require_roles
from app.database.session import get_db
from app.engines.detection import evaluate_rules_against_records, match_iocs
from app.models.models import (
    Alert,
    Application,
    DetectionRule,
    Finding,
    FingerprintDifference,
    Incident,
    IOCIndicator,
    NetworkIndicator,
    SecurityEvent,
    User,
    YaraRule,
)
from app.schemas.schemas import (
    AlertUpdateRequest,
    IOCCreateRequest,
    RuleCreateRequest,
    RuleUpdateRequest,
    YaraRuleCreateRequest,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/api", tags=["Detection, Findings & Alerts"])


def _find_rule(db: Session, ref: str) -> DetectionRule:
    r = db.query(DetectionRule).filter(DetectionRule.rule_code == ref).first()
    if not r and ref.isdigit():
        r = db.query(DetectionRule).filter(DetectionRule.id == int(ref)).first()
    if not r:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    return r


@router.get("/rules")
def list_rules(
    q: str = Query(""),
    category: str = Query(""),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(DetectionRule)
    if category and category.upper() != "ALL":
        query = query.filter(DetectionRule.category == category.lower())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (DetectionRule.rule_code.ilike(like))
            | (DetectionRule.name.ilike(like))
            | (DetectionRule.description.ilike(like))
        )
    rules = query.order_by(DetectionRule.rule_code).all()
    iocs = db.query(IOCIndicator).order_by(desc(IOCIndicator.created_at)).all()
    yara_rules = db.query(YaraRule).order_by(desc(YaraRule.created_at)).all()

    return {
        "items": [
            {
                "id": r.id,
                "rule_code": r.rule_code,
                "name": r.name,
                "description": r.description,
                "category": r.category,
                "severity": r.severity,
                "conditions_json": r.conditions_json,
                "mitre_technique": r.mitre_technique,
                "mitre_rationale": r.mitre_rationale,
                "enabled": r.enabled,
                "version": r.version,
                "match_count": r.match_count,
                "updated_at": r.updated_at.isoformat(),
            }
            for r in rules
        ],
        "iocs": [
            {
                "id": i.id,
                "ioc_type": i.ioc_type,
                "value": i.value,
                "source": i.source,
                "severity": i.severity,
                "description": i.description,
                "enabled": i.enabled,
            }
            for i in iocs
        ],
        "yara_rules": [
            {
                "id": y.id,
                "name": y.name,
                "description": y.description,
                "rule_text": y.rule_text,
                "severity": y.severity,
                "enabled": y.enabled,
            }
            for y in yara_rules
        ],
    }


@router.post("/rules", status_code=201)
def create_rule(
    payload: RuleCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    code = payload.rule_code.strip().upper()
    if db.query(DetectionRule).filter(DetectionRule.rule_code == code).first():
        raise HTTPException(status_code=409, detail=f"Rule code {code} already exists.")

    rule = DetectionRule(
        rule_code=code,
        name=payload.name.strip(),
        description=payload.description,
        category=payload.category.lower(),
        severity=payload.severity.upper(),
        conditions_json=payload.conditions_json,
        mitre_technique=payload.mitre_technique,
        mitre_rationale=payload.mitre_rationale,
        enabled=payload.enabled,
        version=payload.version,
    )
    db.add(rule)
    record_audit(
        db, action="RULE.CREATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="detection_rule", target_id=code,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return {"id": rule.id, "rule_code": rule.rule_code, "name": rule.name, "enabled": rule.enabled}


@router.put("/rules/{rule_ref}")
def update_rule(
    rule_ref: str,
    payload: RuleUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    rule = _find_rule(db, rule_ref)
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(rule, k, v)
    record_audit(
        db, action="RULE.UPDATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="detection_rule", target_id=rule.rule_code,
        source_ip=get_client_ip(request), metadata=payload.model_dump(exclude_unset=True),
    )
    db.commit()
    return {
        "id": rule.id,
        "rule_code": rule.rule_code,
        "name": rule.name,
        "description": rule.description,
        "category": rule.category,
        "severity": rule.severity,
        "conditions_json": rule.conditions_json,
        "mitre_technique": rule.mitre_technique,
        "enabled": rule.enabled,
        "version": rule.version,
        "updated_at": rule.updated_at.isoformat(),
    }


@router.post("/rules/{rule_ref}/test")
def test_rule(
    rule_ref: str,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    rule = _find_rule(db, rule_ref)
    diffs = [
        {
            "dimension": d.dimension, "change_type": d.change_type, "item_path": d.item_path,
            "description": d.description, "severity": d.severity, "evidence_ref": d.evidence_ref,
        }
        for d in db.query(FingerprintDifference).limit(200).all()
    ]
    events = [
        {
            "event_type": e.event_type, "category": e.category, "application_name": e.application_name,
            "dst_ip": e.dst_ip, "port": e.port, "protocol": e.protocol, "result": e.result,
            "severity": e.severity, "description": e.description, "parsing_status": e.parsing_status,
            "evidence_ref": e.evidence_ref,
        }
        for e in db.query(SecurityEvent).filter(SecurityEvent.parsing_status == "PARSED").limit(200).all()
    ]
    res = evaluate_rules_against_records(
        [{
            "rule_code": rule.rule_code,
            "name": rule.name,
            "category": rule.category,
            "severity": rule.severity,
            "conditions_json": rule.conditions_json or {},
            "mitre_technique": rule.mitre_technique,
            "mitre_rationale": rule.mitre_rationale,
            "enabled": True,
        }],
        diffs,
        events,
    )
    return {
        "rule_code": rule.rule_code,
        "matched": len(res) > 0,
        "match_count": res[0]["matched_count"] if res else 0,
        "details": res[0] if res else None,
    }


@router.post("/iocs", status_code=201)
def create_ioc(
    payload: IOCCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    t = payload.ioc_type.upper()
    val = payload.value.strip()
    if db.query(IOCIndicator).filter(IOCIndicator.ioc_type == t, IOCIndicator.value == val).first():
        raise HTTPException(status_code=409, detail="IOC indicator already exists.")
    ioc = IOCIndicator(
        ioc_type=t, value=val, source=payload.source,
        severity=payload.severity.upper(), description=payload.description,
    )
    db.add(ioc)
    record_audit(
        db, action="IOC.CREATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="ioc", target_id=val,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return {"id": ioc.id, "ioc_type": ioc.ioc_type, "value": ioc.value}


@router.post("/iocs/match")
def run_ioc_match(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    iocs = [
        {"id": i.id, "ioc_type": i.ioc_type, "value": i.value, "source": i.source, "severity": i.severity, "description": i.description, "enabled": i.enabled}
        for i in db.query(IOCIndicator).filter(IOCIndicator.enabled.is_(True)).all()
    ]
    net = db.query(NetworkIndicator).all()
    ips = [n.value for n in net if n.indicator_type == "IP"]
    domains = [n.value for n in net if n.indicator_type == "DOMAIN"]
    hashes = [d.observed_hash for d in db.query(FingerprintDifference).filter(FingerprintDifference.observed_hash.isnot(None)).all()]
    hits = match_iocs(iocs, hashes=hashes, ips=ips, domains=domains)
    return {"hits": hits, "count": len(hits)}


@router.post("/yara-rules", status_code=201)
def create_yara_rule(
    payload: YaraRuleCreateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    if db.query(YaraRule).filter(YaraRule.name == payload.name.strip()).first():
        raise HTTPException(status_code=409, detail="YARA rule with this name already exists.")
    yr = YaraRule(
        name=payload.name.strip(),
        description=payload.description,
        rule_text=payload.rule_text,
        severity=payload.severity.upper(),
        enabled=payload.enabled,
    )
    db.add(yr)
    record_audit(
        db, action="YARA.CREATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="yara_rule", target_id=yr.name,
        source_ip=get_client_ip(request),
    )
    db.commit()
    return {"id": yr.id, "name": yr.name}


@router.get("/findings")
def list_findings(
    severity: str = Query(""),
    category: str = Query(""),
    q: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Finding)
    if severity and severity.upper() != "ALL":
        query = query.filter(Finding.severity == severity.upper())
    if category and category.upper() != "ALL":
        query = query.filter(Finding.category == category.lower())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Finding.finding_code.ilike(like))
            | (Finding.title.ilike(like))
            | (Finding.description.ilike(like))
            | (Finding.rule_code.ilike(like))
        )
    total = query.count()
    rows = query.order_by(desc(Finding.created_at), desc(Finding.id)).offset((page - 1) * page_size).limit(page_size).all()
    app_map = {a.id: a.name for a in db.query(Application).all()}
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": f.id,
                "finding_code": f.finding_code,
                "rule_code": f.rule_code,
                "category": f.category,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "reason": f.reason,
                "recommended_action": f.recommended_action,
                "evidence_refs": f.evidence_refs_json or [],
                "mitre_technique": f.mitre_technique,
                "mitre_rationale": f.mitre_rationale,
                "application_name": app_map.get(f.application_id, "System"),
                "collection_mode": f.collection_mode,
                "created_at": f.created_at.isoformat(),
            }
            for f in rows
        ],
    }


@router.get("/alerts")
def list_alerts(
    severity: str = Query(""),
    status: str = Query(""),
    q: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if severity and severity.upper() != "ALL":
        query = query.filter(Alert.severity == severity.upper())
    if status and status.upper() != "ALL":
        query = query.filter(Alert.status == status.upper())
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Alert.alert_code.ilike(like))
            | (Alert.rule_code.ilike(like))
            | (Alert.title.ilike(like))
            | (Alert.description.ilike(like))
        )

    total = query.count()
    rows = query.order_by(desc(Alert.created_at), desc(Alert.id)).offset((page - 1) * page_size).limit(page_size).all()
    app_map = {a.id: a.app_code for a in db.query(Application).all()}
    inc_map = {i.id: i.incident_code for i in db.query(Incident).all()}

    # Counts per severity for summary chips
    all_alerts = db.query(Alert).all()
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for a in all_alerts:
        sev_counts[a.severity] = sev_counts.get(a.severity, 0) + 1

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "severity_counts": sev_counts,
        "items": [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "rule_code": a.rule_code,
                "category": a.category,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "detection_reason": a.detection_reason,
                "recommended_action": a.recommended_action,
                "evidence_refs": a.evidence_refs_json or [],
                "status": a.status,
                "assigned_to_id": a.assigned_to_id,
                "assigned_analyst_name": a.assigned_analyst_name,
                "analyst_note": a.analyst_note,
                "incident_id": a.incident_id,
                "incident_code": inc_map.get(a.incident_id),
                "app_code": app_map.get(a.application_id, ""),
                "collection_mode": a.collection_mode,
                "created_at": a.created_at.isoformat(),
                "updated_at": a.updated_at.isoformat(),
            }
            for a in rows
        ],
    }


@router.put("/alerts/{alert_ref}")
def update_alert(
    alert_ref: str,
    payload: AlertUpdateRequest,
    request: Request,
    user: User = Depends(require_roles("ADMIN", "ANALYST")),
    db: Session = Depends(get_db),
):
    a = db.query(Alert).filter(Alert.alert_code == alert_ref).first()
    if not a and alert_ref.isdigit():
        a = db.query(Alert).filter(Alert.id == int(alert_ref)).first()
    if not a:
        raise HTTPException(status_code=404, detail="Alert not found.")

    if payload.status:
        allowed_statuses = {"OPEN", "TRIAGED", "INVESTIGATING", "RESOLVED", "DISMISSED"}
        if payload.status.upper() not in allowed_statuses:
            raise HTTPException(status_code=400, detail=f"Invalid alert status. Must be one of {sorted(allowed_statuses)}.")
        a.status = payload.status.upper()

    if payload.assigned_to_id is not None:
        assignee = db.query(User).filter(User.id == payload.assigned_to_id).first()
        if not assignee:
            raise HTTPException(status_code=404, detail="Assigned analyst not found.")
        a.assigned_to_id = assignee.id
        a.assigned_analyst_name = assignee.full_name

    if payload.analyst_note is not None:
        a.analyst_note = payload.analyst_note

    if payload.incident_id is not None:
        inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found.")
        a.incident_id = inc.id

    record_audit(
        db, action="ALERT.UPDATE", actor_id=user.id, actor_email=user.email,
        actor_name=user.full_name, target_entity="alert", target_id=a.alert_code,
        source_ip=get_client_ip(request), metadata={"status": a.status, "assigned": a.assigned_analyst_name},
    )
    db.commit()
    return {"alert_code": a.alert_code, "status": a.status, "assigned_analyst_name": a.assigned_analyst_name, "analyst_note": a.analyst_note}
