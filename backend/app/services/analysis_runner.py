"""Genuine backend analysis pipeline runner.

Executes all 7 stages deterministically against persisted DB records,
persisting real stage statuses and activity log entries so progress survives reloads.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.database.session import SessionLocal
from app.engines.bdf import DEFAULT_BDF_WEIGHTS, compute_bdf_score
from app.engines.detection import evaluate_rules_against_records
from app.engines.inspection import compare_file_sets
from app.models.models import (
    Alert,
    AnalysisSession,
    Application,
    ApplicationSetting,
    DetectionRule,
    EvidenceCustodyRecord,
    EvidenceRecord,
    FileRecord,
    Finding,
    Fingerprint,
    FingerprintDifference,
    ForensicTimelineEvent,
    Report,
    SecurityEvent,
    SoftwareVersion,
)
from app.services.audit import record_audit

STAGE_NAMES = [
    "File inspection",
    "Metadata collection",
    "Integrity comparison",
    "Behaviour comparison",
    "Event correlation",
    "Fingerprint calculation",
    "Report generation",
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _load_bdf_weights(db: Session) -> Dict[str, float]:
    row = db.query(ApplicationSetting).filter(ApplicationSetting.key == "bdf_weights").first()
    if row and isinstance(row.value_json, dict) and len(row.value_json) == 6:
        try:
            return {k: float(v) for k, v in row.value_json.items()}
        except (TypeError, ValueError):
            pass
    return dict(DEFAULT_BDF_WEIGHTS)


def _init_stages() -> List[Dict[str, Any]]:
    return [{"index": i + 1, "name": name, "status": "PENDING", "duration_s": 0.0, "summary": ""} for i, name in enumerate(STAGE_NAMES)]


def _append_log(session: AnalysisSession, tag: str, message: str, level: str = "info") -> None:
    logs = list(session.activity_log_json or [])
    logs.append({"time": _now_iso(), "tag": tag, "message": message, "level": level})
    session.activity_log_json = logs


def run_analysis_pipeline(session_id: int) -> None:
    """Run the 7-stage BDF analysis pipeline inside a fresh DB session."""
    db: Session = SessionLocal()
    try:
        session = db.query(AnalysisSession).filter(AnalysisSession.id == session_id).first()
        if not session or session.status == "CANCELLED":
            return

        app = db.query(Application).filter(Application.id == session.application_id).first()
        if not app:
            session.status = "FAILED"
            session.error_message = "Associated application not found."
            db.commit()
            return

        stages = _init_stages()
        session.status = "RUNNING"
        session.started_at = datetime.now(timezone.utc)
        session.stages_json = stages
        session.activity_log_json = []
        session.progress_pct = 5
        session.current_stage = STAGE_NAMES[0]
        _append_log(session, "START", f"Initiated read-only analysis {session.session_code} for {app.name}")
        db.commit()

        # Helper to mark stage complete
        def start_stage(idx: int) -> float:
            db.refresh(session)
            if session.status == "CANCELLED":
                raise InterruptedError("Analysis cancelled by analyst.")
            st = list(session.stages_json or _init_stages())
            st[idx]["status"] = "RUNNING"
            session.stages_json = st
            session.current_stage = STAGE_NAMES[idx]
            session.progress_pct = max(session.progress_pct, int((idx / 7) * 100) + 5)
            db.commit()
            return time.monotonic()

        def finish_stage(idx: int, t0: float, summary: str) -> None:
            st = list(session.stages_json or _init_stages())
            st[idx]["status"] = "COMPLETE"
            st[idx]["duration_s"] = round(max(0.05, time.monotonic() - t0), 2)
            st[idx]["summary"] = summary
            session.stages_json = st
            session.progress_pct = int(((idx + 1) / 7) * 100)
            db.commit()

        # Stage 1: File inspection
        t0 = start_stage(0)
        base_ver = db.query(SoftwareVersion).filter(SoftwareVersion.id == session.baseline_version_id).first()
        obs_ver = db.query(SoftwareVersion).filter(SoftwareVersion.id == session.observed_version_id).first()
        base_files = db.query(FileRecord).filter(FileRecord.version_id == base_ver.id).all() if base_ver else []
        obs_files = db.query(FileRecord).filter(FileRecord.version_id == obs_ver.id).all() if obs_ver else []
        _append_log(session, "FILE", f"Loaded {len(base_files)} baseline and {len(obs_files)} observed file record(s).")
        finish_stage(0, t0, f"{len(base_files)} baseline / {len(obs_files)} observed")

        # Stage 2: Metadata collection
        t0 = start_stage(1)
        base_dicts = [
            {
                "filename": f.filename,
                "rel_path": f.rel_path,
                "size_bytes": f.size_bytes,
                "sha256": f.sha256,
                "executable_format": f.executable_format,
                "is_executable": f.is_executable,
                "category": f.category,
                "static_indicators": f.static_indicators or [],
                "mime_mismatch": f.mime_mismatch,
            }
            for f in base_files
        ]
        obs_dicts = [
            {
                "filename": f.filename,
                "rel_path": f.rel_path,
                "size_bytes": f.size_bytes,
                "sha256": f.sha256,
                "executable_format": f.executable_format,
                "is_executable": f.is_executable,
                "category": f.category,
                "static_indicators": f.static_indicators or [],
                "mime_mismatch": f.mime_mismatch,
            }
            for f in obs_files
        ]
        _append_log(session, "META", "Collected SHA-256 digests, magic headers, and static indicator metadata.")
        finish_stage(1, t0, f"{len(obs_dicts)} metadata records")

        # Stage 3: Integrity comparison
        t0 = start_stage(2)
        raw_diffs = compare_file_sets(base_dicts, obs_dicts)
        # Clear prior diffs if rerun
        db.query(FingerprintDifference).filter(FingerprintDifference.session_id == session.id).delete()
        evidence_refs: List[str] = []
        created_diff_dicts: List[Dict[str, Any]] = []
        for d in raw_diffs:
            ev_ref = None
            if d["change_type"] != "UNCHANGED":
                ev_code = f"EVD-{uuid.uuid4().hex[:6].upper()}"
                ev_hash = d.get("observed_hash") or d.get("baseline_hash") or hashlib.sha256(d["item_path"].encode()).hexdigest()
                ev = EvidenceRecord(
                    evidence_code=ev_code,
                    source=f"CODEEYE Diff Engine ({session.session_code})",
                    category=d["dimension"].replace("_", " ").title(),
                    evidence_type="File Diff Artifact",
                    collection_mode=session.collection_mode,
                    status="FLAGGED" if d["severity"] in ("HIGH", "CRITICAL") else "MODIFIED",
                    sha256=ev_hash,
                    description=f"{d['change_type']}: {d['item_path']} — {d['description']}",
                    metadata_json=d.get("metadata_json", {}),
                    application_id=app.id,
                    session_id=session.id,
                    analyst_email=session.created_by_name,
                )
                db.add(ev)
                db.flush()
                db.add(EvidenceCustodyRecord(
                    evidence_id=ev.id,
                    action="ANALYSIS_CAPTURE",
                    actor_email=session.created_by_name,
                    collection_method="Automated Read-Only Baseline Comparison",
                    integrity_status="VERIFIED",
                    sha256_snapshot=ev_hash,
                    notes=f"Captured during analysis session {session.session_code}",
                ))
                ev_ref = ev_code
                evidence_refs.append(ev_code)

            row = FingerprintDifference(
                session_id=session.id,
                dimension=d["dimension"],
                change_type=d["change_type"],
                item_path=d["item_path"],
                item_type=d.get("item_type", "File"),
                baseline_value=d.get("baseline_value"),
                observed_value=d.get("observed_value"),
                baseline_hash=d.get("baseline_hash"),
                observed_hash=d.get("observed_hash"),
                description=d["description"],
                severity=d["severity"],
                evidence_ref=ev_ref,
                metadata_json=d.get("metadata_json", {}),
            )
            db.add(row)
            d_copy = dict(d)
            d_copy["evidence_ref"] = ev_ref
            created_diff_dicts.append(d_copy)

        changed = sum(1 for d in created_diff_dicts if d["change_type"] != "UNCHANGED")
        _append_log(session, "DIFF", f"Detected {changed} changed artifact(s) across {len(created_diff_dicts)} total paths.", "warning" if changed else "info")
        finish_stage(2, t0, f"{changed} delta(s)")

        # Stage 4: Behaviour comparison
        t0 = start_stage(3)
        persist_changes = sum(1 for d in created_diff_dicts if d["dimension"] == "persistence" and d["change_type"] != "UNCHANGED")
        if persist_changes:
            _append_log(session, "PERSIST", f"{persist_changes} startup/persistence change(s) detected.", "critical")
        else:
            _append_log(session, "BEHAVIOUR", "No new persistence entries detected in uploaded artifacts.")
        finish_stage(3, t0, f"{persist_changes} persistence delta(s)")

        # Stage 5: Event correlation
        t0 = start_stage(4)
        events = (
            db.query(SecurityEvent)
            .filter(
                (SecurityEvent.application_id == app.id) | (SecurityEvent.application_name.ilike(f"%{app.name}%"))
            )
            .filter(SecurityEvent.parsing_status == "PARSED")
            .all()
        )
        event_dicts = [
            {
                "event_type": e.event_type,
                "category": e.category,
                "application_name": e.application_name,
                "dst_ip": e.dst_ip,
                "port": e.port,
                "protocol": e.protocol,
                "result": e.result,
                "severity": e.severity,
                "description": e.description,
                "parsing_status": e.parsing_status,
                "evidence_ref": e.evidence_ref,
            }
            for e in events
        ]
        event_signals: Dict[str, int] = {}
        for e in event_dicts:
            cat = e["category"]
            if e["severity"] in ("MEDIUM", "HIGH", "CRITICAL") or e["result"] in ("FLAGGED", "DENIED", "FAILED"):
                event_signals[cat] = event_signals.get(cat, 0) + 1

        rules = db.query(DetectionRule).filter(DetectionRule.enabled.is_(True)).all()
        rule_dicts = [
            {
                "rule_code": r.rule_code,
                "name": r.name,
                "category": r.category,
                "severity": r.severity,
                "conditions_json": r.conditions_json or {},
                "mitre_technique": r.mitre_technique,
                "mitre_rationale": r.mitre_rationale,
                "enabled": r.enabled,
            }
            for r in rules
        ]
        rule_matches = evaluate_rules_against_records(rule_dicts, created_diff_dicts, event_dicts)
        _append_log(session, "CORR", f"Correlated {len(events)} event(s); {len(rule_matches)} detection rule(s) matched.")
        finish_stage(4, t0, f"{len(rule_matches)} rule match(es)")

        # Stage 6: Fingerprint calculation
        t0 = start_stage(5)
        weights = _load_bdf_weights(db)
        sig_changed = bool(
            base_ver and obs_ver
            and base_ver.signature_status != obs_ver.signature_status
            and obs_ver.signature_status != "VERIFICATION UNAVAILABLE"
        )
        obs_sig_status = obs_ver.signature_status if obs_ver else "VERIFICATION UNAVAILABLE"
        bdf = compute_bdf_score(
            differences=created_diff_dicts,
            weights=weights,
            signature_changed=sig_changed,
            signature_status=obs_sig_status,
            event_signals=event_signals,
        )
        db.query(Fingerprint).filter(Fingerprint.session_id == session.id).delete()
        fp = Fingerprint(
            session_id=session.id,
            application_id=app.id,
            baseline_ref=session.baseline_label,
            observed_ref=session.observed_label,
            total_score=bdf["total_score"],
            dimension_scores_json=bdf["dimension_scores"],
            dimension_weights_json=bdf["dimension_weights"],
            dimension_contributions_json=bdf["dimension_contributions"],
            dimension_details_json=bdf["dimension_details"],
            added_count=bdf["added_count"],
            removed_count=bdf["removed_count"],
            modified_count=bdf["modified_count"],
            unchanged_count=bdf["unchanged_count"],
            new_indicators_count=bdf["new_indicators_count"],
            evidence_refs_json=evidence_refs,
            calculation_version=bdf["calculation_version"],
        )
        db.add(fp)
        _append_log(session, "BDF", f"Behavioural Drift Score computed: {bdf['total_score']} / 100", "warning" if bdf["total_score"] >= 50 else "info")
        finish_stage(5, t0, f"BDF {bdf['total_score']}/100")

        # Stage 7: Findings, alerts, report generation
        t0 = start_stage(6)
        findings_created = 0
        for m in rule_matches:
            f_code = f"FND-{uuid.uuid4().hex[:6].upper()}"
            finding = Finding(
                finding_code=f_code,
                session_id=session.id,
                application_id=app.id,
                rule_code=m["rule_code"],
                category=m["category"],
                severity=m["severity"],
                title=m["rule_name"],
                description=m["reason"],
                reason=m["reason"],
                recommended_action="Review correlated evidence and compare against approved release baseline.",
                evidence_refs_json=m["evidence_refs"],
                mitre_technique=m.get("mitre_technique"),
                mitre_rationale=m.get("mitre_rationale"),
                collection_mode=session.collection_mode,
            )
            db.add(finding)
            db.flush()

            alert = Alert(
                alert_code=f"ALT-{uuid.uuid4().hex[:6].upper()}",
                finding_id=finding.id,
                application_id=app.id,
                rule_code=m["rule_code"],
                category=m["category"],
                severity=m["severity"],
                title=m["rule_name"],
                description=m["reason"],
                detection_reason=m["reason"],
                recommended_action=finding.recommended_action,
                evidence_refs_json=m["evidence_refs"],
                status="OPEN",
                collection_mode=session.collection_mode,
            )
            db.add(alert)
            rule_row = db.query(DetectionRule).filter(DetectionRule.rule_code == m["rule_code"]).first()
            if rule_row:
                rule_row.match_count = (rule_row.match_count or 0) + 1
            findings_created += 1

        report_code = f"RPT-{uuid.uuid4().hex[:6].upper()}"
        report = Report(
            report_code=report_code,
            report_type="BDF Comparison Report",
            title=f"{app.name} ({session.baseline_label} vs {session.observed_label})",
            available_formats_json=["PDF", "CSV", "JSON"],
            primary_format="PDF",
            application_id=app.id,
            session_id=session.id,
            generated_by=session.created_by_name,
            collection_mode=session.collection_mode,
            summary_text=(
                f"Automated read-only comparison of {app.name} yielded a composite Behavioural Drift "
                f"Fingerprint score of {bdf['total_score']}/100 ({bdf['added_count']} added, "
                f"{bdf['removed_count']} removed, {bdf['modified_count']} modified, "
                f"{bdf['unchanged_count']} unchanged) and {findings_created} correlated finding(s)."
            ),
            evidence_refs_json=evidence_refs,
            payload_json={"bdf_score": bdf["total_score"], "session_code": session.session_code},
        )
        db.add(report)

        # Update application summary
        app.latest_bdf_score = bdf["total_score"]
        if bdf["total_score"] >= 75:
            app.integrity_status = "CRITICAL"
        elif bdf["total_score"] >= 35:
            app.integrity_status = "DRIFT"
        else:
            app.integrity_status = "VERIFIED"

        session.bdf_score = bdf["total_score"]
        session.findings_count = findings_created
        session.status = "COMPLETED"
        session.completed_at = datetime.now(timezone.utc)
        session.progress_pct = 100
        session.current_stage = "Completed"

        db.add(ForensicTimelineEvent(
            timestamp=datetime.now(timezone.utc),
            category="analysis",
            source_ref=session.session_code,
            title=f"Completed BDF analysis on {app.name} ({bdf['total_score']}/100)",
            description=f"{findings_created} finding(s) generated across {changed} artifact delta(s).",
            severity="WARNING" if bdf["total_score"] >= 50 else "INFO",
            actor=session.created_by_name,
            application_id=app.id,
            session_id=session.id,
            collection_mode=session.collection_mode,
        ))

        record_audit(
            db,
            action="ANALYSIS.COMPLETE",
            actor_email=session.created_by_name,
            actor_name=session.created_by_name,
            target_entity="analysis_session",
            target_id=session.session_code,
            result="SUCCESS",
            metadata={"bdf_score": bdf["total_score"], "findings": findings_created},
        )
        _append_log(session, "REPORT", f"Generated forensic report record {report_code}.", "info")
        finish_stage(6, t0, f"Report {report_code}")
    except InterruptedError:
        db.rollback()
    except Exception as exc:
        db.rollback()
        s = db.query(AnalysisSession).filter(AnalysisSession.id == session_id).first()
        if s:
            s.status = "FAILED"
            s.error_message = str(exc)
            s.completed_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()
