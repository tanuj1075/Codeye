from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    permissions_json: Mapped[list] = mapped_column(JSON, default=list)

    users: Mapped[list["User"]] = relationship(back_populates="role_rel")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    initials: Mapped[str] = mapped_column(String(4), default="AN")
    title: Mapped[str] = mapped_column(String(100), default="Security Analyst")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    onboarding_completed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    role_rel: Mapped["Role"] = relationship(back_populates="users")

    @property
    def role(self) -> str:
        return self.role_rel.name if self.role_rel else "VIEWER"


class Application(Base):
    __tablename__ = "applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    app_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    bundle_id: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    publisher: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    publisher_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(80), default="System Utility")
    platform: Mapped[str] = mapped_column(String(64), default="Cross-Platform")
    baseline_version_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    observed_version_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    signature_status: Mapped[str] = mapped_column(String(48), default="VERIFICATION UNAVAILABLE")
    integrity_status: Mapped[str] = mapped_column(String(48), default="UNSCANNED")
    latest_bdf_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    versions: Mapped[list["SoftwareVersion"]] = relationship(
        back_populates="application", cascade="all, delete-orphan"
    )
    sessions: Mapped[list["AnalysisSession"]] = relationship(back_populates="application")


class SoftwareVersion(Base):
    __tablename__ = "software_versions"
    __table_args__ = (
        UniqueConstraint("application_id", "version", name="uq_app_version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(64), default="Observed")  # Baseline / Observed / Archive
    is_baseline: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    publisher: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    signature_subject: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    signature_status: Mapped[str] = mapped_column(String(48), default="VERIFICATION UNAVAILABLE")
    file_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="")
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    released_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    application: Mapped["Application"] = relationship(back_populates="versions")
    files: Mapped[list["FileRecord"]] = relationship(back_populates="version_rel", cascade="all, delete-orphan")


class FileRecord(Base):
    __tablename__ = "file_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True, index=True)
    version_id: Mapped[Optional[int]] = mapped_column(ForeignKey("software_versions.id", ondelete="CASCADE"), nullable=True, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    rel_path: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    extension: Mapped[str] = mapped_column(String(32), default="")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), default="application/octet-stream")
    mime_mismatch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    header_signature: Mapped[str] = mapped_column(String(64), default="")
    executable_format: Mapped[str] = mapped_column(String(64), default="Non-executable / Data")
    is_executable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    signature_status: Mapped[str] = mapped_column(String(64), default="VERIFICATION UNAVAILABLE")
    category: Mapped[str] = mapped_column(String(48), default="file_integrity")
    static_indicators: Mapped[list] = mapped_column(JSON, default=list)
    stored_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    inspection_source: Mapped[str] = mapped_column(String(64), default="upload")
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    last_modified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    inspected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    version_rel: Mapped[Optional["SoftwareVersion"]] = relationship(back_populates="files")


class AnalysisSession(Base):
    __tablename__ = "analysis_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    baseline_version_id: Mapped[Optional[int]] = mapped_column(ForeignKey("software_versions.id", ondelete="SET NULL"), nullable=True)
    observed_version_id: Mapped[Optional[int]] = mapped_column(ForeignKey("software_versions.id", ondelete="SET NULL"), nullable=True)
    baseline_label: Mapped[str] = mapped_column(String(64), default="N/A")
    observed_label: Mapped[str] = mapped_column(String(64), default="N/A")
    status: Mapped[str] = mapped_column(String(24), default="QUEUED", nullable=False, index=True)  # QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED
    progress_pct: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    current_stage: Mapped[str] = mapped_column(String(120), default="Queued")
    stages_json: Mapped[list] = mapped_column(JSON, default=list)
    activity_log_json: Mapped[list] = mapped_column(JSON, default=list)
    selected_dimensions_json: Mapped[list] = mapped_column(JSON, default=list)
    bdf_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_by_name: Mapped[str] = mapped_column(String(150), default="System")
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    application: Mapped["Application"] = relationship(back_populates="sessions")
    fingerprint: Mapped[Optional["Fingerprint"]] = relationship(back_populates="session", uselist=False, cascade="all, delete-orphan")
    differences: Mapped[list["FingerprintDifference"]] = relationship(back_populates="session", cascade="all, delete-orphan")


class Fingerprint(Base):
    __tablename__ = "fingerprints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("analysis_sessions.id", ondelete="CASCADE"), unique=True, nullable=False)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), nullable=False, index=True)
    baseline_ref: Mapped[str] = mapped_column(String(120), default="")
    observed_ref: Mapped[str] = mapped_column(String(120), default="")
    total_score: Mapped[float] = mapped_column(Float, nullable=False)
    dimension_scores_json: Mapped[dict] = mapped_column(JSON, default=dict)
    dimension_weights_json: Mapped[dict] = mapped_column(JSON, default=dict)
    dimension_contributions_json: Mapped[dict] = mapped_column(JSON, default=dict)
    dimension_details_json: Mapped[dict] = mapped_column(JSON, default=dict)
    added_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    removed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    modified_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unchanged_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    new_indicators_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    evidence_refs_json: Mapped[list] = mapped_column(JSON, default=list)
    calculation_version: Mapped[str] = mapped_column(String(24), default="BDF-v2.4")
    calculated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    session: Mapped["AnalysisSession"] = relationship(back_populates="fingerprint")


class FingerprintDifference(Base):
    __tablename__ = "fingerprint_differences"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("analysis_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    dimension: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    change_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # ADDED/REMOVED/MODIFIED/UNCHANGED
    item_path: Mapped[str] = mapped_column(String(512), nullable=False)
    item_type: Mapped[str] = mapped_column(String(64), default="File")
    baseline_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    observed_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    baseline_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    observed_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(24), default="INFO")
    evidence_ref: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)

    session: Mapped["AnalysisSession"] = relationship(back_populates="differences")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(64), default="Artifact")
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False, index=True)  # LIVE/IMPORTED/DEMO
    status: Mapped[str] = mapped_column(String(32), default="COLLECTED")
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True, index=True)
    session_id: Mapped[Optional[int]] = mapped_column(ForeignKey("analysis_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    related_alert_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    related_event_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    related_incident_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    stored_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    analyst_email: Mapped[str] = mapped_column(String(255), default="system@codeeye.local")

    custody_records: Mapped[list["EvidenceCustodyRecord"]] = relationship(
        back_populates="evidence", cascade="all, delete-orphan", order_by="EvidenceCustodyRecord.created_at"
    )


class EvidenceCustodyRecord(Base):
    __tablename__ = "evidence_custody_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence_records.id", ondelete="CASCADE"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email: Mapped[str] = mapped_column(String(255), default="system@codeeye.local")
    collection_method: Mapped[str] = mapped_column(String(120), default="Read-Only Ingestion")
    integrity_status: Mapped[str] = mapped_column(String(32), default="VERIFIED")
    sha256_snapshot: Mapped[str] = mapped_column(String(64), nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    evidence: Mapped["EvidenceRecord"] = relationship(back_populates="custody_records")


class EventImportBatch(Base):
    __tablename__ = "event_import_batches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    batch_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_format: Mapped[str] = mapped_column(String(16), nullable=False)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    total_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    parsed_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_rows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_details_json: Mapped[list] = mapped_column(JSON, default=list)
    imported_by: Mapped[str] = mapped_column(String(255), default="system@codeeye.local")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_events_ts_sev", "timestamp", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(48), default="general", index=True)
    source: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    application_name: Mapped[str] = mapped_column(String(160), default="Unknown")
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True)
    user_label: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    src_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)
    result: Mapped[str] = mapped_column(String(40), default="RECORDED")
    severity: Mapped[str] = mapped_column(String(24), default="INFO", index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    parsing_status: Mapped[str] = mapped_column(String(24), default="PARSED")  # PARSED/ERR_SCHEMA/DUPLICATE
    error_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raw_payload: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    dedupe_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    evidence_ref: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    import_batch_id: Mapped[Optional[int]] = mapped_column(ForeignKey("event_import_batches.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), default="MEDIUM")
    conditions_json: Mapped[dict] = mapped_column(JSON, default=dict)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    mitre_rationale: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[str] = mapped_column(String(24), default="v1.0")
    match_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class IOCIndicator(Base):
    __tablename__ = "ioc_indicators"
    __table_args__ = (
        UniqueConstraint("ioc_type", "value", name="uq_ioc_type_value"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)  # HASH/DOMAIN/IP
    value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(120), default="Local Feed")
    severity: Mapped[str] = mapped_column(String(24), default="MEDIUM")
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class YaraRule(Base):
    __tablename__ = "yara_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    rule_text: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="MEDIUM")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    session_id: Mapped[Optional[int]] = mapped_column(ForeignKey("analysis_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_code: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="MEDIUM", index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="")
    recommended_action: Mapped[str] = mapped_column(Text, default="")
    evidence_refs_json: Mapped[list] = mapped_column(JSON, default=list)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(48), nullable=True)
    mitre_rationale: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    finding_id: Mapped[Optional[int]] = mapped_column(ForeignKey("findings.id", ondelete="SET NULL"), nullable=True)
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True, index=True)
    rule_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="MEDIUM", index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    detection_reason: Mapped[str] = mapped_column(Text, default="")
    recommended_action: Mapped[str] = mapped_column(Text, default="")
    evidence_refs_json: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(24), default="OPEN", index=True)  # OPEN/TRIAGED/INVESTIGATING/RESOLVED/DISMISSED
    assigned_to_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_analyst_name: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    analyst_note: Mapped[str] = mapped_column(Text, default="")
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(24), default="MEDIUM", index=True)
    status: Mapped[str] = mapped_column(String(24), default="NEW", index=True)  # NEW/INVESTIGATING/CONTAINED/RESOLVED/CLOSED
    assigned_to_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_analyst_name: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True)
    resolution: Mapped[str] = mapped_column(Text, default="")
    evidence_refs_json: Mapped[list] = mapped_column(JSON, default=list)
    response_actions_json: Mapped[list] = mapped_column(JSON, default=list)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    notes: Mapped[list["InvestigationNote"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="InvestigationNote.created_at.desc()"
    )
    findings_link: Mapped[list["IncidentFinding"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentFinding(Base):
    __tablename__ = "incident_findings"
    __table_args__ = (
        UniqueConstraint("incident_id", "finding_id", name="uq_incident_finding"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="findings_link")


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_name: Mapped[str] = mapped_column(String(150), default="Analyst")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="notes")


class NetworkIndicator(Base):
    __tablename__ = "network_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(24), default="IP")  # IP/DOMAIN
    protocol: Mapped[str] = mapped_column(String(24), default="HTTPS")
    port: Mapped[int] = mapped_column(Integer, default=443)
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True)
    application_name: Mapped[str] = mapped_column(String(160), default="Unknown")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    source_event_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    related_alert_codes_json: Mapped[list] = mapped_column(JSON, default=list)
    review_status: Mapped[str] = mapped_column(String(32), default="REVIEW REQUIRED")  # UNTRUSTED EGRESS / REVIEW REQUIRED / ALLOWLISTED
    analyst_notes: Mapped[str] = mapped_column(Text, default="")
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ForensicTimelineEvent(Base):
    __tablename__ = "forensic_timelines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    source_ref: Mapped[str] = mapped_column(String(80), default="")
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(24), default="INFO")
    actor: Mapped[str] = mapped_column(String(150), default="System")
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True)
    session_id: Mapped[Optional[int]] = mapped_column(ForeignKey("analysis_sessions.id", ondelete="SET NULL"), nullable=True)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    report_type: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    available_formats_json: Mapped[list] = mapped_column(JSON, default=lambda: ["PDF", "CSV", "JSON"])
    primary_format: Mapped[str] = mapped_column(String(16), default="PDF")
    application_id: Mapped[Optional[int]] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True)
    session_id: Mapped[Optional[int]] = mapped_column(ForeignKey("analysis_sessions.id", ondelete="SET NULL"), nullable=True)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    generated_by: Mapped[str] = mapped_column(String(150), default="System")
    collection_mode: Mapped[str] = mapped_column(String(24), default="IMPORTED", nullable=False)
    summary_text: Mapped[str] = mapped_column(Text, default="")
    evidence_refs_json: Mapped[list] = mapped_column(JSON, default=list)
    payload_json: Mapped[dict] = mapped_column(JSON, default=dict)
    file_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    actor_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email: Mapped[str] = mapped_column(String(255), default="system@codeeye.local")
    actor_name: Mapped[str] = mapped_column(String(150), default="System")
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    target_entity: Mapped[str] = mapped_column(String(64), default="")
    target_id: Mapped[str] = mapped_column(String(80), default="")
    source_ip: Mapped[str] = mapped_column(String(64), default="127.0.0.1")
    result: Mapped[str] = mapped_column(String(24), default="SUCCESS")  # SUCCESS/DENIED/FAILURE
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class ApplicationSetting(Base):
    __tablename__ = "application_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    value_json: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_by: Mapped[str] = mapped_column(String(255), default="system@codeeye.local")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
