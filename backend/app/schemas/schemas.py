from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(..., min_length=1)


class UserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    initials: str
    title: str
    role: str
    is_active: bool
    must_change_password: bool = False
    onboarding_completed: bool = True
    last_login_at: Optional[datetime] = None
    created_at: Optional[datetime] = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserSummary


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8)


class UserCreateRequest(BaseModel):
    email: str = Field(..., min_length=5, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    full_name: str = Field(..., min_length=2, max_length=150)
    title: str = "Security Analyst"
    role: str = "ANALYST"
    password: str = Field(..., min_length=8)
    is_active: bool = True


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    title: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    reset_password: Optional[str] = None
    onboarding_completed: Optional[bool] = None


class ApplicationCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=160)
    bundle_id: Optional[str] = None
    publisher: Optional[str] = None
    publisher_verified: bool = False
    description: str = ""
    category: str = "System Utility"
    platform: str = "Cross-Platform"
    baseline_version: Optional[str] = None
    observed_version: Optional[str] = None
    collection_mode: str = "IMPORTED"


class ApplicationUpdateRequest(BaseModel):
    name: Optional[str] = None
    bundle_id: Optional[str] = None
    publisher: Optional[str] = None
    publisher_verified: Optional[bool] = None
    description: Optional[str] = None
    category: Optional[str] = None
    platform: Optional[str] = None
    baseline_version_id: Optional[int] = None
    observed_version_id: Optional[int] = None
    is_archived: Optional[bool] = None


class VersionCreateRequest(BaseModel):
    version: str = Field(..., min_length=1, max_length=64)
    label: str = "Observed"
    is_baseline: bool = False
    publisher: Optional[str] = None
    notes: str = ""


class AnalysisCreateRequest(BaseModel):
    application_id: int
    baseline_version_id: Optional[int] = None
    observed_version_id: Optional[int] = None
    selected_dimensions: List[str] = Field(
        default_factory=lambda: [
            "file_integrity",
            "persistence",
            "process",
            "network",
            "signature",
            "config",
        ]
    )
    read_only_mode: bool = True


class RuleCreateRequest(BaseModel):
    rule_code: str = Field(..., min_length=3, max_length=32)
    name: str = Field(..., min_length=3, max_length=160)
    description: str = ""
    category: str = "persistence"
    severity: str = "MEDIUM"
    conditions_json: Dict[str, Any] = Field(default_factory=dict)
    mitre_technique: Optional[str] = None
    mitre_rationale: Optional[str] = None
    enabled: bool = True
    version: str = "v1.0"


class RuleUpdateRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    conditions_json: Optional[Dict[str, Any]] = None
    mitre_technique: Optional[str] = None
    mitre_rationale: Optional[str] = None
    enabled: Optional[bool] = None
    version: Optional[str] = None


class IOCCreateRequest(BaseModel):
    ioc_type: str = Field(..., pattern="^(HASH|DOMAIN|IP|hash|domain|ip)$")
    value: str = Field(..., min_length=3, max_length=255)
    source: str = "Local Analyst Feed"
    severity: str = "MEDIUM"
    description: str = ""


class YaraRuleCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str = ""
    rule_text: str = Field(..., min_length=10)
    severity: str = "MEDIUM"
    enabled: bool = True


class AlertUpdateRequest(BaseModel):
    status: Optional[str] = None
    assigned_to_id: Optional[int] = None
    analyst_note: Optional[str] = None
    incident_id: Optional[int] = None


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = ""
    severity: str = "HIGH"
    application_id: Optional[int] = None
    assigned_to_id: Optional[int] = None
    evidence_refs: List[str] = Field(default_factory=list)
    alert_codes: List[str] = Field(default_factory=list)


class IncidentUpdateRequest(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    assigned_to_id: Optional[int] = None
    resolution: Optional[str] = None
    response_actions: Optional[List[Dict[str, Any]]] = None
    evidence_refs: Optional[List[str]] = None


class IncidentNoteCreateRequest(BaseModel):
    content: str = Field(..., min_length=2, max_length=2000)


class NetworkIndicatorUpdateRequest(BaseModel):
    review_status: Optional[str] = None
    analyst_notes: Optional[str] = None


class ReportCreateRequest(BaseModel):
    report_type: str = "BDF Comparison Report"
    title: Optional[str] = None
    session_id: Optional[int] = None
    incident_id: Optional[int] = None
    application_id: Optional[int] = None
    primary_format: str = "PDF"


class SettingsUpdateRequest(BaseModel):
    platform_name: Optional[str] = None
    workspace_name: Optional[str] = None
    theme: Optional[str] = None
    enforce_mfa_policy: Optional[bool] = None
    strict_read_only: Optional[bool] = None
    alert_bdf_threshold: Optional[float] = None
    retention_days: Optional[int] = None
    max_upload_size_mb: Optional[int] = None
    session_timeout_minutes: Optional[int] = None
    notifications_enabled: Optional[bool] = None
    bdf_weights: Optional[Dict[str, float]] = None


class EvidenceCustodyNoteRequest(BaseModel):
    action: str = "ANALYST_VERIFICATION"
    notes: str = Field(..., min_length=2, max_length=1000)
