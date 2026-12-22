"""Append-only audit logging helper."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.models import AuditLog


def record_audit(
    db: Session,
    action: str,
    actor_email: str = "system@codeeye.local",
    actor_name: str = "System",
    actor_id: Optional[int] = None,
    target_entity: str = "",
    target_id: str = "",
    source_ip: str = "127.0.0.1",
    result: str = "SUCCESS",
    metadata: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    code = f"AUD-{uuid.uuid4().hex[:8].upper()}"
    entry = AuditLog(
        audit_code=code,
        actor_id=actor_id,
        actor_email=actor_email,
        actor_name=actor_name,
        action=action,
        target_entity=target_entity,
        target_id=str(target_id),
        source_ip=source_ip,
        result=result,
        metadata_json=metadata or {},
        created_at=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.flush()
    return entry
