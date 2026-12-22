# Database Design & ER Diagram

CODEEYE uses SQLAlchemy 2.0 ORM models (`backend/app/models/models.py`) and Alembic migrations (`backend/alembic/`).

## Entity Relationship Diagram

```mermaid
erDiagram
    ROLES ||--o{ USERS : assigns
    APPLICATIONS ||--o{ SOFTWARE_VERSIONS : tracks
    SOFTWARE_VERSIONS ||--o{ FILE_RECORDS : contains
    APPLICATIONS ||--o{ ANALYSIS_SESSIONS : evaluated_in
    ANALYSIS_SESSIONS ||--|| FINGERPRINTS : produces
    ANALYSIS_SESSIONS ||--o{ FINGERPRINT_DIFFERENCES : records
    EVIDENCE_RECORDS ||--o{ EVIDENCE_CUSTODY_RECORDS : audited_by
    EVENT_IMPORT_BATCHES ||--o{ SECURITY_EVENTS : ingests
    FINDINGS ||--o{ ALERTS : triggers
    INCIDENTS ||--o{ INVESTIGATION_NOTES : documents
    INCIDENTS ||--o{ INCIDENT_FINDINGS : links
    FINDINGS ||--o{ INCIDENT_FINDINGS : linked_to
```

## Core Tables
- `roles`, `users`: RBAC identities, bcrypt hashes, status, login timestamps.
- `applications`, `software_versions`, `file_records`: Software inventory, baseline/observed pointers, SHA-256 digests, magic headers.
- `analysis_sessions`, `fingerprints`, `fingerprint_differences`: Persistent 7-stage execution state, 6-dimension BDF scores, and artifact diffs.
- `evidence_records`, `evidence_custody_records`: Evidence ledger (`DEMO`, `IMPORTED`, `LIVE`) with append-only custody events.
- `event_import_batches`, `security_events`, `network_indicators`: Normalized UTC SIEM events, malformed-row diagnostics, and endpoint indicators.
- `detection_rules`, `ioc_indicators`, `yara_rules`, `findings`, `alerts`: Explainable detection definitions and triage records.
- `incidents`, `incident_findings`, `investigation_notes`, `forensic_timelines`: Case workflow (`NEW -> INVESTIGATING -> CONTAINED -> RESOLVED -> CLOSED`).
- `reports`, `audit_logs`, `application_settings`: Report deliverables, immutable audit logs, and persisted platform/BDF weights.
