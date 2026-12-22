# Security Architecture, Chain of Custody & Ethical Boundaries

## Defensive Security Controls
- **No Payload Execution**: Uploaded binaries, installers, and scripts are inspected purely as byte streams and stored with read-only permissions (`0444`).
- **Path Traversal Prevention**: All filenames and relative paths are sanitized (`sanitize_filename`, `sanitize_rel_path`) and verified against the resolved `storage/uploads` directory boundary.
- **Authentication & RBAC**: Passwords are salted and hashed with `bcrypt`. JWT tokens (`HS256`) expire after 12 hours by default. Role permissions (`ADMIN`, `ANALYST`, `VIEWER`) are enforced on every backend route via FastAPI dependencies.
- **Rate Limiting**: Sliding-window per-IP/email rate limiter protects `/api/auth/login` against brute-force attempts.
- **Append-Only Audit Trail**: Authentication attempts, uploads, analysis runs, rule edits, incident transitions, user management, and report downloads are persisted to `audit_logs`.

## Evidence Chain of Custody
Every evidence artifact receives a unique `EVD-*` code, records its original SHA-256 digest, collection mode (`DEMO`, `IMPORTED`, or `LIVE`), analyst identifier, and an ordered `evidence_custody_records` history.

## Ethical & Operational Restrictions
CODEEYE strictly prohibits and does not implement keylogging, credential theft, stealth background surveillance, packet sniffing, automatic file deletion, or OS firewall tampering.
