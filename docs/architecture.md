# System Architecture — CODEEYE

CODEEYE implements a layered, cross-platform client-server architecture:

1. **React Presentation Layer (`frontend/src/`)**: TypeScript + React 18 + Vite + Tailwind CSS + TanStack Query + React Router + Recharts + Zod. Implements all 22 Obsidian Forensic Intelligence screens with role-aware navigation, loading/error/empty states, and real-time backend polling for analysis progress.
2. **REST API Layer (`backend/app/api/`)**: FastAPI + Pydantic v2 validation, OpenAPI docs at `/docs`, JWT bearer authentication, RBAC (`ADMIN`, `ANALYST`, `VIEWER`), and login rate limiting.
3. **Forensic & Analytical Engines (`backend/app/engines/`)**:
   - **Safe Inspection Engine (`inspection.py`)**: Path-traversal prevention, magic header detection, MIME mismatch checks, SHA-256 hashing, read-only storage (`0444`), and static pattern indicators.
   - **Behavioural Drift Fingerprint Engine (`bdf.py`)**: Deterministic 6-dimension divergence scoring (`file_integrity`, `persistence`, `process`, `network`, `signature`, `config`).
   - **Detection & Correlation Engine (`detection.py`)**: Safe declarative JSON rule evaluator, local IOC matching, MITRE ATT&CK rationale mapping, and optional YARA-compatible static scanning.
4. **Services (`backend/app/services/`)**:
   - **Background Analysis Runner (`analysis_runner.py`)**: Executes the 7-stage comparison pipeline asynchronously and persists stage progress & correlation logs to the database.
   - **SIEM Event Parser (`event_parser.py`)**: Parses JSON, JSONL, and CSV logs to UTC, deduplicates, and quarantines malformed rows with explicit schema error messages.
   - **ReportLab Export Service (`reports.py`)**: Generates PDF, CSV, and JSON reports directly from database records.
   - **Audit Trail (`audit.py`)**: Append-only operational audit ledger.
5. **Database Abstraction (`backend/app/database/`)**: SQLAlchemy 2.0 + Alembic migrations supporting SQLite out of the box and PostgreSQL via `DATABASE_URL`.
