# CODEEYE — Actual Testing & Verification Report

## Scope & Environment Tested
- **Host OS Verified:** Windows (`win32`, Python `3.14.0`, Node.js `v26.8.1`, npm `11.19.0`)
- **Cross-Platform CI Configured:** `.github/workflows/cross-platform-tests.yml` for `ubuntu-latest`, `macos-latest`, and `windows-latest` (macOS and Ubuntu Linux runs execute in GitHub Actions and were not run locally on this Windows host).

## Automated Test Results

### 1. Backend Pytest Suite (`backend/tests/test_codeeye.py`)
Command: `cd CODEEYE/backend && .\.venv\Scripts\python -m pytest -v`
Result: **7 passed in 10.93s**
- `test_health_and_seeded_demo_data`: PASSED — Verifies `/api/health`, admin login, dashboard KPIs, and `BDF-2026-091` (score `68.0`).
- `test_password_hashing_and_role_permissions`: PASSED — Verifies bcrypt hashing and backend RBAC enforcement for `VIEWER` (403 on mutations) and `ANALYST` (403 on admin settings).
- `test_application_crud_and_versioning`: PASSED — Verifies application creation, honest `VERIFICATION UNAVAILABLE` default signature status, version creation, and updates.
- `test_safe_inspection_sha256_and_comparison`: PASSED — Verifies path traversal sanitization, SHA-256 digest accuracy, static indicator detection, and baseline-vs-observed diff classification.
- `test_bdf_weights_validation_and_score_formula`: PASSED — Verifies 100% sum validation on BDF weights and analytical disclaimer presence.
- `test_upload_analysis_and_reports_end_to_end`: PASSED — Verifies multipart file upload inspection, 7-stage background analysis completion, BDF retrieval, and genuine PDF (`%PDF`), CSV, and JSON report downloads.
- `test_event_import_malformed_handling_rules_and_incidents`: PASSED — Verifies JSONL ingestion with malformed row quarantine (`failed_rows == 1`), detection rule testing, incident status transitions and notes, audit logging, and settings validation rejection when weights != 100%.

### 2. Frontend Typecheck, Vitest & Vite Production Build (`frontend/`)
Commands:
- `npm run typecheck` (`tsc --noEmit`): PASSED (0 errors)
- `npm test` (`vitest run`): **3 passed** (`src/test/app.test.tsx`)
- `npm run build` (`tsc -b && vite build`): PASSED (`dist/index.html`, `dist/assets/index-*.css`, `dist/assets/index-*.js`)

## Known Platform & Academic Limitations
1. **Digital Signature Validation:** OS-native Authenticode / Apple `codesign` cryptographic chain validation is not invoked across platforms; unverified uploads report `VERIFICATION UNAVAILABLE`.
2. **Local Host Snapshot:** Uses `psutil` and OS-specific user startup folders on demand; privileged system directories or restricted processes report `Restricted / Unavailable` or `UNSUPPORTED ON THIS PLATFORM`.
3. **Cross-Platform Runtime:** Executed directly on Windows in this session; Linux (`install.sh` / `run.sh`) and macOS execution rely on POSIX standard scripts and GitHub Actions CI matrix verification.
