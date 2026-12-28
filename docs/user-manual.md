# CODEEYE Analyst User Manual

1. **Sign In**: Open `http://localhost:5173` and authenticate with your assigned credentials (`admin@codeeye.local` / `CodeEye@123` for initial demo access).
2. **Overview Dashboard**: Review workspace KPIs, the focal Behavioural Drift Fingerprint card, 7-day drift trend, recent scans, and timeline.
3. **Application Library & Intelligence**: Register applications, inspect version lineage (`Baseline` vs `Observed`), and drill into files, findings, and evidence.
4. **Software Inspection**: Drag and drop files to compute SHA-256 digests, detect magic headers and MIME mismatches, and inspect static/YARA indicators safely without execution.
5. **Guided Analysis & Progress**: Select an application, baseline, observed version, and BDF dimensions, then start backend processing. Progress persists across page reloads.
6. **BDF Explorer & Expected vs Observed**: Click any of the 6 radial sectors to inspect contributing evidence, or open the two-column diff to inspect hash and metadata changes.
7. **SIEM Security Event Logs**: Upload JSON, JSONL, or CSV files. Valid events normalize to UTC; malformed rows are quarantined with explicit line-level error explanations.
8. **Findings, Alerts & Incidents**: Triage alerts, assign analysts, transition incidents (`NEW -> INVESTIGATING -> CONTAINED -> RESOLVED -> CLOSED`), and record investigation notes.
9. **Report Centre & Audit Logs**: Generate and download PDF, CSV, or JSON reports and review immutable audit records.
