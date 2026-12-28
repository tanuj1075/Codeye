# CODEEYE — Obsidian Forensic Intelligence Platform

**Project Title:** Spyware Detection and Prevention Review Using Software Behaviour Analysis and Security Event Correlation  
**Tagline:** *SEE THE CHANGE. UNDERSTAND THE BEHAVIOUR.*  
**Academic Alignment:** MSc Computer Science & MSBTE Project Bank Topic 18

CODEEYE is a defensive, cross-platform digital forensics and software behaviour intelligence workstation. It inspects static software artifacts, computes cryptographic SHA-256 digests, compares trusted baselines against observed builds using a deterministic 6-dimension **Behavioural Drift Fingerprint (BDF)** engine, ingests SIEM security events (JSON/JSONL/CSV), correlates findings using safe declarative rules, preserves evidence chain-of-custody, manages security incidents, and generates downloadable PDF, CSV, and JSON forensic reports.

---

## Core Design & Security Principles

- **Obsidian Forensic Aesthetic:** Deep obsidian neutrals (`#0B0E0D`–`#1B231E`), surgical lime (`#C5F477`), forensic mint (`#79C9A9`), Space Grotesk headings, Inter UI text, and IBM Plex Mono forensic identifiers.
- **Strictly Read-Only & Defensive:** Uploaded files and packages are never executed, installed, or automatically deleted. No keylogging, no stealth monitoring, no credential harvesting, and no automated network blocking.
- **Offline Local Operation:** Runs locally with SQLite by default (PostgreSQL supported via `DATABASE_URL`). Zero mandatory cloud accounts or paid external APIs.
- **Transparent Limitations:**
  - The **BDF Score (0–100)** measures weighted structural and behavioural divergence — **it is NOT malware probability, a virus percentage, or proof of malicious activity**.
  - Records labelled `DEMO` are synthetic academic data; `IMPORTED` denotes user-uploaded files/logs; `LIVE` denotes explicit, user-triggered read-only local snapshots.
  - Digital signature validation displays `VERIFICATION UNAVAILABLE` when OS-level signing chain checks are unsupported.

---

## Quick Start

### Windows 10 / 11
```bat
cd CODEEYE
install.bat
run.bat
```
Or via PowerShell:
```powershell
cd CODEEYE
.\run.ps1
```

### macOS / Ubuntu Linux
```bash
cd CODEEYE
chmod +x install.sh run.sh
./install.sh
./run.sh
```

### Default URLs & Demo Credentials
- **Frontend UI:** `http://localhost:5173`
- **Backend API:** `http://127.0.0.1:8000`
- **API Documentation (Swagger):** `http://127.0.0.1:8000/docs`
- **Demo Admin:** `admin@codeeye.local` / `CodeEye@123` *(change password before production use)*
- **Demo Analyst:** `analyst@codeeye.local` / `Analyst@123`
- **Demo Viewer:** `viewer@codeeye.local` / `Viewer@123`

---

## Documentation Index

- [System Architecture](docs/architecture.md)
- [Database Schema & ER Diagram](docs/database.md)
- [REST API Reference](docs/api-documentation.md)
- [BDF Algorithm Specification](docs/bdf-algorithm.md)
- [Detection Rules, IOC, MITRE & YARA](docs/detection-rules.md)
- [Security, Chain of Custody & Ethics](docs/security.md)
- [Installation Guide (Windows / macOS / Linux / Docker)](docs/installation.md)
- [Analyst User Manual](docs/user-manual.md)
- [Testing & Verification Report](docs/testing-report.md)
- [MSBTE Synopsis, Report Outline & Viva Q&A](docs/academic-msbte-report.md)
# Codeye
