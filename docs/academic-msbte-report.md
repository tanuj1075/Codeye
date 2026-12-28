# Academic Deliverables — MSc Computer Science & MSBTE Project Bank Topic 18

## 1. MSBTE Project Synopsis Draft
- **Project Title**: CODEEYE — Spyware Detection and Prevention Review Using Software Behaviour Analysis and Security Event Correlation.
- **Problem Statement**: Traditional signature-based antivirus tools often miss subtle post-install behavioural changes such as unauthorized persistence entries, unsigned helper binaries, and unlisted outbound beacons introduced across software updates.
- **Objective**: Build a safe, read-only digital forensics platform that quantifies structural and behavioural drift between a trusted baseline and observed software releases using a deterministic Behavioural Drift Fingerprint (BDF) and correlates findings with SIEM event logs.
- **Scope & Ethics**: Purely defensive academic inspection; uploaded binaries are never executed, and BDF scores represent structural drift rather than malware probability.

## 2. Suggested Final Project Report Chapter Structure
1. **Chapter 1: Introduction** — Background, problem statement, objectives, scope, and MSBTE Topic 18 alignment.
2. **Chapter 2: Literature Survey** — Static vs dynamic analysis, SIEM correlation, behaviour drift models, and limitations of signature-only detection.
3. **Chapter 3: System Architecture & Design** — Layered architecture, ER diagram, database schema, RBAC, and Obsidian UI/UX design system.
4. **Chapter 4: Implementation Details** — Safe inspection engine, 6-dimension BDF formula, SIEM parser, declarative rule engine, and ReportLab PDF exporter.
5. **Chapter 5: Testing & Verification** — Unit tests, API integration tests, frontend component tests, and cross-platform packaging.
6. **Chapter 6: Conclusion & Future Scope** — Summary of findings, analytical limitations, and future OS-native code-signing verification modules.

## 3. Viva Voce Questions & Answers
1. **Q: What does the Behavioural Drift Fingerprint (BDF) score represent?**  
   **A:** A weighted composite score from 0 to 100 measuring structural and behavioural divergence across 6 dimensions (`File Integrity 25%`, `Startup/Persistence 25%`, `Process 15%`, `Network 15%`, `Signature 10%`, `Config 10%`). It is not malware probability.
2. **Q: How does CODEEYE inspect suspicious files safely?**  
   **A:** It performs read-only byte hashing (SHA-256), magic header matching, and static pattern inspection in memory, saving files with read-only permissions (`0444`) and never executing them.
3. **Q: How are malformed SIEM log rows handled?**  
   **A:** They are never silently dropped; each invalid row is marked `ERR_SCHEMA` with the exact line number and reason stored in `event_import_batches` and `security_events`.
4. **Q: Why separate `DEMO`, `IMPORTED`, and `LIVE` evidence?**  
   **A:** Forensic integrity requires clear provenance so synthetic academic data is never confused with user-imported artifacts or host snapshots.
5. **Q: How is role-based access control enforced?**  
   **A:** FastAPI dependencies verify JWT signatures and check user roles (`ADMIN`, `ANALYST`, `VIEWER`) on the backend for every endpoint.
