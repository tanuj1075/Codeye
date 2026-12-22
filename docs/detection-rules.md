# Detection Rules, IOC Intelligence, MITRE ATT&CK & YARA

## Safe Declarative Rule Format
CODEEYE evaluates detection rules stored in `detection_rules.conditions_json` using a strict operator allowlist (`eq`, `neq`, `contains`, `in`, `gte`, `lte`, `exists`) with `ALL` / `ANY` logic. Arbitrary Python execution is never permitted.

## Initial Seeded Rules
1. `CE-PER-014` — Unauthorized LaunchAgent Registration (CRITICAL, T1543.001)
2. `CE-FIL-008` — Unsigned Helper Binary Modification (HIGH, T1036.005)
3. `CE-NET-022` — Periodic Unlisted External Beacon (MEDIUM, T1071.001)
4. `CE-PRC-011` — Shell Spawn From Background Daemon (HIGH, T1059)
5. `CE-SIG-003` — Signing Certificate Chain Divergence (HIGH, T1036.005)
6. `CE-AUT-002` — Repeated Failed Authentication Events (HIGH, T1110)
7. `CE-CFG-005` — Telemetry Interval Threshold Drop (LOW, T1562)

## Modular Extensions
- **MITRE ATT&CK Mapping**: Attaches technique identifiers only when supported by concrete diff or event evidence, along with an explicit rationale.
- **Local IOC Feed**: Matches SHA-256 hashes, domains, and IPs against imported indicators without external cloud dependencies.
- **YARA-Compatible Static Scan**: Scans uploaded byte streams read-only using `yara-python` if installed or the built-in safe literal matcher fallback.
