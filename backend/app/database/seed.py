"""Idempotent database seeding for CODEEYE — Obsidian Forensic Intelligence Platform.

Creates roles, default admin account (admin@codeeye.local / CodeEye@123),
demo analyst/viewer accounts, and the interconnected VaultSync Daemon (APP-1042)
demonstration scenario clearly labelled DEMO.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password
from app.engines.bdf import DEFAULT_BDF_WEIGHTS
from app.models.models import (
    Alert,
    AnalysisSession,
    Application,
    ApplicationSetting,
    AuditLog,
    DetectionRule,
    EventImportBatch,
    EvidenceCustodyRecord,
    EvidenceRecord,
    FileRecord,
    Finding,
    Fingerprint,
    FingerprintDifference,
    ForensicTimelineEvent,
    Incident,
    IncidentFinding,
    InvestigationNote,
    IOCIndicator,
    NetworkIndicator,
    Report,
    Role,
    SecurityEvent,
    SoftwareVersion,
    User,
    YaraRule,
)


def _h(label: str) -> str:
    return hashlib.sha256(f"CODEEYE-DEMO::{label}".encode("utf-8")).hexdigest()


def _ts(hours_ago: float = 0) -> datetime:
    return datetime(2026, 12, 21, 19, 45, 0, tzinfo=timezone.utc) - timedelta(hours=hours_ago)


def seed_database(db: Session) -> None:
    # 1. Roles (always idempotent)
    role_defs = [
        ("ADMIN", "Full platform administration, rules, users, settings, and audit access", ["*"]),
        ("ANALYST", "Inspection, analysis, event import, triage, evidence, incidents, and reports", [
            "applications:write", "inspection:write", "analysis:write", "events:write",
            "alerts:write", "incidents:write", "evidence:write", "reports:write",
        ]),
        ("VIEWER", "Read-only access to authorized dashboards, findings, BDF, and reports", ["read"]),
    ]
    roles = {}
    for name, desc, perms in role_defs:
        r = db.query(Role).filter(Role.name == name).first()
        if not r:
            r = Role(name=name, description=desc, permissions_json=perms)
            db.add(r)
            db.flush()
        roles[name] = r

    # 2. Default Admin + Demo Users
    admin_email = settings.DEFAULT_ADMIN_EMAIL.strip().lower()
    admin = db.query(User).filter(User.email == admin_email).first()
    if not admin:
        admin = User(
            email=admin_email,
            full_name="Dr. Elena Vance",
            initials="EV",
            title="Principal Analyst",
            password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
            role_id=roles["ADMIN"].id,
            is_active=True,
            must_change_password=True,
            onboarding_completed=True,
            last_login_at=_ts(1.7),
        )
        db.add(admin)
        db.flush()

    analyst = db.query(User).filter(User.email == "analyst@codeeye.local").first()
    if not analyst and settings.SEED_DEMO_DATA:
        analyst = User(
            email="analyst@codeeye.local",
            full_name="Marcus Chen",
            initials="MC",
            title="Forensic Analyst (DEMO)",
            password_hash=hash_password("Analyst@123"),
            role_id=roles["ANALYST"].id,
            is_active=True,
            must_change_password=False,
            onboarding_completed=True,
            last_login_at=_ts(3.0),
        )
        db.add(analyst)
        db.flush()

    viewer = db.query(User).filter(User.email == "viewer@codeeye.local").first()
    if not viewer and settings.SEED_DEMO_DATA:
        viewer = User(
            email="viewer@codeeye.local",
            full_name="Dr. Priya Nair",
            initials="PN",
            title="Academic Reviewer (DEMO)",
            password_hash=hash_password("Viewer@123"),
            role_id=roles["VIEWER"].id,
            is_active=True,
            must_change_password=False,
            onboarding_completed=True,
            last_login_at=_ts(34.5),
        )
        db.add(viewer)
        db.flush()

    # 3. Default Settings (always idempotent)
    default_settings = {
        "platform_config": {
            "platform_name": "CODEEYE — Obsidian Forensic Intelligence",
            "workspace_name": "SOC-FORENSICS-PROD",
            "theme": "Obsidian Forensic Dark (Locked)",
            "enforce_mfa_policy": True,
            "strict_read_only": True,
            "alert_bdf_threshold": 50.0,
            "retention_days": 90,
            "max_upload_size_mb": settings.MAX_UPLOAD_SIZE_MB,
            "session_timeout_minutes": settings.ACCESS_TOKEN_EXPIRE_MINUTES,
            "notifications_enabled": True,
        },
        "bdf_weights": dict(DEFAULT_BDF_WEIGHTS),
    }
    for key, val in default_settings.items():
        if not db.query(ApplicationSetting).filter(ApplicationSetting.key == key).first():
            db.add(ApplicationSetting(key=key, value_json=val, updated_by=admin_email))
    db.flush()

    if not settings.SEED_DEMO_DATA:
        db.commit()
        return

    # Only seed full demo scenario once
    if db.query(Application).filter(Application.app_code == "APP-1042").first():
        db.commit()
        return

    # 4. Detection Rules (Database-backed JSON declarative rules)
    rules_data = [
        {
            "rule_code": "CE-PER-014",
            "name": "Unauthorized LaunchAgent Registration",
            "description": "Triggers when an observed version registers a new LaunchAgent, LaunchDaemon, Run key, or systemd unit absent in the baseline.",
            "category": "persistence",
            "severity": "CRITICAL",
            "conditions_json": {
                "logic": "ALL",
                "clauses": [
                    {"field": "dimension", "op": "eq", "value": "persistence"},
                    {"field": "change_type", "op": "in", "value": ["ADDED", "MODIFIED"]},
                ],
            },
            "mitre_technique": "T1543.001",
            "mitre_rationale": "New persistence artifacts indicate potential autostart behaviour requiring analyst verification.",
            "enabled": True,
            "version": "v2.1",
            "match_count": 3,
        },
        {
            "rule_code": "CE-FIL-008",
            "name": "Unsigned Helper Binary Modification",
            "description": "Detects added or hash-modified executable binaries relative to the approved baseline.",
            "category": "file_integrity",
            "severity": "HIGH",
            "conditions_json": {
                "logic": "ALL",
                "clauses": [
                    {"field": "dimension", "op": "eq", "value": "file_integrity"},
                    {"field": "change_type", "op": "in", "value": ["ADDED", "MODIFIED"]},
                ],
            },
            "mitre_technique": "T1036.005",
            "mitre_rationale": "Unexpected binary modification diverges from signed release integrity expectations.",
            "enabled": True,
            "version": "v1.4",
            "match_count": 5,
        },
        {
            "rule_code": "CE-NET-022",
            "name": "Periodic Unlisted External Beacon",
            "description": "Flags outbound network events targeting endpoints absent from baseline allowlists.",
            "category": "network",
            "severity": "MEDIUM",
            "conditions_json": {
                "logic": "ALL",
                "clauses": [
                    {"field": "category", "op": "eq", "value": "network"},
                    {"field": "result", "op": "in", "value": ["FLAGGED", "ALLOWED", "ADDED"]},
                ],
            },
            "mitre_technique": "T1071.001",
            "mitre_rationale": "Repeated outbound HTTPS/TLS connections to unfamiliar IPs warrant correlation review.",
            "enabled": True,
            "version": "v3.0",
            "match_count": 4,
        },
        {
            "rule_code": "CE-PRC-011",
            "name": "Shell Spawn From Background Daemon",
            "description": "Identifies child shell or scripting interpreter execution spawned from a background daemon.",
            "category": "process",
            "severity": "HIGH",
            "conditions_json": {
                "logic": "ALL",
                "clauses": [
                    {"field": "category", "op": "eq", "value": "process"},
                    {"field": "severity", "op": "in", "value": ["HIGH", "CRITICAL", "MEDIUM"]},
                ],
            },
            "mitre_technique": "T1059",
            "mitre_rationale": "Background daemons invoking shell commands expand attack surface and warrant inspection.",
            "enabled": True,
            "version": "v1.9",
            "match_count": 2,
        },
        {
            "rule_code": "CE-SIG-003",
            "name": "Signing Certificate Chain Divergence",
            "description": "Triggers when an observed build's code-signing subject or validation state changes from baseline.",
            "category": "signature",
            "severity": "HIGH",
            "conditions_json": {
                "logic": "ALL",
                "clauses": [
                    {"field": "dimension", "op": "eq", "value": "signature"},
                    {"field": "change_type", "op": "in", "value": ["MODIFIED", "ADDED"]},
                ],
            },
            "mitre_technique": "T1036.005",
            "mitre_rationale": "Changed or unverified signing certificates break software publisher provenance.",
            "enabled": True,
            "version": "v1.5",
            "match_count": 2,
        },
        {
            "rule_code": "CE-AUT-002",
            "name": "Repeated Failed Authentication Events",
            "description": "Correlates repeated failed login or keychain token requests in imported logs.",
            "category": "authentication",
            "severity": "HIGH",
            "conditions_json": {
                "logic": "ALL",
                "clauses": [
                    {"field": "category", "op": "eq", "value": "authentication"},
                    {"field": "result", "op": "in", "value": ["DENIED", "FAILED"]},
                ],
            },
            "mitre_technique": "T1110",
            "mitre_rationale": "Multiple consecutive failures may indicate credential probing or misconfigured tokens.",
            "enabled": False,
            "version": "v1.2",
            "match_count": 1,
        },
        {
            "rule_code": "CE-CFG-005",
            "name": "Telemetry Interval Threshold Drop",
            "description": "Detects significant configuration drift such as polling frequency reduction or logging disablement.",
            "category": "config",
            "severity": "LOW",
            "conditions_json": {
                "logic": "ALL",
                "clauses": [
                    {"field": "dimension", "op": "eq", "value": "config"},
                    {"field": "change_type", "op": "eq", "value": "MODIFIED"},
                ],
            },
            "mitre_technique": "T1562",
            "mitre_rationale": "Modified polling intervals or config flags can indicate altered telemetry behaviour.",
            "enabled": True,
            "version": "v1.0",
            "match_count": 3,
        },
    ]
    for rd in rules_data:
        db.add(DetectionRule(**rd))

    # 5. Local IOC Feed (DEMO) & YARA Rules (DEMO)
    iocs = [
        ("IP", "185.220.101.47", "DEMO Local Threat Feed", "HIGH", "External relay IP correlated in VaultSync DEMO scenario."),
        ("DOMAIN", "telemetry-sync.cloud-edge.net", "DEMO Local Threat Feed", "MEDIUM", "Unlisted telemetry domain flagged for analyst review."),
        ("HASH", _h("vs_telemetry_sync_4.2.1"), "DEMO Internal Watchlist", "HIGH", "Unsigned helper binary hash captured in EVD-8839."),
    ]
    for i_type, val, src, sev, desc in iocs:
        db.add(IOCIndicator(ioc_type=i_type, value=val, source=src, severity=sev, description=desc, enabled=True))

    db.add(YaraRule(
        name="CODEEYE_Persistence_Plist_Pattern",
        description="Flags LaunchAgent/KeepAlive plist configuration keys in inspected text artifacts.",
        rule_text='rule CODEEYE_Persistence_Plist {\n  strings:\n    $a = "RunAtLoad"\n    $b = "KeepAlive"\n    $c = "LaunchAgents"\n  condition:\n    any of them\n}',
        severity="HIGH",
        enabled=True,
    ))
    db.add(YaraRule(
        name="CODEEYE_Outbound_Beacon_String",
        description="Detects hardcoded polling/curl outbound command references in scripts or configs.",
        rule_text='rule CODEEYE_Outbound_Beacon {\n  strings:\n    $a = "poll_interval"\n    $b = "/bin/sh -c"\n    $c = "185.220.101.47"\n  condition:\n    any of them\n}',
        severity="MEDIUM",
        enabled=True,
    ))

    # 6. Applications & Versions
    app1 = Application(
        app_code="APP-1042",
        name="VaultSync Daemon",
        bundle_id="com.vaultsync.daemon",
        publisher="VaultSync Systems Ltd",
        publisher_verified=True,
        description="Encrypted workspace synchronization daemon monitored for baseline structural, persistence, and network drift (DEMO).",
        category="Background Daemon",
        platform="macOS / Linux / Windows",
        signature_status="CHANGED",
        integrity_status="DRIFT",
        latest_bdf_score=68.0,
        collection_mode="DEMO",
    )
    app2 = Application(
        app_code="APP-1015",
        name="PulseAudio Relay Service",
        bundle_id="org.pulse.relay.service",
        publisher=None,
        publisher_verified=False,
        description="Audio routing relay service exhibiting unsigned binary drift and unexpected egress indicators (DEMO).",
        category="Media Service",
        platform="Cross-Platform",
        signature_status="UNSIGNED",
        integrity_status="CRITICAL",
        latest_bdf_score=84.0,
        collection_mode="DEMO",
    )
    app3 = Application(
        app_code="APP-1039",
        name="Kestrel Telemetry Agent",
        bundle_id="io.kestrelsec.telemetry",
        publisher="Kestrel Security Inc",
        publisher_verified=True,
        description="Authorized endpoint diagnostics collector operating within approved baseline bounds (DEMO).",
        category="Security Agent",
        platform="Cross-Platform",
        signature_status="VALID",
        integrity_status="VERIFIED",
        latest_bdf_score=14.0,
        collection_mode="DEMO",
    )
    app4 = Application(
        app_code="APP-1031",
        name="Aether Update Helper",
        bundle_id="com.aethercloud.updater",
        publisher="Aether Cloud Corp",
        publisher_verified=False,
        description="Self-signed auto-update helper queued for certificate chain review (DEMO).",
        category="Updater",
        platform="Windows / macOS",
        signature_status="SELF-SIGNED",
        integrity_status="DRIFT",
        latest_bdf_score=42.0,
        collection_mode="DEMO",
    )
    app5 = Application(
        app_code="APP-1028",
        name="Obsidian Keychain Bridge",
        bundle_id="dev.obsidianlabs.keybridge",
        publisher="Obsidian Labs",
        publisher_verified=True,
        description="Local credential-vault IPC bridge verified against signed release manifest (DEMO).",
        category="IPC Bridge",
        platform="Cross-Platform",
        signature_status="VALID",
        integrity_status="VERIFIED",
        latest_bdf_score=6.0,
        collection_mode="DEMO",
    )
    db.add_all([app1, app2, app3, app4, app5])
    db.flush()

    # Versions for VaultSync Daemon
    v_base = SoftwareVersion(
        application_id=app1.id, version="v4.1.8", label="Baseline", is_baseline=True,
        sha256=_h("vaultsync_4.1.8"), publisher="VaultSync Systems Ltd",
        signature_subject="CN=VaultSync Systems Root (Valid)", signature_status="VALID",
        file_count=5, notes="Approved production release baseline (DEMO).", collection_mode="DEMO",
        released_at=_ts(24 * 37),
    )
    v_obs = SoftwareVersion(
        application_id=app1.id, version="v4.2.1", label="Observed", is_baseline=False,
        sha256="9f84c2e109b8a44d7e6f12008a19c3e5f8d0a2c4b6e81029384756abcdef7b31",
        publisher="VaultSync Systems Ltd",
        signature_subject="CN=VS-Temp-2026 (Unverified)", signature_status="CHANGED",
        file_count=6, notes="Observed candidate build exhibiting persistence and signature drift (DEMO).", collection_mode="DEMO",
        released_at=_ts(1.0),
    )
    v_old = SoftwareVersion(
        application_id=app1.id, version="v4.1.5", label="Archive", is_baseline=False,
        sha256=_h("vaultsync_4.1.5"), publisher="VaultSync Systems Ltd",
        signature_subject="CN=VaultSync Systems Root (Valid)", signature_status="VALID",
        file_count=5, notes="Prior archived release (DEMO).", collection_mode="DEMO",
        released_at=_ts(24 * 80),
    )
    # Versions for PulseAudio & Kestrel
    p_base = SoftwareVersion(application_id=app2.id, version="v1.2.0", label="Baseline", is_baseline=True, sha256=_h("pulse_1.2.0"), signature_status="VALID", file_count=2, collection_mode="DEMO", released_at=_ts(24 * 40))
    p_obs = SoftwareVersion(application_id=app2.id, version="v1.4.0", label="Observed", is_baseline=False, sha256=_h("pulse_1.4.0"), signature_status="UNSIGNED", file_count=3, collection_mode="DEMO", released_at=_ts(2.5))
    k_base = SoftwareVersion(application_id=app3.id, version="v2.7.9", label="Baseline", is_baseline=True, sha256=_h("kestrel_2.7.9"), signature_status="VALID", file_count=2, collection_mode="DEMO", released_at=_ts(24 * 25))
    k_obs = SoftwareVersion(application_id=app3.id, version="v2.8.0", label="Observed", is_baseline=False, sha256=_h("kestrel_2.8.0"), signature_status="VALID", file_count=2, collection_mode="DEMO", released_at=_ts(5.5))
    a_base = SoftwareVersion(application_id=app4.id, version="v1.9.0", label="Baseline", is_baseline=True, sha256=_h("aether_1.9.0"), signature_status="VALID", file_count=1, collection_mode="DEMO")
    a_obs = SoftwareVersion(application_id=app4.id, version="v1.9.4", label="Observed", is_baseline=False, sha256=_h("aether_1.9.4"), signature_status="SELF-SIGNED", file_count=1, collection_mode="DEMO")
    o_base = SoftwareVersion(application_id=app5.id, version="v3.0.1", label="Baseline", is_baseline=True, sha256=_h("obsidian_3.0.1"), signature_status="VALID", file_count=1, collection_mode="DEMO")
    o_obs = SoftwareVersion(application_id=app5.id, version="v3.0.2", label="Observed", is_baseline=False, sha256=_h("obsidian_3.0.2"), signature_status="VALID", file_count=1, collection_mode="DEMO")
    db.add_all([v_base, v_obs, v_old, p_base, p_obs, k_base, k_obs, a_base, a_obs, o_base, o_obs])
    db.flush()

    app1.baseline_version_id, app1.observed_version_id = v_base.id, v_obs.id
    app2.baseline_version_id, app2.observed_version_id = p_base.id, p_obs.id
    app3.baseline_version_id, app3.observed_version_id = k_base.id, k_obs.id
    app4.baseline_version_id, app4.observed_version_id = a_base.id, a_obs.id
    app5.baseline_version_id, app5.observed_version_id = o_base.id, o_obs.id

    # File Records for VaultSync v4.1.8 & v4.2.1
    base_files = [
        FileRecord(application_id=app1.id, version_id=v_base.id, filename="vaultsyncd", rel_path="bin/vaultsyncd", extension="", size_bytes=1248000, mime_type="application/octet-stream", sha256=_h("vaultsyncd_4.1.8"), header_signature="CFFAEDFE", executable_format="macOS Mach-O 64-bit (LE)", is_executable=True, signature_status="VALID", category="file_integrity", collection_mode="DEMO", last_modified_at=_ts(24 * 37)),
        FileRecord(application_id=app1.id, version_id=v_base.id, filename="libvaultcrypto.dylib", rel_path="lib/libvaultcrypto.dylib", extension=".dylib", size_bytes=482000, mime_type="application/octet-stream", sha256=_h("libvaultcrypto_4.1.8"), header_signature="CFFAEDFE", executable_format="macOS Mach-O 64-bit (LE)", is_executable=True, signature_status="VALID", category="file_integrity", collection_mode="DEMO", last_modified_at=_ts(24 * 37)),
        FileRecord(application_id=app1.id, version_id=v_base.id, filename="daemon.conf", rel_path="etc/vaultsync/daemon.conf", extension=".conf", size_bytes=1024, mime_type="text/plain", sha256=_h("daemon_conf_4.1.8"), header_signature="23205661", executable_format="UTF-8 Text / Configuration", is_executable=False, signature_status="VALID", category="config", collection_mode="DEMO", last_modified_at=_ts(24 * 37)),
        FileRecord(application_id=app1.id, version_id=v_base.id, filename="vaultsync.sock", rel_path="var/run/vaultsync.sock", extension=".sock", size_bytes=0, mime_type="application/octet-stream", sha256=_h("vaultsync_sock_same"), header_signature="", executable_format="IPC Socket Descriptor", is_executable=False, signature_status="VALID", category="process", collection_mode="DEMO", last_modified_at=_ts(24 * 37)),
        FileRecord(application_id=app1.id, version_id=v_base.id, filename="com.vaultsync.main.plist", rel_path="Library/LaunchAgents/com.vaultsync.main.plist", extension=".plist", size_bytes=640, mime_type="application/xml", sha256=_h("main_plist_4.1.8"), header_signature="3C3F786D", executable_format="XML / Property List", is_executable=False, signature_status="VALID", category="persistence", collection_mode="DEMO", last_modified_at=_ts(24 * 37)),
    ]
    obs_files = [
        FileRecord(application_id=app1.id, version_id=v_obs.id, filename="vaultsyncd", rel_path="bin/vaultsyncd", extension="", size_bytes=1296400, mime_type="application/octet-stream", sha256=_h("vaultsyncd_4.2.1"), header_signature="CFFAEDFE", executable_format="macOS Mach-O 64-bit (LE)", is_executable=True, signature_status="CHANGED", category="file_integrity", static_indicators=[{"category": "process", "description": "Contains shell invocation pattern", "match": "/bin/sh -c", "severity": "HIGH"}], collection_mode="DEMO", last_modified_at=_ts(0.8)),
        FileRecord(application_id=app1.id, version_id=v_obs.id, filename="libvaultcrypto.dylib", rel_path="lib/libvaultcrypto.dylib", extension=".dylib", size_bytes=489120, mime_type="application/octet-stream", sha256=_h("libvaultcrypto_4.2.1"), header_signature="CFFAEDFE", executable_format="macOS Mach-O 64-bit (LE)", is_executable=True, signature_status="CHANGED", category="file_integrity", collection_mode="DEMO", last_modified_at=_ts(0.8)),
        FileRecord(application_id=app1.id, version_id=v_obs.id, filename="vs_telemetry_sync", rel_path="usr/local/bin/vs_telemetry_sync", extension="", size_bytes=312400, mime_type="application/octet-stream", sha256=_h("vs_telemetry_sync_4.2.1"), header_signature="CFFAEDFE", executable_format="macOS Mach-O 64-bit (LE)", is_executable=True, signature_status="UNSIGNED", category="file_integrity", static_indicators=[{"category": "network", "description": "Hardcoded IPv4 endpoint reference", "match": "185.220.101.47", "severity": "HIGH"}], collection_mode="DEMO", last_modified_at=_ts(0.6)),
        FileRecord(application_id=app1.id, version_id=v_obs.id, filename="daemon.conf", rel_path="etc/vaultsync/daemon.conf", extension=".conf", size_bytes=1180, mime_type="text/plain", sha256=_h("daemon_conf_4.2.1"), header_signature="23205661", executable_format="UTF-8 Text / Configuration", is_executable=False, signature_status="VERIFICATION UNAVAILABLE", category="config", static_indicators=[{"category": "config", "description": "Polling interval reduced to 60s", "match": "poll_interval=60", "severity": "MEDIUM"}], collection_mode="DEMO", last_modified_at=_ts(0.6)),
        FileRecord(application_id=app1.id, version_id=v_obs.id, filename="vaultsync.sock", rel_path="var/run/vaultsync.sock", extension=".sock", size_bytes=0, mime_type="application/octet-stream", sha256=_h("vaultsync_sock_same"), header_signature="", executable_format="IPC Socket Descriptor", is_executable=False, signature_status="VALID", category="process", collection_mode="DEMO", last_modified_at=_ts(0.6)),
        FileRecord(application_id=app1.id, version_id=v_obs.id, filename="com.vaultsync.helper.plist", rel_path="Library/LaunchAgents/com.vaultsync.helper.plist", extension=".plist", size_bytes=812, mime_type="application/xml", sha256=_h("helper_plist_4.2.1"), header_signature="3C3F786D", executable_format="XML / Property List", is_executable=False, signature_status="UNSIGNED", category="persistence", static_indicators=[{"category": "persistence", "description": "Registers LaunchAgent with RunAtLoad=true and KeepAlive=true", "match": "RunAtLoad", "severity": "HIGH"}], collection_mode="DEMO", last_modified_at=_ts(0.5)),
    ]
    db.add_all(base_files + obs_files)
    # Seed simple files for PulseAudio & Kestrel so re-analysis works cleanly
    db.add_all([
        FileRecord(application_id=app2.id, version_id=p_base.id, filename="pulse-relay", rel_path="bin/pulse-relay", size_bytes=820000, sha256=_h("pulse_bin_1.2"), is_executable=True, executable_format="Linux/Unix ELF Binary", category="file_integrity", collection_mode="DEMO"),
        FileRecord(application_id=app2.id, version_id=p_obs.id, filename="pulse-relay", rel_path="bin/pulse-relay", size_bytes=894000, sha256=_h("pulse_bin_1.4"), is_executable=True, executable_format="Linux/Unix ELF Binary", category="file_integrity", collection_mode="DEMO"),
        FileRecord(application_id=app2.id, version_id=p_obs.id, filename="pulse-agent.service", rel_path="etc/systemd/system/pulse-agent.service", size_bytes=420, sha256=_h("pulse_svc_1.4"), is_executable=False, executable_format="UTF-8 Text / Configuration", category="persistence", collection_mode="DEMO"),
        FileRecord(application_id=app3.id, version_id=k_base.id, filename="kestrel-agent", rel_path="bin/kestrel-agent", size_bytes=640000, sha256=_h("kestrel_same"), is_executable=True, executable_format="Linux/Unix ELF Binary", category="file_integrity", collection_mode="DEMO"),
        FileRecord(application_id=app3.id, version_id=k_obs.id, filename="kestrel-agent", rel_path="bin/kestrel-agent", size_bytes=640000, sha256=_h("kestrel_same"), is_executable=True, executable_format="Linux/Unix ELF Binary", category="file_integrity", collection_mode="DEMO"),
    ])

    # 7. Analysis Sessions (BDF-2026-091, BDF-2026-090, BDF-2026-089)
    stages_complete = [
        {"index": 1, "name": "File inspection", "status": "COMPLETE", "duration_s": 1.8, "summary": "184 manifest entries verified"},
        {"index": 2, "name": "Metadata collection", "status": "COMPLETE", "duration_s": 1.1, "summary": "SHA-256 & headers indexed"},
        {"index": 3, "name": "Integrity comparison", "status": "COMPLETE", "duration_s": 2.4, "summary": "4 modified, 1 helper added"},
        {"index": 4, "name": "Behaviour comparison", "status": "COMPLETE", "duration_s": 3.6, "summary": "2 persistence changes"},
        {"index": 5, "name": "Event correlation", "status": "COMPLETE", "duration_s": 2.2, "summary": "4 rule matches"},
        {"index": 6, "name": "Fingerprint calculation", "status": "COMPLETE", "duration_s": 1.9, "summary": "BDF 68 / 100"},
        {"index": 7, "name": "Report generation", "status": "COMPLETE", "duration_s": 1.2, "summary": "RPT-901 ready"},
    ]
    sess1 = AnalysisSession(
        session_code="BDF-2026-091",
        application_id=app1.id,
        baseline_version_id=v_base.id,
        observed_version_id=v_obs.id,
        baseline_label="v4.1.8",
        observed_label="v4.2.1",
        status="COMPLETED",
        progress_pct=100,
        current_stage="Completed",
        stages_json=stages_complete,
        activity_log_json=[
            {"time": "19:42:01", "tag": "FILE", "message": "Verified 184 manifest entries against v4.1.8", "level": "info"},
            {"time": "19:42:04", "tag": "DIFF", "message": "4 binaries modified, 1 helper binary added", "level": "warning"},
            {"time": "19:42:07", "tag": "PERSIST", "message": "New LaunchAgent com.vaultsync.helper.plist", "level": "critical"},
            {"time": "19:42:10", "tag": "NET", "message": "Correlated 185.220.101.47:443 with EVD-8840", "level": "warning"},
            {"time": "19:42:14", "tag": "BDF", "message": "Behavioural Drift Score computed: 68 / 100", "level": "warning"},
        ],
        selected_dimensions_json=list(DEFAULT_BDF_WEIGHTS.keys()),
        bdf_score=68.0,
        findings_count=17,
        collection_mode="DEMO",
        created_by_id=admin.id,
        created_by_name=admin.full_name,
        started_at=_ts(0.05),
        completed_at=_ts(0.045),
    )
    sess2 = AnalysisSession(
        session_code="BDF-2026-090",
        application_id=app2.id,
        baseline_version_id=p_base.id,
        observed_version_id=p_obs.id,
        baseline_label="v1.2.0",
        observed_label="v1.4.0",
        status="COMPLETED",
        progress_pct=100,
        current_stage="Completed",
        stages_json=stages_complete,
        activity_log_json=[{"time": "17:10:02", "tag": "BDF", "message": "PulseAudio Relay drift score: 84 / 100", "level": "critical"}],
        selected_dimensions_json=list(DEFAULT_BDF_WEIGHTS.keys()),
        bdf_score=84.0,
        findings_count=24,
        collection_mode="DEMO",
        created_by_id=analyst.id if analyst else admin.id,
        created_by_name="Marcus Chen",
        started_at=_ts(2.6),
        completed_at=_ts(2.58),
    )
    sess3 = AnalysisSession(
        session_code="BDF-2026-089",
        application_id=app3.id,
        baseline_version_id=k_base.id,
        observed_version_id=k_obs.id,
        baseline_label="v2.7.9",
        observed_label="v2.8.0",
        status="COMPLETED",
        progress_pct=100,
        current_stage="Completed",
        stages_json=stages_complete,
        activity_log_json=[{"time": "14:05:11", "tag": "BDF", "message": "Kestrel Telemetry verified: 14 / 100", "level": "info"}],
        selected_dimensions_json=list(DEFAULT_BDF_WEIGHTS.keys()),
        bdf_score=14.0,
        findings_count=2,
        collection_mode="DEMO",
        created_by_id=admin.id,
        created_by_name=admin.full_name,
        started_at=_ts(5.7),
        completed_at=_ts(5.68),
    )
    db.add_all([sess1, sess2, sess3])
    db.flush()

    # 8. Fingerprints (exact scores matching the Obsidian design!)
    fp1 = Fingerprint(
        session_id=sess1.id,
        application_id=app1.id,
        baseline_ref="v4.1.8",
        observed_ref="v4.2.1",
        total_score=68.0,
        dimension_scores_json={
            "persistence": 88.0,
            "file_integrity": 72.0,
            "network": 74.0,
            "process": 48.0,
            "signature": 80.0,
            "config": 20.0,
        },
        dimension_weights_json=dict(DEFAULT_BDF_WEIGHTS),
        dimension_contributions_json={
            "persistence": 22.0,
            "file_integrity": 18.0,
            "network": 11.0,
            "process": 7.0,
            "signature": 8.0,
            "config": 2.0,
        },
        dimension_details_json={
            "persistence": {"label": "Startup / Persistence", "weight": 25, "drift_score": 88, "contribution_pts": 22, "changed_count": 2, "explanation": "New LaunchAgent plist (EVD-8841) and KeepAlive=true modification (EVD-8837)."},
            "file_integrity": {"label": "File Integrity", "weight": 25, "drift_score": 72, "contribution_pts": 18, "changed_count": 4, "explanation": "Unsigned helper binary vs_telemetry_sync added (EVD-8839) and core binaries modified."},
            "network": {"label": "Network Indicators", "weight": 15, "drift_score": 74, "contribution_pts": 11, "changed_count": 2, "explanation": "Unlisted outbound TLS endpoint 185.220.101.47:443 correlated via EVD-8840."},
            "process": {"label": "Process Behaviour", "weight": 15, "drift_score": 48, "contribution_pts": 7, "changed_count": 1, "explanation": "Child shell invocation observed in startup telemetry (EVD-8836)."},
            "signature": {"label": "Digital Signature", "weight": 10, "drift_score": 80, "contribution_pts": 8, "changed_count": 1, "explanation": "Signing cert changed from VaultSync Systems Root to unverified CN=VS-Temp-2026 (EVD-8835)."},
            "config": {"label": "Configuration Changes", "weight": 10, "drift_score": 20, "contribution_pts": 2, "changed_count": 1, "explanation": "Polling interval reduced from 3600s to 60s in daemon.conf (EVD-8838)."},
        },
        added_count=6,
        removed_count=2,
        modified_count=9,
        unchanged_count=171,
        new_indicators_count=4,
        evidence_refs_json=["EVD-8841", "EVD-8840", "EVD-8839", "EVD-8838", "EVD-8837", "EVD-8836", "EVD-8835"],
        calculation_version="BDF-v2.4",
    )
    fp2 = Fingerprint(
        session_id=sess2.id,
        application_id=app2.id,
        baseline_ref="v1.2.0",
        observed_ref="v1.4.0",
        total_score=84.0,
        dimension_scores_json={"persistence": 92, "file_integrity": 86, "network": 80, "process": 72, "signature": 90, "config": 65},
        dimension_weights_json=dict(DEFAULT_BDF_WEIGHTS),
        dimension_contributions_json={"persistence": 23, "file_integrity": 21.5, "network": 12, "process": 10.8, "signature": 9, "config": 6.5},
        dimension_details_json={},
        added_count=4, removed_count=1, modified_count=6, unchanged_count=42, new_indicators_count=3,
        evidence_refs_json=["EVD-8834"],
        calculation_version="BDF-v2.4",
    )
    fp3 = Fingerprint(
        session_id=sess3.id,
        application_id=app3.id,
        baseline_ref="v2.7.9",
        observed_ref="v2.8.0",
        total_score=14.0,
        dimension_scores_json={"persistence": 0, "file_integrity": 20, "network": 15, "process": 10, "signature": 0, "config": 35},
        dimension_weights_json=dict(DEFAULT_BDF_WEIGHTS),
        dimension_contributions_json={"persistence": 0, "file_integrity": 5, "network": 2.25, "process": 1.5, "signature": 0, "config": 3.5},
        dimension_details_json={},
        added_count=0, removed_count=0, modified_count=2, unchanged_count=96, new_indicators_count=0,
        evidence_refs_json=[],
        calculation_version="BDF-v2.4",
    )
    db.add_all([fp1, fp2, fp3])

    # 9. Fingerprint Differences (Expected vs Observed)
    diffs = [
        FingerprintDifference(session_id=sess1.id, dimension="persistence", change_type="ADDED", item_path="/Library/LaunchAgents/com.vaultsync.helper.plist", item_type="XML / Property List", baseline_value=None, observed_value="RunAtLoad=true · KeepAlive=true", baseline_hash=None, observed_hash=_h("helper_plist_4.2.1"), description="Persistent LaunchAgent executing unsigned helper on user login; absent in v4.1.8 baseline.", severity="CRITICAL", evidence_ref="EVD-8841"),
        FingerprintDifference(session_id=sess1.id, dimension="persistence", change_type="MODIFIED", item_path="/Library/LaunchAgents/com.vaultsync.main.plist", item_type="XML / Property List", baseline_value="KeepAlive = false", observed_value="KeepAlive = true", baseline_hash=_h("main_plist_4.1.8"), observed_hash=_h("main_plist_4.2.1"), description="Daemon automatically restarts if terminated by administrator.", severity="HIGH", evidence_ref="EVD-8837"),
        FingerprintDifference(session_id=sess1.id, dimension="signature", change_type="MODIFIED", item_path="Code Signature Certificate Chain", item_type="Digital Signature", baseline_value="CN=VaultSync Systems Root (Valid)", observed_value="CN=VS-Temp-2026 (Revoked / Unverified)", baseline_hash=_h("sig_4.1.8"), observed_hash=_h("sig_4.2.1"), description="Signing certificate changed from verified root to temporary unverified leaf cert.", severity="HIGH", evidence_ref="EVD-8835"),
        FingerprintDifference(session_id=sess1.id, dimension="file_integrity", change_type="ADDED", item_path="/usr/local/bin/vs_telemetry_sync", item_type="macOS Mach-O 64-bit", baseline_value=None, observed_value="312,400 bytes · Unsigned", baseline_hash=None, observed_hash=_h("vs_telemetry_sync_4.2.1"), description="Unsigned Mach-O helper binary added to observed bundle.", severity="HIGH", evidence_ref="EVD-8839"),
        FingerprintDifference(session_id=sess1.id, dimension="file_integrity", change_type="MODIFIED", item_path="/bin/vaultsyncd", item_type="macOS Mach-O 64-bit", baseline_value="1,248,000 bytes", observed_value="1,296,400 bytes", baseline_hash=_h("vaultsyncd_4.1.8"), observed_hash=_h("vaultsyncd_4.2.1"), description="Primary daemon binary hash diverged from baseline release.", severity="MEDIUM", evidence_ref="EVD-8839"),
        FingerprintDifference(session_id=sess1.id, dimension="network", change_type="ADDED", item_path="185.220.101.47:443 (TLS)", item_type="Network Endpoint", baseline_value=None, observed_value="Periodic outbound beacon (60s)", description="Unrecognized external IP endpoint contacted every 60s.", severity="MEDIUM", evidence_ref="EVD-8840"),
        FingerprintDifference(session_id=sess1.id, dimension="process", change_type="MODIFIED", item_path="/bin/sh -c curl -s ...", item_type="Child Process", baseline_value="No shell invocation", observed_value="Child shell spawn on daemon init", description="Child shell invocation observed during daemon startup.", severity="HIGH", evidence_ref="EVD-8836"),
        FingerprintDifference(session_id=sess1.id, dimension="config", change_type="MODIFIED", item_path="etc/vaultsync/daemon.conf", item_type="Configuration", baseline_value="poll_interval=3600", observed_value="poll_interval=60", baseline_hash=_h("daemon_conf_4.1.8"), observed_hash=_h("daemon_conf_4.2.1"), description="Polling interval reduced from 3600s to 60s.", severity="LOW", evidence_ref="EVD-8838"),
        FingerprintDifference(session_id=sess1.id, dimension="process", change_type="UNCHANGED", item_path="/var/run/vaultsync.sock (0600)", item_type="IPC Socket", baseline_value="0600 · Verified", observed_value="0600 · Identical", baseline_hash=_h("vaultsync_sock_same"), observed_hash=_h("vaultsync_sock_same"), description="IPC socket permissions and descriptor match baseline.", severity="INFO"),
        FingerprintDifference(session_id=sess1.id, dimension="file_integrity", change_type="REMOVED", item_path="/lib/libvault_legacy_compat.dylib", item_type="Shared Library", baseline_value="144,200 bytes · Signed", observed_value=None, baseline_hash=_h("legacy_compat"), observed_hash=None, description="Legacy compatibility library removed in v4.2.1.", severity="LOW"),
    ]
    db.add_all(diffs)

    # 10. Evidence Records + Chain of Custody
    ev_specs = [
        ("EVD-8841", "macOS Launchd Indexer (DEMO)", "Persistence", "Plist Entry", "DEMO", "FLAGGED", _h("helper_plist_4.2.1"), "New LaunchAgent plist registered: com.vaultsync.helper.plist", app1.id, sess1.id, "ALT-2091", "INC-408", {"ProgramArguments": ["/usr/local/bin/vs_telemetry_sync", "--daemon"], "RunAtLoad": True, "KeepAlive": True}),
        ("EVD-8840", "Network Telemetry Export (DEMO)", "Network", "TLS Session Log", "DEMO", "CORRELATED", _h("net_beacon_8840"), "Outbound TLS beacon to 185.220.101.47:443", app1.id, sess1.id, "ALT-2093", "INC-408", {"dst_ip": "185.220.101.47", "port": 443, "protocol": "TLS", "interval_s": 60}),
        ("EVD-8839", "Static Binary Inspector (DEMO)", "File Integrity", "Executable Artifact", "IMPORTED", "MODIFIED", _h("vs_telemetry_sync_4.2.1"), "Unsigned Mach-O helper binary vs_telemetry_sync added to bundle", app1.id, sess1.id, "ALT-2092", "INC-408", {"path": "/usr/local/bin/vs_telemetry_sync", "size_bytes": 312400}),
        ("EVD-8838", "Config Snapshot Collector (DEMO)", "Configuration", "Config File", "DEMO", "MODIFIED", _h("daemon_conf_4.2.1"), "daemon.conf polling interval lowered from 3600s to 60s", app1.id, sess1.id, None, None, {"key": "poll_interval", "baseline": 3600, "observed": 60}),
        ("EVD-8837", "Launchd Config Diff (DEMO)", "Persistence", "Plist Diff", "DEMO", "MODIFIED", _h("main_plist_4.2.1"), "KeepAlive changed from false to true on com.vaultsync.main.plist", app1.id, sess1.id, "ALT-2091", "INC-408", {"key": "KeepAlive", "baseline": False, "observed": True}),
        ("EVD-8836", "Process Audit Stream (DEMO)", "Process", "Process Trace", "DEMO", "FLAGGED", _h("proc_spawn_8836"), "Child shell invocation /bin/sh -c observed during daemon startup", app1.id, sess1.id, None, "INC-408", {"parent": "vaultsyncd", "command": "/bin/sh -c curl -s ..."}),
        ("EVD-8835", "Code Signature Parser (DEMO)", "Signature", "Certificate Chain", "DEMO", "MODIFIED", _h("sig_4.2.1"), "Leaf certificate replaced with unverified CN=VS-Temp-2026", app1.id, sess1.id, "ALT-2092", "INC-408", {"baseline_cn": "VaultSync Systems Root", "observed_cn": "CN=VS-Temp-2026"}),
        ("EVD-8834", "Endpoint Snapshot (DEMO)", "Signature", "Binary Check", "LIVE", "UNSIGNED", _h("pulse_bin_1.4"), "PulseAudio Relay v1.4.0 binary lacks verifiable signature", app2.id, sess2.id, None, "INC-405", {"note": "Simulated LIVE badge for design parity (DEMO record)"}),
    ]
    for code, src, cat, etype, mode, status, sha, desc, aid, sid, alrt, inc, meta in ev_specs:
        ev = EvidenceRecord(
            evidence_code=code, source=src, category=cat, evidence_type=etype,
            collection_mode=mode, status=status, sha256=sha, description=desc,
            metadata_json=meta, application_id=aid, session_id=sid,
            related_alert_code=alrt, related_incident_code=inc,
            collected_at=_ts(0.2), imported_at=_ts(0.18), analyst_email=admin_email,
        )
        db.add(ev)
        db.flush()
        db.add(EvidenceCustodyRecord(
            evidence_id=ev.id, action="INITIAL_COLLECTION", actor_id=admin.id,
            actor_email=admin_email, collection_method=f"{mode} Read-Only Capture",
            integrity_status="VERIFIED", sha256_snapshot=sha,
            notes="Original evidence digest recorded on ingestion (immutable chain entry).",
            created_at=_ts(0.18),
        ))

    # 11. Event Import Batches & Security Events (SIEM)
    b1 = EventImportBatch(batch_code="IMP-2026-01", filename="soc_events_dec21.jsonl", file_format="JSONL", collection_mode="DEMO", total_rows=1421, parsed_rows=1420, failed_rows=1, duplicate_rows=0, error_details_json=[{"line": 412, "file": "soc_events_dec21.jsonl", "reason": 'Line 412 in edge_ingest_02.jsonl: Missing required field "event_type". Raw payload quarantined for manual review.'}], imported_by=admin_email, created_at=_ts(1.2))
    b2 = EventImportBatch(batch_code="IMP-2026-02", filename="endpoint_net_v4.csv", file_format="CSV", collection_mode="DEMO", total_rows=890, parsed_rows=890, failed_rows=0, duplicate_rows=0, error_details_json=[], imported_by=admin_email, created_at=_ts(3.0))
    db.add_all([b1, b2])
    db.flush()

    ev_rows = [
        ("EVT-9001", _ts(0.08), "NET_OUTBOUND", "network", "edge_ingest_02.jsonl", "VaultSync Daemon", app1.id, "10.42.8.114", "185.220.101.47", 443, "TCP", "ALLOWED", "HIGH", "Outbound TLS beacon every 60s to unrecognized endpoint 185.220.101.47:443.", "PARSED", None, "EVD-8840", b1.id),
        ("EVT-9002", _ts(0.10), "PROC_SPAWN", "process", "endpoint_audit.jsonl", "VaultSync Daemon", app1.id, "10.42.8.114", None, None, None, "FLAGGED", "HIGH", "Background daemon spawned child shell /bin/sh -c during initialization.", "PARSED", None, "EVD-8836", b1.id),
        ("EVT-9003", _ts(0.12), "PERSIST_ADD", "persistence", "launchd_monitor.jsonl", "VaultSync Daemon", app1.id, "10.42.8.114", None, None, None, "FLAGGED", "CRITICAL", "New LaunchAgent registered: /Library/LaunchAgents/com.vaultsync.helper.plist.", "PARSED", None, "EVD-8841", b1.id),
        ("EVT-9004", _ts(0.15), "SIG_MISMATCH", "signature", "codesign_check.jsonl", "VaultSync Daemon", app1.id, "10.42.8.114", None, None, None, "FLAGGED", "HIGH", "Signing certificate changed from VaultSync Systems Root to CN=VS-Temp-2026.", "PARSED", None, "EVD-8835", b1.id),
        ("EVT-9005", _ts(1.38), "MALFORMED_ROW", "general", "edge_ingest_02.jsonl", "edge_ingest_02.jsonl", None, None, None, None, None, "DROPPED", "WARNING", 'Line 412 in edge_ingest_02.jsonl: Missing required field "event_type". Raw payload quarantined for manual review.', "ERR_SCHEMA", 'Missing required field "event_type"', None, b1.id),
        ("EVT-9006", _ts(2.4), "NET_OUTBOUND", "network", "endpoint_net_v4.csv", "PulseAudio Relay Service", app2.id, "10.42.8.119", "185.220.101.47", 443, "HTTPS", "FLAGGED", "HIGH", "Repeated outbound connection from unsigned PulseAudio Relay binary.", "PARSED", None, "EVD-8834", b2.id),
        ("EVT-9007", _ts(4.1), "NET_OUTBOUND", "network", "endpoint_net_v4.csv", "Kestrel Telemetry Agent", app3.id, "10.42.8.120", "api.kestrelsec.io", 443, "HTTPS", "ALLOWED", "INFO", "Scheduled baseline telemetry upload to allowlisted vendor endpoint.", "PARSED", None, None, b2.id),
    ]
    for ecode, ets, etype, ecat, esrc, eapp, aid, sip, dip, port, proto, res, sev, desc, pstat, err, eref, bid in ev_rows:
        db.add(SecurityEvent(
            event_code=ecode, timestamp=ets, event_type=etype, category=ecat, source=esrc,
            application_name=eapp, application_id=aid, src_ip=sip, dst_ip=dip, port=port,
            protocol=proto, result=res, severity=sev, description=desc, parsing_status=pstat,
            error_reason=err, evidence_ref=eref, import_batch_id=bid, collection_mode="DEMO",
        ))

    # 12. Incidents
    inc1 = Incident(
        incident_code="INC-408",
        title="VaultSync Persistence & Outbound Beacon",
        description="Correlated LaunchAgent persistence addition (EVD-8841), certificate chain divergence (EVD-8835), unsigned helper binary (EVD-8839), and outbound beacon to 185.220.101.47:443 (EVD-8840).",
        severity="CRITICAL",
        status="INVESTIGATING",
        assigned_to_id=admin.id,
        assigned_analyst_name=admin.full_name,
        application_id=app1.id,
        evidence_refs_json=["EVD-8841", "EVD-8840", "EVD-8839", "EVD-8835"],
        response_actions_json=[
            {"id": "act-1", "label": "Block 185.220.101.47 at perimeter", "completed": True},
            {"id": "act-2", "label": "Revoke VaultSync v4.2.1 cert", "completed": True},
            {"id": "act-3", "label": "Roll back endpoints to v4.1.8", "completed": False},
            {"id": "act-4", "label": "Capture volatile memory dump", "completed": False},
        ],
        collection_mode="DEMO",
        created_at=_ts(0.15),
    )
    inc2 = Incident(
        incident_code="INC-405",
        title="PulseAudio Unsigned Binary Execution",
        description="Unsigned PulseAudio Relay Service v1.4.0 exhibited elevated drift score (84/100) and outbound egress to shared external IP.",
        severity="HIGH",
        status="CONTAINED",
        assigned_to_id=analyst.id if analyst else admin.id,
        assigned_analyst_name="Marcus Chen",
        application_id=app2.id,
        evidence_refs_json=["EVD-8834"],
        response_actions_json=[
            {"id": "act-1", "label": "Isolate affected host segment", "completed": True},
            {"id": "act-2", "label": "Verify release signature provenance", "completed": True},
        ],
        collection_mode="DEMO",
        created_at=_ts(3.2),
    )
    db.add_all([inc1, inc2])
    db.flush()

    db.add(InvestigationNote(incident_id=inc1.id, author_id=admin.id, author_name=admin.full_name, content="Confirmed persistence plist points to unsigned helper vs_telemetry_sync. Escalated to INC-408.", created_at=_ts(0.05)))

    # 13. Findings & Alerts
    f1 = Finding(finding_code="FND-2091", session_id=sess1.id, application_id=app1.id, rule_code="CE-PER-014", category="persistence", severity="CRITICAL", title="Unauthorized LaunchAgent Persistence Added", description="Observed version registers /Library/LaunchAgents/com.vaultsync.helper.plist with RunAtLoad=true pointing to an unsigned helper binary.", reason="VaultSync Daemon v4.2.1 registered com.vaultsync.helper.plist with RunAtLoad=true; absent from baseline v4.1.8.", recommended_action="Review and remove unauthorized LaunchAgent plist; restore signed baseline v4.1.8.", evidence_refs_json=["EVD-8841"], mitre_technique="T1543.001", mitre_rationale="LaunchAgent registration matches T1543.001 persistence pattern.", collection_mode="DEMO")
    f2 = Finding(finding_code="FND-2092", session_id=sess1.id, application_id=app1.id, rule_code="CE-SIG-003", category="signature", severity="HIGH", title="Signing Certificate Chain Divergence", description="4 core libraries modified; signing certificate changed from VaultSync Systems Root to unverified CN=VS-Temp-2026.", reason="Leaf certificate replaced with unverified CN=VS-Temp-2026.", recommended_action="Verify release provenance with publisher before authorizing deployment.", evidence_refs_json=["EVD-8835", "EVD-8839"], mitre_technique="T1036.005", mitre_rationale="Unverified signing cert diverges from baseline publisher identity.", collection_mode="DEMO")
    f3 = Finding(finding_code="FND-2093", session_id=sess1.id, application_id=app1.id, rule_code="CE-NET-022", category="network", severity="MEDIUM", title="Unlisted Outbound Beacon Endpoint", description="Periodic outbound TLS connections to 185.220.101.47:443 observed every 60 seconds.", reason="Destination IP absent from baseline network allowlist.", recommended_action="Investigate egress destination and inspect firewall logs.", evidence_refs_json=["EVD-8840"], mitre_technique="T1071.001", mitre_rationale="Periodic HTTPS/TLS egress matches T1071.001 indicators.", collection_mode="DEMO")
    f4 = Finding(finding_code="FND-2094", session_id=sess1.id, application_id=app1.id, rule_code="CE-CFG-005", category="config", severity="LOW", title="Telemetry Polling Interval Reduced", description="daemon.conf poll_interval reduced from 3600s to 60s relative to baseline.", reason="Configuration key delta detected in etc/vaultsync/daemon.conf.", recommended_action="Confirm whether accelerated polling was authorized by change management.", evidence_refs_json=["EVD-8838"], mitre_technique="T1562", mitre_rationale="Configuration shift alters telemetry behaviour relative to baseline.", collection_mode="DEMO")
    db.add_all([f1, f2, f3, f4])
    db.flush()

    db.add_all([IncidentFinding(incident_id=inc1.id, finding_id=f1.id), IncidentFinding(incident_id=inc1.id, finding_id=f2.id), IncidentFinding(incident_id=inc1.id, finding_id=f3.id)])

    db.add_all([
        Alert(alert_code="ALT-2091", finding_id=f1.id, application_id=app1.id, rule_code="CE-PER-014", category="persistence", severity="CRITICAL", title="Unauthorized LaunchAgent Persistence Added", description=f1.description, detection_reason=f1.reason, recommended_action=f1.recommended_action, evidence_refs_json=["EVD-8841"], status="INVESTIGATING", assigned_to_id=admin.id, assigned_analyst_name=admin.full_name, analyst_note="Confirmed persistence plist points to unsigned helper vs_telemetry_sync. Escalated to INC-408.", incident_id=inc1.id, collection_mode="DEMO", created_at=_ts(0.05)),
        Alert(alert_code="ALT-2092", finding_id=f2.id, application_id=app1.id, rule_code="CE-SIG-003", category="signature", severity="HIGH", title="Signing Certificate Chain Divergence", description=f2.description, detection_reason=f2.reason, recommended_action=f2.recommended_action, evidence_refs_json=["EVD-8835", "EVD-8839"], status="TRIAGED", assigned_to_id=analyst.id if analyst else admin.id, assigned_analyst_name="Marcus Chen", analyst_note="Pending vendor verification.", incident_id=inc1.id, collection_mode="DEMO", created_at=_ts(0.09)),
        Alert(alert_code="ALT-2093", finding_id=f3.id, application_id=app1.id, rule_code="CE-NET-022", category="network", severity="MEDIUM", title="Periodic Outbound Beacon to 185.220.101.47", description=f3.description, detection_reason=f3.reason, recommended_action=f3.recommended_action, evidence_refs_json=["EVD-8840"], status="OPEN", assigned_to_id=admin.id, assigned_analyst_name=admin.full_name, incident_id=inc1.id, collection_mode="DEMO", created_at=_ts(0.11)),
        Alert(alert_code="ALT-2094", finding_id=f4.id, application_id=app1.id, rule_code="CE-CFG-005", category="config", severity="LOW", title="Polling Interval Threshold Drop", description=f4.description, detection_reason=f4.reason, recommended_action=f4.recommended_action, evidence_refs_json=["EVD-8838"], status="OPEN", collection_mode="DEMO", created_at=_ts(0.12)),
    ])

    # 14. Network Indicators
    db.add_all([
        NetworkIndicator(indicator_code="NET-301", value="185.220.101.47", indicator_type="IP", protocol="HTTPS", port=443, application_id=app1.id, application_name="VaultSync Daemon", first_seen=_ts(0.1), last_seen=_ts(0.02), event_count=14, source_event_code="EVT-9001", related_alert_codes_json=["CE-NET-022"], review_status="UNTRUSTED EGRESS", analyst_notes="Shared egress across VaultSync v4.2.1 and PulseAudio v1.4.0.", collection_mode="DEMO"),
        NetworkIndicator(indicator_code="NET-302", value="telemetry-sync.cloud-edge.net", indicator_type="DOMAIN", protocol="TLS", port=8443, application_id=app1.id, application_name="VaultSync Daemon", first_seen=_ts(2.5), last_seen=_ts(0.6), event_count=8, source_event_code="EVT-9001", related_alert_codes_json=["CE-NET-022"], review_status="REVIEW REQUIRED", analyst_notes="Unlisted domain observed in telemetry config.", collection_mode="DEMO"),
        NetworkIndicator(indicator_code="NET-303", value="api.kestrelsec.io", indicator_type="DOMAIN", protocol="HTTPS", port=443, application_id=app3.id, application_name="Kestrel Telemetry Agent", first_seen=_ts(24 * 50), last_seen=_ts(0.01), event_count=412, source_event_code="EVT-9007", related_alert_codes_json=[], review_status="ALLOWLISTED", analyst_notes="Verified vendor telemetry endpoint.", collection_mode="DEMO"),
    ])

    # 15. Forensic Timeline Events
    db.add_all([
        ForensicTimelineEvent(timestamp=_ts(0.0), category="incident", source_ref="INC-408", title="Dr. Elena Vance initiated host isolation on endpoint 10.42.8.114", description="Escalated VaultSync Daemon v4.2.1 investigation to active containment planning.", severity="CRITICAL", actor=admin.full_name, application_id=app1.id, session_id=sess1.id, incident_id=inc1.id, collection_mode="DEMO"),
        ForensicTimelineEvent(timestamp=_ts(0.05), category="alert", source_ref="CE-PER-014", title="Rule CE-PER-014 triggered on VaultSync Daemon v4.2.1", description="New LaunchAgent com.vaultsync.helper.plist registered with RunAtLoad=true.", severity="CRITICAL", actor="Detection Engine", application_id=app1.id, session_id=sess1.id, incident_id=inc1.id, collection_mode="DEMO"),
        ForensicTimelineEvent(timestamp=_ts(0.09), category="evidence", source_ref="EVD-8839", title="Code signature chain mismatch detected (EVD-8839)", description="Certificate subject changed to unverified CN=VS-Temp-2026.", severity="WARNING", actor="Signature Parser", application_id=app1.id, session_id=sess1.id, incident_id=inc1.id, collection_mode="DEMO"),
        ForensicTimelineEvent(timestamp=_ts(0.11), category="network", source_ref="EVD-8840", title="Outbound TLS beacon to 185.220.101.47:443 correlated with LaunchAgent", description="Unlisted external endpoint contacted every 60s.", severity="WARNING", actor="SIEM Correlator", application_id=app1.id, session_id=sess1.id, incident_id=inc1.id, collection_mode="DEMO"),
        ForensicTimelineEvent(timestamp=_ts(1.5), category="incident", source_ref="INC-408", title="Dr. Elena Vance escalated INC-408 to Investigating", description="Correlated evidence references attached to investigation dossier.", severity="INFO", actor=admin.full_name, application_id=app1.id, session_id=sess1.id, incident_id=inc1.id, collection_mode="DEMO"),
    ])

    # 16. Reports
    db.add_all([
        Report(report_code="RPT-901", report_type="BDF Comparison Report", title="VaultSync Daemon v4.1.8 vs v4.2.1", available_formats_json=["PDF", "CSV", "JSON"], primary_format="PDF", application_id=app1.id, session_id=sess1.id, generated_by=admin.full_name, collection_mode="DEMO", summary_text="Behavioural Drift Score: 68 / 100. Primary drivers: Startup/Persistence (+22 pts), File Integrity (+18 pts), Network Indicators (+11 pts).", evidence_refs_json=["EVD-8841", "EVD-8840", "EVD-8839", "EVD-8835"], created_at=_ts(0.05)),
        Report(report_code="RPT-899", report_type="Incident Investigation Report", title="INC-408 Containment & Evidence Dossier", available_formats_json=["PDF", "JSON"], primary_format="PDF", application_id=app1.id, incident_id=inc1.id, generated_by=admin.full_name, collection_mode="DEMO", summary_text="Active incident dossier covering VaultSync persistence and outbound beacon indicators.", evidence_refs_json=["EVD-8841", "EVD-8840", "EVD-8839", "EVD-8835"], created_at=_ts(0.02)),
        Report(report_code="RPT-894", report_type="Software Inspection Report", title="PulseAudio Relay v1.4.0 Static Audit", available_formats_json=["PDF", "CSV"], primary_format="PDF", application_id=app2.id, session_id=sess2.id, generated_by="Marcus Chen", collection_mode="DEMO", summary_text="Static read-only inspection flagging unsigned binary drift (BDF 84/100).", evidence_refs_json=["EVD-8834"], created_at=_ts(2.6)),
        Report(report_code="RPT-890", report_type="Security Event Report", title="24-Hour SIEM Correlation Digest", available_formats_json=["CSV", "JSON"], primary_format="CSV", generated_by="Automated", collection_mode="DEMO", summary_text="Aggregated SIEM event log digest including malformed row quarantine details.", evidence_refs_json=["EVD-8840"], created_at=_ts(19.75)),
    ])

    # 17. Audit Logs (Append-only)
    db.add_all([
        AuditLog(audit_code="AUD-9923", actor_id=admin.id, actor_email=admin.email, actor_name=admin.full_name, action="INCIDENT.ESCALATE", target_entity="incident", target_id="INC-408", source_ip="10.42.8.10", result="SUCCESS", metadata_json={"new_status": "INVESTIGATING"}, created_at=_ts(0.01)),
        AuditLog(audit_code="AUD-9922", actor_id=admin.id, actor_email=admin.email, actor_name=admin.full_name, action="ANALYSIS.START", target_entity="analysis_session", target_id="BDF-2026-091", source_ip="10.42.8.10", result="SUCCESS", metadata_json={"app": "APP-1042"}, created_at=_ts(0.05)),
        AuditLog(audit_code="AUD-9921", actor_id=analyst.id if analyst else None, actor_email="analyst@codeeye.local", actor_name="Marcus Chen", action="AUTH.LOGIN_RETRY", target_entity="auth", target_id="AUD-9921", source_ip="10.42.9.44", result="DENIED", metadata_json={"reason": "Invalid credentials attempt (DEMO)"}, created_at=_ts(3.0)),
    ])

    db.commit()
