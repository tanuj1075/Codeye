from __future__ import annotations

import hashlib
import io
import json
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Ensure backend/ is importable and use an isolated test DB
BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

TEST_DB_PATH = BACKEND_ROOT.parent / "storage" / "test_codeeye.db"
if TEST_DB_PATH.exists():
    TEST_DB_PATH.unlink()

os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["SEED_DEMO_DATA"] = "true"

from app.core.security import hash_password, verify_password  # noqa: E402
from app.engines.bdf import compute_bdf_score, validate_weights  # noqa: E402
from app.engines.inspection import compare_file_sets, inspect_uploaded_bytes, sanitize_filename  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_health_and_seeded_demo_data(client: TestClient):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    token = _login(client, "admin@codeeye.local", "CodeEye@123")
    headers = {"Authorization": f"Bearer {token}"}

    dash = client.get("/api/dashboard/summary", headers=headers)
    assert dash.status_code == 200
    data = dash.json()
    assert data["kpis"]["applications"] >= 5
    assert data["featured_bdf"]["session_code"] == "BDF-2026-091"
    assert data["featured_bdf"]["bdf_score"] == 68.0


def test_password_hashing_and_role_permissions(client: TestClient):
    pw = "ForensicPass!2026"
    hashed = hash_password(pw)
    assert hashed != pw
    assert verify_password(pw, hashed)
    assert not verify_password("WrongPass", hashed)

    # Viewer cannot mutate applications, rules, or settings
    viewer_token = _login(client, "viewer@codeeye.local", "Viewer@123")
    v_headers = {"Authorization": f"Bearer {viewer_token}"}

    res_create_app = client.post("/api/applications", json={"name": "ViewerTestApp"}, headers=v_headers)
    assert res_create_app.status_code == 403

    res_users = client.post("/api/users", json={
        "email": "x@codeeye.local", "full_name": "X", "role": "ANALYST", "password": "Password123"
    }, headers=v_headers)
    assert res_users.status_code == 403

    # Analyst can create app, cannot edit admin settings
    analyst_token = _login(client, "analyst@codeeye.local", "Analyst@123")
    a_headers = {"Authorization": f"Bearer {analyst_token}"}
    res_settings = client.put("/api/settings", json={"workspace_name": "TEST"}, headers=a_headers)
    assert res_settings.status_code == 403


def test_application_crud_and_versioning(client: TestClient):
    token = _login(client, "admin@codeeye.local", "CodeEye@123")
    headers = {"Authorization": f"Bearer {token}"}

    created = client.post("/api/applications", json={
        "name": "PyTest Telemetry Tool",
        "bundle_id": "org.pytest.telemetry",
        "publisher": "PyTest QA",
        "baseline_version": "v1.0.0",
        "observed_version": "v1.1.0",
    }, headers=headers)
    assert created.status_code == 201
    app_data = created.json()
    app_code = app_data["app_code"]
    assert app_data["signature_status"] == "VERIFICATION UNAVAILABLE"

    detail = client.get(f"/api/applications/{app_code}", headers=headers)
    assert detail.status_code == 200
    assert len(detail.json()["versions"]) == 2

    upd = client.put(f"/api/applications/{app_code}", json={"category": "QA Utility"}, headers=headers)
    assert upd.status_code == 200
    assert upd.json()["category"] == "QA Utility"


def test_safe_inspection_sha256_and_comparison():
    assert ".." not in sanitize_filename("../../etc/passwd")
    payload = b"#!/bin/sh\ncurl -s http://185.220.101.47/ping\nRunAtLoad\n"
    expected_sha = hashlib.sha256(payload).hexdigest()

    meta = inspect_uploaded_bytes(
        filename="../../evil_helper.sh",
        rel_path="../../evil_helper.sh",
        data=payload,
        save_to_disk=False,
    )
    assert meta["sha256"] == expected_sha
    assert meta["is_executable"] is True
    assert meta["signature_status"] == "VERIFICATION UNAVAILABLE"
    assert len(meta["static_indicators"]) >= 1

    base = [{"rel_path": "bin/app", "filename": "app", "size_bytes": 100, "sha256": "aaa", "category": "file_integrity", "executable_format": "ELF"}]
    obs = [
        {"rel_path": "bin/app", "filename": "app", "size_bytes": 120, "sha256": "bbb", "category": "file_integrity", "executable_format": "ELF", "is_executable": True},
        {"rel_path": "LaunchAgents/new.plist", "filename": "new.plist", "size_bytes": 50, "sha256": "ccc", "category": "persistence", "executable_format": "XML"},
    ]
    diffs = compare_file_sets(base, obs)
    types = {d["item_path"]: d["change_type"] for d in diffs}
    assert types["bin/app"] == "MODIFIED"
    assert types["LaunchAgents/new.plist"] == "ADDED"


def test_bdf_weights_validation_and_score_formula():
    ok, _ = validate_weights({"file_integrity": 25, "persistence": 25, "process": 15, "network": 15, "signature": 10, "config": 10})
    assert ok is True

    bad_ok, msg = validate_weights({"file_integrity": 30, "persistence": 25, "process": 15, "network": 15, "signature": 10, "config": 10})
    assert bad_ok is False
    assert "100%" in msg

    diffs = [
        {"dimension": "persistence", "change_type": "ADDED", "severity": "CRITICAL"},
        {"dimension": "file_integrity", "change_type": "MODIFIED", "severity": "HIGH"},
    ]
    bdf = compute_bdf_score(diffs)
    assert 0 <= bdf["total_score"] <= 100
    assert "NOT malware probability" in bdf["disclaimer"]


def test_upload_analysis_and_reports_end_to_end(client: TestClient):
    token = _login(client, "admin@codeeye.local", "CodeEye@123")
    headers = {"Authorization": f"Bearer {token}"}

    # Upload a harmless test artifact
    content = b'{"RunAtLoad": true, "KeepAlive": true, "poll_interval": 30}\n'
    up = client.post(
        "/api/inspection/upload",
        files=[("files", ("test_agent.plist", io.BytesIO(content), "application/xml"))],
        headers=headers,
    )
    assert up.status_code == 200
    up_item = up.json()["items"][0]
    assert up_item["sha256"] == hashlib.sha256(content).hexdigest()

    # Run analysis on APP-1042
    apps = client.get("/api/applications?q=APP-1042", headers=headers).json()["items"]
    app_id = apps[0]["id"]
    run = client.post("/api/analysis", json={"application_id": app_id}, headers=headers)
    assert run.status_code == 202
    session_code = run.json()["session_code"]

    # FastAPI TestClient executes BackgroundTasks synchronously before returning
    prog = client.get(f"/api/analysis/{session_code}/progress", headers=headers)
    assert prog.status_code == 200
    assert prog.json()["status"] == "COMPLETED"
    assert prog.json()["progress_pct"] == 100

    bdf_res = client.get(f"/api/analysis/{session_code}/bdf", headers=headers)
    assert bdf_res.status_code == 200
    assert bdf_res.json()["total_score"] >= 0

    # Generate & download PDF, CSV, JSON reports
    for fmt, prefix in [("PDF", b"%PDF"), ("CSV", b"Report Code"), ("JSON", b"{")]:
        dl = client.get(f"/api/reports/RPT-901/download?format={fmt}", headers=headers)
        assert dl.status_code == 200
        assert dl.content.startswith(prefix)


def test_event_import_malformed_handling_rules_and_incidents(client: TestClient):
    token = _login(client, "admin@codeeye.local", "CodeEye@123")
    headers = {"Authorization": f"Bearer {token}"}

    jsonl = "\n".join([
        json.dumps({"timestamp": "2026-12-21T20:00:00Z", "event_type": "NET_OUTBOUND", "application": "VaultSync Daemon", "dst_ip": "198.51.100.42", "port": 8443, "protocol": "TLS", "severity": "HIGH"}),
        json.dumps({"timestamp": "2026-12-21T20:01:00Z", "application": "VaultSync Daemon", "description": "Missing event_type"}),
    ]).encode("utf-8")

    imp = client.post(
        "/api/events/import",
        files={"file": ("pytest_events.jsonl", io.BytesIO(jsonl), "application/jsonl")},
        headers=headers,
    )
    assert imp.status_code == 200
    body = imp.json()
    assert body["parsed_rows"] == 1
    assert body["failed_rows"] == 1
    assert len(body["errors"]) == 1

    # Test rule execution
    test_r = client.post("/api/rules/CE-PER-014/test", headers=headers)
    assert test_r.status_code == 200
    assert test_r.json()["matched"] is True

    # Test incident lifecycle & note
    inc_new = client.post("/api/incidents", json={"title": "PyTest Incident", "severity": "MEDIUM"}, headers=headers)
    assert inc_new.status_code == 201
    inc_code = inc_new.json()["incident_code"]

    inc_upd = client.put(f"/api/incidents/{inc_code}", json={"status": "CONTAINED", "resolution": "Verified harmless"}, headers=headers)
    assert inc_upd.status_code == 200
    assert inc_upd.json()["status"] == "CONTAINED"

    note_res = client.post(f"/api/incidents/{inc_code}/notes", json={"content": "Checked SHA-256 chain."}, headers=headers)
    assert note_res.status_code == 201
    assert len(note_res.json()["notes"]) == 1

    # Audit logs must record actions
    aud = client.get("/api/audit-logs", headers=headers)
    assert aud.status_code == 200
    assert aud.json()["total"] >= 5

    # Settings validation rejects weights != 100%
    bad_set = client.put("/api/settings", json={
        "bdf_weights": {"file_integrity": 10, "persistence": 10, "process": 10, "network": 10, "signature": 10, "config": 10}
    }, headers=headers)
    assert bad_set.status_code == 400
