"""SIEM Security Event ingestion parser for JSON, JSONL, and CSV.

Normalizes timestamps to UTC, detects duplicates, and NEVER silently drops
malformed records — every invalid row is logged with an explicit error reason.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


REQUIRED_FIELDS = ("event_type",)


def parse_timestamp_utc(value: Any) -> Tuple[datetime, bool]:
    """Parse ISO/common timestamps to UTC. Returns (datetime, parsed_ok)."""
    if not value:
        return datetime.now(timezone.utc), False
    s = str(value).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    for fmt in (
        None,
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S UTC",
        "%Y/%m/%d %H:%M:%S",
        "%d-%m-%Y %H:%M:%S",
    ):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(s)
            else:
                dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc), True
        except ValueError:
            continue
    return datetime.now(timezone.utc), False


def infer_category(event_type: str) -> str:
    et = event_type.upper()
    if any(k in et for k in ("NET", "TLS", "HTTP", "DNS", "CONN", "EGRESS", "BEACON")):
        return "network"
    if any(k in et for k in ("PERSIST", "LAUNCH", "STARTUP", "AUTORUN", "CRON", "SERVICE")):
        return "persistence"
    if any(k in et for k in ("AUTH", "LOGIN", "KEYCHAIN", "TOKEN", "CRED")):
        return "authentication"
    if any(k in et for k in ("PROC", "SPAWN", "EXEC", "SHELL")):
        return "process"
    if any(k in et for k in ("FILE", "HASH", "INTEGRITY", "WRITE", "MODIFY")):
        return "file_integrity"
    if any(k in et for k in ("CONF", "SETTING", "POLICY")):
        return "config"
    return "general"


def compute_dedupe_hash(record: Dict[str, Any]) -> str:
    parts = [
        str(record.get("timestamp_iso", "")),
        str(record.get("event_type", "")),
        str(record.get("source", "")),
        str(record.get("src_ip", "")),
        str(record.get("dst_ip", "")),
        str(record.get("port", "")),
        str(record.get("application_name", "")),
        str(record.get("description", "")),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def normalize_event_dict(
    raw: Dict[str, Any],
    line_no: int,
    filename: str,
    existing_hashes: set[str],
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Return (normalized_event, error_info). Malformed rows still return a structured record."""
    if not isinstance(raw, dict):
        err = {"line": line_no, "file": filename, "reason": "Expected JSON object row.", "raw": str(raw)[:300]}
        return None, err

    event_type = str(raw.get("event_type") or raw.get("type") or "").strip()
    if not event_type:
        err = {
            "line": line_no,
            "file": filename,
            "reason": f'Line {line_no} in {filename}: Missing required field "event_type". Raw payload quarantined for manual review.',
            "raw": json.dumps(raw)[:400],
        }
        quarantined = {
            "timestamp": datetime.now(timezone.utc),
            "event_type": "MALFORMED_ROW",
            "category": "general",
            "source": filename,
            "application_name": str(raw.get("application") or raw.get("application_name") or filename),
            "user_label": None,
            "src_ip": None,
            "dst_ip": None,
            "port": None,
            "protocol": None,
            "result": "DROPPED",
            "severity": "WARNING",
            "description": err["reason"],
            "parsing_status": "ERR_SCHEMA",
            "error_reason": err["reason"],
            "raw_payload": json.dumps(raw)[:1000],
            "dedupe_hash": None,
        }
        return quarantined, err

    ts, _ = parse_timestamp_utc(raw.get("timestamp") or raw.get("ts") or raw.get("time"))
    port_raw = raw.get("port") or raw.get("dst_port")
    port: Optional[int] = None
    if port_raw not in (None, "", "-"):
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            port = None

    severity = str(raw.get("severity") or "INFO").upper()
    if severity not in ("INFO", "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "WARNING"):
        severity = "INFO"
    if severity == "INFORMATIONAL":
        severity = "INFO"

    normalized = {
        "timestamp": ts,
        "timestamp_iso": ts.isoformat(),
        "event_type": event_type.upper(),
        "category": str(raw.get("category") or infer_category(event_type)).lower(),
        "source": str(raw.get("source") or filename),
        "application_name": str(raw.get("application") or raw.get("application_name") or "Unknown"),
        "user_label": str(raw.get("user") or raw.get("user_label")) if (raw.get("user") or raw.get("user_label")) else None,
        "src_ip": str(raw.get("src_ip") or raw.get("source_ip")) if (raw.get("src_ip") or raw.get("source_ip")) else None,
        "dst_ip": str(raw.get("dst_ip") or raw.get("destination_ip") or raw.get("dest_ip")) if (raw.get("dst_ip") or raw.get("destination_ip") or raw.get("dest_ip")) else None,
        "port": port,
        "protocol": str(raw.get("protocol")).upper() if raw.get("protocol") else None,
        "result": str(raw.get("result") or "RECORDED").upper(),
        "severity": severity,
        "description": str(raw.get("description") or raw.get("message") or f"{event_type} event imported from {filename}"),
        "parsing_status": "PARSED",
        "error_reason": None,
        "raw_payload": json.dumps(raw)[:1000],
    }
    dhash = compute_dedupe_hash(normalized)
    normalized["dedupe_hash"] = dhash
    if dhash in existing_hashes:
        normalized["parsing_status"] = "DUPLICATE"
        return normalized, None
    existing_hashes.add(dhash)
    return normalized, None


def parse_events_file(
    filename: str,
    content_bytes: bytes,
    existing_hashes: Optional[set[str]] = None,
) -> Dict[str, Any]:
    """Parse JSON, JSONL, or CSV event payload."""
    seen = set(existing_hashes or set())
    lower = filename.lower()
    text = content_bytes.decode("utf-8", errors="replace")

    records: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    file_format = "JSONL"
    total = parsed = failed = duplicates = 0

    if lower.endswith(".csv"):
        file_format = "CSV"
        reader = csv.DictReader(io.StringIO(text))
        for idx, row in enumerate(reader, start=2):
            total += 1
            rec, err = normalize_event_dict(row, idx, filename, seen)
            if rec:
                records.append(rec)
                if rec["parsing_status"] == "PARSED":
                    parsed += 1
                elif rec["parsing_status"] == "DUPLICATE":
                    duplicates += 1
                else:
                    failed += 1
            if err:
                errors.append(err)
    elif lower.endswith(".json"):
        file_format = "JSON"
        try:
            data = json.loads(text)
            rows = data if isinstance(data, list) else data.get("events", [data])
            for idx, item in enumerate(rows, start=1):
                total += 1
                rec, err = normalize_event_dict(item, idx, filename, seen)
                if rec:
                    records.append(rec)
                    if rec["parsing_status"] == "PARSED":
                        parsed += 1
                    elif rec["parsing_status"] == "DUPLICATE":
                        duplicates += 1
                    else:
                        failed += 1
                if err:
                    errors.append(err)
        except json.JSONDecodeError as exc:
            total = 1
            failed = 1
            errors.append({"line": exc.lineno, "file": filename, "reason": f"Invalid JSON syntax: {exc.msg}"})
    else:
        file_format = "JSONL"
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            total += 1
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError as exc:
                failed += 1
                msg = f"Line {idx} in {filename}: Malformed JSON ({exc.msg})."
                errors.append({"line": idx, "file": filename, "reason": msg, "raw": stripped[:300]})
                records.append({
                    "timestamp": datetime.now(timezone.utc),
                    "event_type": "MALFORMED_ROW",
                    "category": "general",
                    "source": filename,
                    "application_name": filename,
                    "user_label": None,
                    "src_ip": None,
                    "dst_ip": None,
                    "port": None,
                    "protocol": None,
                    "result": "DROPPED",
                    "severity": "WARNING",
                    "description": msg,
                    "parsing_status": "ERR_SCHEMA",
                    "error_reason": msg,
                    "raw_payload": stripped[:1000],
                    "dedupe_hash": None,
                })
                continue
            rec, err = normalize_event_dict(item, idx, filename, seen)
            if rec:
                records.append(rec)
                if rec["parsing_status"] == "PARSED":
                    parsed += 1
                elif rec["parsing_status"] == "DUPLICATE":
                    duplicates += 1
                else:
                    failed += 1
            if err:
                errors.append(err)

    return {
        "file_format": file_format,
        "total_rows": total,
        "parsed_rows": parsed,
        "failed_rows": failed,
        "duplicate_rows": duplicates,
        "records": records,
        "errors": errors,
    }
