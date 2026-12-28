"""Modular, explainable detection & correlation engine.

Uses safe JSON condition evaluation — NEVER executes arbitrary Python code.
Supports local IOC matching and optional YARA-compatible scanning.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

# Optional native yara-python support
try:
    import yara  # type: ignore
    YARA_NATIVE_AVAILABLE = True
except ImportError:
    YARA_NATIVE_AVAILABLE = False


MITRE_REFERENCE_MAP: Dict[str, Dict[str, str]] = {
    "T1543.001": {
        "name": "Create or Modify System Process: Launch Agent",
        "rationale": "Mapped when new or modified LaunchAgent/persistence entries are evidenced in baseline comparison.",
    },
    "T1547.001": {
        "name": "Boot or Logon Autostart Execution",
        "rationale": "Mapped when autostart/Run-key persistence indicators appear in inspected artifacts.",
    },
    "T1036.005": {
        "name": "Masquerading: Match Legitimate Name or Location",
        "rationale": "Mapped when executable or library integrity hashes diverge or signature chains change unexpectedly.",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "rationale": "Mapped when shell/interpreter invocation evidence is correlated with a background process.",
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "rationale": "Mapped when imported logs show repeated outbound HTTP/HTTPS/TLS connections to unfamiliar endpoints.",
    },
    "T1110": {
        "name": "Brute Force",
        "rationale": "Mapped when imported authentication logs exhibit repeated failed authentication events.",
    },
    "T1562": {
        "name": "Impair Defenses / Config Tampering",
        "rationale": "Mapped when security-relevant polling or logging configuration values are modified relative to baseline.",
    },
}


def _match_field(record: Dict[str, Any], field: str, op: str, expected: Any) -> bool:
    actual = record.get(field)
    if op == "exists":
        return (actual is not None and actual != "") == bool(expected)
    if op == "eq":
        return str(actual).lower() == str(expected).lower()
    if op == "neq":
        return str(actual).lower() != str(expected).lower()
    if op == "contains":
        return str(expected).lower() in str(actual or "").lower()
    if op == "in":
        return isinstance(expected, list) and str(actual).lower() in [str(x).lower() for x in expected]
    if op == "gte":
        try:
            return float(actual) >= float(expected)
        except (TypeError, ValueError):
            return False
    if op == "lte":
        try:
            return float(actual) <= float(expected)
        except (TypeError, ValueError):
            return False
    return False


def evaluate_rule_conditions(conditions: Dict[str, Any], record: Dict[str, Any]) -> bool:
    """Safely evaluate declarative JSON rule conditions.

    Schema:
      {
        "logic": "ALL" | "ANY",
        "clauses": [
          {"field": "dimension", "op": "eq", "value": "persistence"},
          {"field": "change_type", "op": "in", "value": ["ADDED", "MODIFIED"]}
        ]
      }
    """
    if not isinstance(conditions, dict):
        return False
    clauses = conditions.get("clauses", [])
    if not clauses or not isinstance(clauses, list):
        return False
    logic = str(conditions.get("logic", "ALL")).upper()
    results = []
    for clause in clauses:
        if not isinstance(clause, dict):
            continue
        field = str(clause.get("field", ""))
        op = str(clause.get("op", "eq"))
        value = clause.get("value")
        results.append(_match_field(record, field, op, value))
    if not results:
        return False
    return all(results) if logic == "ALL" else any(results)


def evaluate_rules_against_records(
    rules: List[Dict[str, Any]],
    differences: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Run enabled detection rules across diffs and security events."""
    matches: List[Dict[str, Any]] = []
    candidates: List[Dict[str, Any]] = []

    for d in differences:
        if d.get("change_type") == "UNCHANGED":
            continue
        candidates.append({
            "source_kind": "diff",
            "category": d.get("dimension", ""),
            "dimension": d.get("dimension", ""),
            "change_type": d.get("change_type", ""),
            "item_path": d.get("item_path", ""),
            "description": d.get("description", ""),
            "severity": d.get("severity", "MEDIUM"),
            "evidence_ref": d.get("evidence_ref"),
            "baseline_present": d.get("change_type") != "ADDED",
            "result": d.get("change_type", ""),
        })

    for e in events:
        if e.get("parsing_status") != "PARSED":
            continue
        candidates.append({
            "source_kind": "event",
            "category": e.get("category", ""),
            "dimension": e.get("category", ""),
            "event_type": e.get("event_type", ""),
            "change_type": e.get("event_type", ""),
            "item_path": e.get("dst_ip") or e.get("application_name", ""),
            "description": e.get("description", ""),
            "severity": e.get("severity", "INFO"),
            "evidence_ref": e.get("evidence_ref"),
            "result": e.get("result", ""),
            "port": e.get("port"),
            "protocol": e.get("protocol"),
            "dst_ip": e.get("dst_ip"),
        })

    for rule in rules:
        if not rule.get("enabled", True):
            continue
        conditions = rule.get("conditions_json", {})
        matched_items = [c for c in candidates if evaluate_rule_conditions(conditions, c)]
        if matched_items:
            evidence_refs = sorted({m["evidence_ref"] for m in matched_items if m.get("evidence_ref")})
            mitre_id = rule.get("mitre_technique")
            mitre_info = MITRE_REFERENCE_MAP.get(mitre_id or "", {})
            matches.append({
                "rule_code": rule["rule_code"],
                "rule_name": rule["name"],
                "category": rule["category"],
                "severity": rule["severity"],
                "matched_count": len(matched_items),
                "matched_items": matched_items[:10],
                "reason": (
                    f"Rule {rule['rule_code']} matched {len(matched_items)} record(s): "
                    f"{matched_items[0].get('item_path') or matched_items[0].get('event_type')}."
                ),
                "evidence_refs": evidence_refs,
                "mitre_technique": mitre_id,
                "mitre_rationale": mitre_info.get("rationale") or rule.get("mitre_rationale") or "",
            })
    return matches


def match_iocs(
    iocs: List[Dict[str, Any]],
    hashes: List[str],
    ips: List[str],
    domains: List[str],
) -> List[Dict[str, Any]]:
    """Match extracted indicators against local imported IOC feed (never assumes unknown = malicious)."""
    hash_set = {h.lower() for h in hashes if h}
    ip_set = {i.strip() for i in ips if i}
    domain_set = {d.lower().strip() for d in domains if d}

    hits: List[Dict[str, Any]] = []
    for ioc in iocs:
        if not ioc.get("enabled", True):
            continue
        t = ioc.get("ioc_type", "").upper()
        val = str(ioc.get("value", "")).strip()
        if t == "HASH" and val.lower() in hash_set:
            hits.append({**ioc, "matched_on": val})
        elif t == "IP" and val in ip_set:
            hits.append({**ioc, "matched_on": val})
        elif t == "DOMAIN" and any(val.lower() in d for d in domain_set):
            hits.append({**ioc, "matched_on": val})
    return hits


def scan_bytes_with_yara_rules(data: bytes, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Scan uploaded artifact bytes safely without execution.

    Uses native `yara-python` if installed; otherwise uses a safe, deterministic
    string-literal extractor on rule `strings:` clauses.
    """
    enabled_rules = [r for r in rules if r.get("enabled", True)]
    if not enabled_rules:
        return {"engine": "native" if YARA_NATIVE_AVAILABLE else "safe-pattern-fallback", "matches": []}

    matches: List[Dict[str, Any]] = []
    if YARA_NATIVE_AVAILABLE:
        for r in enabled_rules:
            try:
                compiled = yara.compile(source=r["rule_text"])
                res = compiled.match(data=data)
                if res:
                    matches.append({
                        "rule_name": r["name"],
                        "severity": r.get("severity", "MEDIUM"),
                        "matched_strings": [str(m) for m in res],
                        "engine": "yara-python",
                    })
            except Exception as exc:
                matches.append({
                    "rule_name": r["name"],
                    "severity": "INFO",
                    "error": f"Rule compile error: {exc}",
                    "engine": "yara-python",
                })
        return {"engine": "yara-python", "matches": matches}

    # Pure-Python safe fallback extracting quoted literals from rule_text
    text_data = data[: min(len(data), 1024 * 1024)].decode("latin-1", errors="ignore")
    for r in enabled_rules:
        literals = re.findall(r'=\s*"([^"]{3,120})"', r.get("rule_text", ""))
        matched_tokens = [tok for tok in literals if tok.lower() in text_data.lower()]
        if matched_tokens:
            matches.append({
                "rule_name": r["name"],
                "severity": r.get("severity", "MEDIUM"),
                "matched_strings": matched_tokens[:10],
                "engine": "safe-pattern-fallback",
            })
    return {"engine": "safe-pattern-fallback", "matches": matches}
