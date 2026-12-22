"""Behavioural Drift Fingerprint (BDF) deterministic calculation engine.

Formula:
    BDF Score = Sum(dimension_drift_0_to_100 * dimension_weight) / 100

DISCLAIMER:
    BDF is a weighted structural and behavioural divergence indicator.
    It is NOT a malware probability, virus percentage, or proof of malicious activity.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

DEFAULT_BDF_WEIGHTS: Dict[str, float] = {
    "file_integrity": 25.0,
    "persistence": 25.0,
    "process": 15.0,
    "network": 15.0,
    "signature": 10.0,
    "config": 10.0,
}

DIMENSION_LABELS: Dict[str, str] = {
    "file_integrity": "File Integrity",
    "persistence": "Startup / Persistence",
    "process": "Process Behaviour",
    "network": "Network Indicators",
    "signature": "Digital Signature",
    "config": "Configuration Changes",
}

CALCULATION_VERSION = "BDF-v2.4"

CHANGE_WEIGHTS = {
    "ADDED": 28.0,
    "MODIFIED": 20.0,
    "REMOVED": 16.0,
    "UNCHANGED": 0.0,
}

SEVERITY_MULTIPLIER = {
    "CRITICAL": 1.6,
    "HIGH": 1.3,
    "MEDIUM": 1.0,
    "LOW": 0.7,
    "INFO": 0.2,
}


def validate_weights(weights: Dict[str, float]) -> Tuple[bool, str]:
    required = set(DEFAULT_BDF_WEIGHTS.keys())
    if set(weights.keys()) != required:
        return False, f"Weights must define exactly these 6 dimensions: {sorted(required)}"
    for k, v in weights.items():
        if not isinstance(v, (int, float)) or v < 0 or v > 100:
            return False, f"Weight for '{k}' must be a number between 0 and 100."
    total = round(sum(float(v) for v in weights.values()), 4)
    if abs(total - 100.0) > 0.01:
        return False, f"BDF dimension weights must total exactly 100% (currently {total}%)."
    return True, "Valid"


def compute_bdf_score(
    differences: List[Dict[str, Any]],
    weights: Dict[str, float] | None = None,
    signature_changed: bool = False,
    signature_status: str = "VERIFICATION UNAVAILABLE",
    event_signals: Dict[str, int] | None = None,
) -> Dict[str, Any]:
    """Compute explainable 6-dimension BDF score from actual comparison diffs."""
    active_weights = dict(weights or DEFAULT_BDF_WEIGHTS)
    ok, msg = validate_weights(active_weights)
    if not ok:
        raise ValueError(msg)

    event_signals = event_signals or {}
    grouped: Dict[str, List[Dict[str, Any]]] = {k: [] for k in DEFAULT_BDF_WEIGHTS}

    added = removed = modified = unchanged = new_indicators = 0
    for d in differences:
        dim = d.get("dimension", "file_integrity")
        if dim not in grouped:
            dim = "file_integrity"
        grouped[dim].append(d)

        ct = d.get("change_type", "UNCHANGED")
        if ct == "ADDED":
            added += 1
            if d.get("severity") in ("HIGH", "CRITICAL"):
                new_indicators += 1
        elif ct == "REMOVED":
            removed += 1
        elif ct == "MODIFIED":
            modified += 1
        else:
            unchanged += 1

    dim_scores: Dict[str, float] = {}
    dim_contributions: Dict[str, float] = {}
    dim_details: Dict[str, Dict[str, Any]] = {}

    total_weighted = 0.0
    for dim, weight in active_weights.items():
        items = grouped[dim]
        raw_drift = 0.0
        changed_count = 0
        for it in items:
            ct = it.get("change_type", "UNCHANGED")
            if ct != "UNCHANGED":
                changed_count += 1
                base = CHANGE_WEIGHTS.get(ct, 10.0)
                mult = SEVERITY_MULTIPLIER.get(it.get("severity", "MEDIUM"), 1.0)
                raw_drift += base * mult

        # Incorporate correlated event signal counts safely
        sig_count = event_signals.get(dim, 0)
        if sig_count > 0:
            raw_drift += min(sig_count * 14.0, 65.0)

        # Signature dimension logic
        if dim == "signature":
            if signature_changed:
                raw_drift = max(raw_drift, 80.0)
            elif signature_status in ("UNSIGNED", "INVALID", "REVOKED"):
                raw_drift = max(raw_drift, 72.0)

        normalized = round(min(100.0, max(0.0, raw_drift)), 1)
        contribution = round((normalized * float(weight)) / 100.0, 2)
        total_weighted += contribution

        dim_scores[dim] = normalized
        dim_contributions[dim] = contribution
        dim_details[dim] = {
            "label": DIMENSION_LABELS[dim],
            "weight": float(weight),
            "drift_score": normalized,
            "contribution_pts": contribution,
            "item_count": len(items),
            "changed_count": changed_count,
            "event_signal_count": sig_count,
            "explanation": (
                f"{changed_count} changed item(s) and {sig_count} correlated event signal(s) "
                f"yielded {normalized}/100 drift ({contribution} weighted pts at {weight}% weight)."
            ),
        }

    total_score = round(min(100.0, max(0.0, total_weighted)), 1)

    return {
        "total_score": total_score,
        "dimension_scores": dim_scores,
        "dimension_weights": {k: float(v) for k, v in active_weights.items()},
        "dimension_contributions": dim_contributions,
        "dimension_details": dim_details,
        "added_count": added,
        "removed_count": removed,
        "modified_count": modified,
        "unchanged_count": unchanged,
        "new_indicators_count": new_indicators,
        "calculation_version": CALCULATION_VERSION,
        "disclaimer": (
            "BDF is a structural and behavioural drift indicator (0 = identical, 100 = high divergence). "
            "It is NOT malware probability, a virus percentage, or proof of malicious activity."
        ),
    }
