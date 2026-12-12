"""Context-aware, evidence-channel-separated research learning.

Only independently captured proof can earn strong live-target reward. Fixture
results are tracked separately and never train live-target priors.
"""
from __future__ import annotations
import hashlib
import math


def _token(value, limit=80):
    return str(value or "unknown").strip().lower().replace(" ", "_")[:limit] or "unknown"


def context_key(row: dict) -> str:
    fields = (
        _token(row.get("class") or row.get("check")),
        _token(row.get("technology") or row.get("framework")),
        _token(row.get("auth_state") or row.get("authentication_state")),
        _token(row.get("surface_kind") or row.get("endpoint_kind")),
    )
    return hashlib.sha256("|".join(fields).encode()).hexdigest()[:24]


def _channel(row: dict) -> str:
    adapter = str(row.get("proof_adapter") or "").lower()
    status = str(row.get("status") or "").upper()
    return "fixture" if ("fixture" in adapter or "FIXTURE" in status) else "live"


def record_contextual_outcomes(state: dict, program: str, results: list[dict]) -> dict:
    root = state.setdefault("contextual_research_stats", {}).setdefault(str(program), {})
    recorded = 0
    for row in results or []:
        if not isinstance(row, dict):
            continue
        kind = _token(row.get("class") or row.get("check"))
        channel = _channel(row)
        key = channel + ":" + kind + ":" + context_key(row)
        stats = root.setdefault(key, {"attempts": 0, "proofs": 0, "signals": 0,
                                      "alpha": 1.0, "beta": 1.0})
        status = str(row.get("status") or "").upper()
        if status.startswith("SKIPPED") or status.startswith("BLOCKED"):
            continue
        proof = str(row.get("proof_status") or "").upper() == "EVIDENCE_CAPTURED"
        signals = bool(row.get("signals")) or any(row.get(k) is True for k in (
            "marker_reflected", "database_error_signal", "arithmetic_result_observed",
            "callback_observed", "external_location", "typename_returned"))
        stats["attempts"] += 1
        stats["proofs"] += int(proof)
        stats["signals"] += int(signals)
        # Beta posterior: proof receives a strong positive update; a signal alone
        # is weak and cannot be confused with a report-grade finding.
        stats["alpha"] += 2.0 if proof else (0.25 if signals else 0.0)
        stats["beta"] += 0.0 if proof else (0.25 if signals else 0.5)
        recorded += 1
    return {"recorded": recorded, "contexts": len(root)}


def contextual_score(task: dict, stats: dict | None) -> float:
    if not isinstance(stats, dict):
        return 50.0
    key = "live:" + _token(task.get("class")) + ":" + context_key(task)
    row = stats.get(key)
    if not isinstance(row, dict):
        return 50.0
    alpha = max(1.0, float(row.get("alpha", 1.0)))
    beta = max(1.0, float(row.get("beta", 1.0)))
    attempts = max(0, int(row.get("attempts", 0)))
    posterior = alpha / (alpha + beta)
    exploration = math.sqrt(2.0 * math.log(attempts + 2.0) / (attempts + 1.0))
    return round(100.0 * min(1.0, 0.75 * posterior + 0.25 * min(1.0, exploration)), 3)
