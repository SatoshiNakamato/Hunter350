"""Adaptive cross-cycle research helpers.

Only sanitized observations and observed in-scope endpoints are carried forward.
This module ranks research work; it never authorizes or performs a network request.
"""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit


def _safe_endpoint(value: str) -> str:
    parsed = urlsplit(str(value or ""))
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.port not in (None, 443)):
        return ""
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))[:1000]


def sanitize_validation_feedback(results: list[dict] | None, limit: int = 60) -> list[dict]:
    """Keep compact, non-sensitive feedback; never forward response bodies or query values."""
    rows = []
    for item in results or []:
        if not isinstance(item, dict):
            continue
        endpoint = _safe_endpoint(item.get("url") or item.get("target_url") or "")
        check = str(item.get("check") or item.get("class") or "").strip().lower()[:80]
        if not endpoint or not check:
            continue
        signals = item.get("signals") if isinstance(item.get("signals"), list) else []
        rows.append({
            "endpoint": endpoint,
            "check": check,
            "status": str(item.get("status") or "UNKNOWN")[:80],
            "proof_status": str(item.get("proof_status") or "NOT_PROVEN")[:40],
            "signal_count": min(20, len(signals)),
            "marker_reflected": item.get("marker_reflected") is True,
            "database_error_signal": item.get("database_error_signal") is True,
            "arithmetic_result_observed": item.get("arithmetic_result_observed") is True,
            "external_location": item.get("external_location") is True,
            "callback_observed": item.get("callback_observed") is True,
            "scope_recheck_blocked": str(item.get("status") or "") == "BLOCKED_SCOPE_RECHECK",
        })
        if len(rows) >= max(1, min(int(limit), 100)):
            break
    return rows


def rank_due_programs(programs: list[dict], memory_state: dict) -> list[dict]:
    """Fair queue: never-researched first, then oldest checkpoint; bounty size is ignored."""
    known = (memory_state or {}).get("programs", {})
    known = known if isinstance(known, dict) else {}

    def key(program: dict):
        handle = str(program.get("handle") or "")
        previous = known.get(handle, {}) if isinstance(known.get(handle), dict) else {}
        # Every attempt, including a policy skip, advances fairness. Fall back to
        # last_checked for state created before last_attempted was introduced.
        attempted = str(previous.get("last_attempted") or previous.get("last_checked") or "")
        try:
            failures = max(0, int(previous.get("failure_attempts", 0) or 0))
        except (TypeError, ValueError):
            failures = 0
        return (bool(attempted), attempted, failures, handle.casefold())

    return sorted((row for row in programs if isinstance(row, dict)), key=key)


def rotate_due_programs(programs: list[dict], last_handle: str) -> list[dict]:
    """Start immediately after the last attempted handle, including policy-skipped programs."""
    rows = [row for row in programs if isinstance(row, dict)]
    handle = str(last_handle or "").strip().casefold()
    if not rows or not handle:
        return rows
    previous = next((index for index, row in enumerate(rows)
                     if str(row.get("handle") or "").strip().casefold() == handle), None)
    if previous is None:
        return rows
    start = (previous + 1) % len(rows)
    return rows[start:] + rows[:start]



def filter_programs_in_recheck_cooldown(programs: list[dict], memory_state: dict,
                                        now: datetime | None = None) -> list[dict]:
    """Defer recently completed clean investigations without permanently suppressing programs.

    Only the explicit NO_REPORTABLE_FINDING disposition is cooled down. Policy
    skips, interrupted runs, findings, and legacy records remain eligible.
    Invalid/missing timestamps fail open so a bad state value cannot starve a target.
    """
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    known = (memory_state or {}).get("programs", {})
    known = known if isinstance(known, dict) else {}
    due = []
    for program in programs or []:
        if not isinstance(program, dict):
            continue
        handle = str(program.get("handle") or "")
        previous = known.get(handle, {}) if isinstance(known.get(handle), dict) else {}
        if str(previous.get("last_status") or "") == "NO_REPORTABLE_FINDING":
            raw = str(previous.get("next_review_after") or "")
            try:
                next_review = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if next_review.tzinfo is None:
                    next_review = next_review.replace(tzinfo=timezone.utc)
                if next_review > current:
                    continue
            except (TypeError, ValueError, OverflowError):
                pass
        due.append(program)
    return due



def bounded_research_complete(*, scope_cycle_complete: bool, ai_status: str,
                              feedback_ai_status: str, evidence_gate_complete: bool,
                              phase_statuses: list[str], chain_execution: dict) -> bool:
    """Return true only when every bounded phase and planned chain component finished."""
    if (scope_cycle_complete is not True or evidence_gate_complete is not True
            or str(ai_status or "").upper() != "ANALYZED"
            or str(feedback_ai_status or "").upper() != "ANALYZED"):
        return False
    if any("ERROR" in str(status or "").upper()
           or "FAILED" in str(status or "").upper() for status in phase_statuses or []):
        return False
    chain = chain_execution if isinstance(chain_execution, dict) else {}
    if str(chain.get("status") or "").upper() in {"ERROR", "FAILED", "EXCEPTION"}:
        return False
    results = [row for row in (chain.get("results") or []) if isinstance(row, dict)]
    if any(str(row.get("status") or "").upper()
           in {"REVALIDATION_ERROR", "ERROR", "FAILED"} for row in results):
        return False
    try:
        candidates = max(0, int(chain.get("candidate_components", 0) or 0))
        revalidated = max(0, int(chain.get("components_revalidated", 0) or 0))
    except (TypeError, ValueError):
        return False
    return candidates <= revalidated


def select_feedback_tasks(tasks: list[dict], *, known_endpoints: set[str],
                          already_queued: set[tuple[str, str]] | None = None,
                          limit: int = 40) -> list[dict]:
    """Keep only new hypotheses bound to endpoints already present in the observed inventory."""
    seen = set(already_queued or ())
    selected = []
    for task in tasks or []:
        if not isinstance(task, dict):
            continue
        endpoint = _safe_endpoint(task.get("endpoint") or "")
        kind = str(task.get("class") or "").strip().lower()[:80]
        if not endpoint or endpoint not in known_endpoints or not kind:
            continue
        key = (endpoint, kind)
        if key in seen:
            continue
        seen.add(key)
        selected.append({**task, "endpoint": endpoint, "adaptive_source": "validation_feedback",
                         "proof_status": "NOT_PROVEN"})
        if len(selected) >= max(1, min(int(limit), 100)):
            break
    return selected


def checkpoint_record(phase: str, details: dict | None = None) -> dict:
    """Return bounded checkpoint metadata with a UTC timestamp."""
    return {"phase": str(phase)[:80],
            "at": datetime.now(timezone.utc).isoformat(),
            "details": details if isinstance(details, dict) else {}}
