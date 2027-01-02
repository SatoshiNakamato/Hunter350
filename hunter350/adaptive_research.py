"""Adaptive cross-cycle research helpers.

Only sanitized observations and observed in-scope endpoints are carried forward.
This module ranks research work; it never authorizes or performs a network request.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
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
            "reflection_contexts": [
                str(c)[:40] for c in (item.get("reflection_contexts") or [])
            ][:6] if isinstance(item.get("reflection_contexts"), list) else [],
            "database_error_signal": item.get("database_error_signal") is True,
            # Retained for attribution quality only; never a signal by itself.
            "control_database_error_signal": item.get("control_database_error_signal") is True,
            "arithmetic_result_observed": item.get("arithmetic_result_observed") is True,
            "external_location": item.get("external_location") is True,
            "callback_observed": item.get("callback_observed") is True,
            "scope_recheck_blocked": str(item.get("status") or "") == "BLOCKED_SCOPE_RECHECK",
        })
        if len(rows) >= max(1, min(int(limit), 100)):
            break
    return rows


RECENT_SCOPE_CHANGE_DAYS = 30


def _parse_stamps(value) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _recent_scope_change(handle: str, memory_state: dict, current: datetime) -> bool:
    """Official scope/policy changed within the last 30 days (fail-closed).

    Signals come only from Hunter350's own daily re-fetch diffs of the
    official program scope/policy (``scope_watch_events``); third-party
    tracker data is never consulted, and unparseable or future
    timestamps never count as recent. This orders research only: it can
    never override eligibility, authorization, or exclusions, which are
    rechecked from the freshly fetched official scope/policy before any
    request.
    """
    events_by_handle = (memory_state or {}).get("scope_watch_events", {})
    events = events_by_handle.get(handle) if isinstance(events_by_handle, dict) else None
    if not isinstance(events, list):
        return False
    horizon = timedelta(days=RECENT_SCOPE_CHANGE_DAYS)
    for event in events:
        if not isinstance(event, dict):
            continue
        stamp = _parse_stamps(event.get("at") or event.get("updated_at"))
        if stamp is not None and current - stamp >= timedelta(0) and current - stamp <= horizon:
            return True
    return False


def rank_due_programs(programs: list[dict], memory_state: dict, *, now=None) -> list[dict]:
    """Fair queue: recent official changes first, then never-researched,
    then oldest checkpoint; bounty size and tracker data are ignored.

    The rotating due-program cursor still guarantees every due program a
    turn; the recent-change tier only decides where each pass starts, so
    newly exposed surface is hunted sooner without starving the queue.
    """
    known = (memory_state or {}).get("programs", {})
    known = known if isinstance(known, dict) else {}
    current = _parse_stamps(now) or datetime.now(UTC)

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
        recent = 0 if _recent_scope_change(handle, memory_state, current) else 1
        return (recent, bool(attempted), attempted, failures, handle.casefold())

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




def select_feedback_tasks(tasks: list[dict], *, known_endpoints: set,
                          already_queued: set[tuple[str, str, str]] | None = None,
                          limit: int = 40) -> list[dict]:
    """Keep only new hypotheses bound to endpoints already present in the observed inventory."""
    seen = set(already_queued or ())
    selected = []
    for task in tasks or []:
        if not isinstance(task, dict):
            continue
        endpoint = _safe_endpoint(task.get("endpoint") or "")
        kind = str(task.get("class") or "").strip().lower()[:80]
        scope_ref = str(task.get("scope_reference") or "")
        binding = (endpoint, scope_ref)
        if (not endpoint or not scope_ref or not kind
                or (binding not in known_endpoints and endpoint not in known_endpoints)):
            continue
        key = (endpoint, scope_ref, kind)
        if key in seen:
            continue
        seen.add(key)
        selected.append({**task, "endpoint": endpoint, "adaptive_source": "validation_feedback",
                         "proof_status": "NOT_PROVEN"})
    return selected


def checkpoint_record(phase: str, details: dict | None = None) -> dict:
    """Return bounded checkpoint metadata with a UTC timestamp."""
    return {"phase": str(phase)[:80],
            "at": datetime.now(UTC).isoformat(),
            "details": details if isinstance(details, dict) else {}}
