"""Bounded execution of retained vulnerability-chain hypotheses.

This module revalidates component observations under the live program policy and
scope. It deliberately does not infer an edge or promote a chain to proof merely
because component checks returned signals.
"""
from __future__ import annotations

from urllib.parse import urlsplit


def _valid_component(row: dict, program_handle: str) -> bool:
    if not isinstance(row, dict):
        return False
    if str(row.get("program") or program_handle) != program_handle:
        return False
    url = str(row.get("endpoint") or "")
    parsed = urlsplit(url)
    return bool(
        parsed.scheme == "https" and parsed.hostname
        and not parsed.username and not parsed.password
        and parsed.port in (None, 443)
        and str(row.get("scope_reference") or "").strip()
    )


def execute_chain_revalidation(program: dict, plans: list[dict], validator,
                               *, delay: float = 3.0,
                               component_inventory: list[dict] | None = None,
                               start_offset: int = 0,
                               cursor_digest: str = "",
                               max_components: int = 10000,
                               rate_limit_checker=None,
                               cursor_state: dict | None = None) -> dict:
    """Page through component revalidation without losing failed or deferred work."""
    import hashlib
    import json

    handle = str((program or {}).get("handle") or "")
    if not handle or not isinstance(plans, list):
        return {
            "status": "NO_CHAIN_COMPONENTS", "components_revalidated": 0,
            "candidate_components": 0, "coverage_complete": True,
            "cycle_complete": True, "next_offset": 0,
            "results": [], "note": "No valid program or chain plan inventory.",
        }

    raw_components = []
    if isinstance(component_inventory, list):
        raw_components.extend(row for row in component_inventory if isinstance(row, dict))
    else:
        for plan in plans:
            if not isinstance(plan, dict) or str(plan.get("program") or "") != handle:
                continue
            raw_components.extend(row for row in plan.get("components", []) if isinstance(row, dict))

    components, seen = [], set()
    for row in raw_components:
        if not _valid_component(row, handle):
            continue
        endpoint = str(row["endpoint"])
        scope_ref = str(row["scope_reference"])
        # Preserve independently discovered vulnerability classes on the same route.
        kind = str(row.get("class") or "").strip().lower()
        key = (endpoint, scope_ref, kind)
        if key in seen:
            continue
        seen.add(key)
        components.append(dict(row))
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    components.sort(key=lambda row: (
        -rank.get(str(row.get("severity") or "").lower(), 0),
        str(row.get("endpoint") or ""),
        str(row.get("scope_reference") or ""),
    ))
    inventory_digest = hashlib.sha256(json.dumps([
        [row["endpoint"], row["scope_reference"], str(row.get("class") or ""),
         str(row.get("severity") or "unrated"),
         sorted(str(value).upper() for value in row.get("declared_methods", ["GET"]))]
        for row in components
    ], separators=(",", ":")).encode()).hexdigest()
    total = len(components)
    offset = max(0, int(start_offset or 0))
    # A changed inventory invalidates its numeric cursor; restart rather than skip
    # newly inserted or reordered in-scope components.
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
        cursor_state = {}
    if total:
        offset %= total
    else:
        offset = 0
    prior_state = cursor_state if isinstance(cursor_state, dict) else {}
    completed_before = max(0, int(prior_state.get("completed_count", 0) or 0))
    gaps_before = max(0, int(prior_state.get("gap_count", 0) or 0))
    visited_before = max(0, int(prior_state.get("visited_count", 0) or 0))
    limit = max(1, min(int(max_components), 10000))
    page = components[offset:offset + limit]
    results, pending = [], []
    completed = 0
    gaps = 0
    visited = 0
    processed = 0
    retry_offset = None
    rate_limited = False
    retry_after_seconds = 0
    retryable_pending = False
    validator_status_counts = {}
    nested_status_counts = {}

    for page_index, component in enumerate(page):
        endpoint = str(component["endpoint"])
        scope_ref = str(component["scope_reference"])
        if callable(rate_limit_checker) and rate_limit_checker(endpoint, scope_ref):
            pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                            "status": "DEFERRED_ASSET_RATE_LIMIT"})
            results.append({
                "endpoint": endpoint, "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": "DEFERRED_ASSET_RATE_LIMIT",
                "coverage_complete": False, "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })
            # This component was visited, but the asset-level cooldown means
            # its revalidation is still outstanding. Keep the cycle incomplete
            # so the persisted cursor cannot report a clean pass.
            retryable_pending = True
            retry_offset = offset + page_index
            break
        parameter_names = [
            str(value).strip()[:80]
            for value in component.get("parameter_names", [])
            if str(value).strip()
        ][:10]
        inventory = {
            "status": "CHAIN_COMPONENT_REVALIDATION",
            "scanned": [],
            "observations": [{
                "url": endpoint,
                "scope_reference": scope_ref,
                "surface_manifest": {
                    "endpoints": [{
                        "url": endpoint,
                        "source": "chain_component_revalidation",
                        "query_parameter_names": parameter_names,
                        "declared_methods": list(component.get("declared_methods") or ["GET"]),
                        "class_hints": [str(component.get("class") or "")],
                    }],
                    "inventory_truncated": False,
                },
            }],
        }
        try:
            outcome = validator(program, inventory, max_checks=1, delay=delay)
            checks_run = int(outcome.get("checks_run", 0) or 0)
            validator_status = str(outcome.get("status") or "UNKNOWN").upper()
            validator_status_counts[validator_status] = validator_status_counts.get(validator_status, 0) + 1
            if outcome.get("rate_limited") is True:
                rate_limited = True
                retry_after_seconds = int(outcome.get("retry_after_seconds", 60) or 60)
            is_complete = (
                outcome.get("coverage_complete") is True
                and (checks_run > 0 or validator_status == "NO_ELIGIBLE_ENDPOINTS")
            )
            if not is_complete:
                pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                                "status": validator_status})
            else:
                completed += 1
                processed += 1
                visited += 1
            results.append({
                "endpoint": endpoint,
                "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": ("COMPONENT_REVALIDATION_COMPLETE" if is_complete
                           else "COMPONENT_REVALIDATION_INCOMPLETE"),
                "validator_status": validator_status,
                "checks_run": checks_run,
                "coverage_complete": is_complete,
                "results": outcome.get("results", [])[:12],
                "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })
            if not is_complete:
                if (outcome.get("rate_limited") is True
                        or outcome.get("request_budget_exhausted") is True):
                    # A batch-wide stop resumes exactly at this component next
                    # cycle; do not advance the cursor past unfinished work.
                    retryable_pending = True
                    retry_offset = offset + page_index
                    break
                processed += 1
                visited += 1
                terminal_statuses = {
                    "NO_SAFE_METHOD_ENDPOINTS", "NO_ELIGIBLE_ENDPOINTS",
                    "SKIPPED_NO_OWNED_FIXTURE", "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                    "BLOCKED_FIXTURE_TEMPLATE", "BLOCKED_SCOPE_RECHECK",
                    "BLOCKED_POLICY", "BLOCKED_POLICY_AUTOMATION_PROHIBITED",
                    "SKIPPED_SCOPE_OR_REQUEST_BUDGET", "SKIPPED_REQUEST_BUDGET",
                }
                nested_statuses = {
                    str(row.get("status") or "").upper()
                    for row in outcome.get("results", [])
                    if isinstance(row, dict)
                }
                terminal_skip = (
                    validator_status in terminal_statuses
                    or (bool(nested_statuses) and nested_statuses.issubset(terminal_statuses))
                )
                # PARTIAL_DEFERRED is an aggregate status. Its nested results
                # identify terminal policy/fixture skips versus genuinely
                # retryable transport, authorization, or response failures.
                for nested_status in nested_statuses:
                    nested_status_counts[nested_status] = nested_status_counts.get(nested_status, 0) + 1
                retryable_nested = any(
                    status in {"RATE_LIMITED_STOP", "DEFERRED_REQUEST_BUDGET",
                               "DEFERRED_ENDPOINT_BUDGET"}
                    or status.startswith("AUTH_VALIDATOR_ERROR")
                    for status in nested_statuses
                )
                if (
                    not terminal_skip
                    or retryable_nested
                    or outcome.get("response_incomplete") is True
                    or outcome.get("rate_limited") is True
                ):
                    retryable_pending = True
                    retry_offset = offset + page_index
                    processed -= 1
                    visited -= 1
                    break
                gaps += 1
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                            "status": "REVALIDATION_ERROR"})
            results.append({
                "endpoint": endpoint,
                "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": "REVALIDATION_ERROR",
                "coverage_complete": False,
                "error_type": type(exc).__name__,
                "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })
            retryable_pending = True
            retry_offset = offset + page_index
            break

    next_offset = retry_offset if retry_offset is not None else offset + processed
    completed_total = completed_before + completed
    gaps_total = gaps_before + gaps
    visited_total = visited_before + visited
    cycle_complete = next_offset >= total and retry_offset is None
    coverage_complete = (
        cycle_complete and completed_total == total and gaps_total == 0
        and not rate_limited
    )
    if cycle_complete:
        next_offset = 0
        next_cursor_state = {
            "completed_count": 0, "gap_count": 0, "visited_count": 0,
        }
    else:
        next_cursor_state = {
            "completed_count": completed_total,
            "gap_count": gaps_total,
            "visited_count": visited_total,
        }
    return {
        "status": ("NO_CHAIN_COMPONENTS" if not components
                   else ("COMPONENTS_REVALIDATED" if cycle_complete and completed_total == total
                         else ("COMPONENTS_PROCESSED_WITH_GAPS" if cycle_complete
                               else ("COMPONENTS_PARTIALLY_REVALIDATED" if completed
                                     else "COMPONENTS_REVALIDATION_PENDING")))),
        "components_revalidated": completed_total,
        "components_processed": visited_total,
        "candidate_components": total,
        "pending_components": pending,
        "validator_status_counts": validator_status_counts,
        "nested_status_counts": nested_status_counts,
        "coverage_complete": coverage_complete,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "cycle_complete": cycle_complete,
        "inventory_digest": inventory_digest,
        "start_offset": offset,
        "next_offset": next_offset,
        "processed_components": visited_total,
        "cursor_state": next_cursor_state,
        "retryable_pending": retryable_pending,
        "results": results,
        "note": (
            "Component checks were rerun after the validator refreshed program policy "
            "and structured scope. A chain remains unproven until an explicit dependency "
            "edge and reproducible combined security impact are independently demonstrated."
        ),
    }
