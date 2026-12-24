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
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return bool(
        parsed.scheme == "https"
        and parsed.hostname
        and "@" not in parsed.netloc
        and not parsed.username
        and not parsed.password
        and port in (None, 443)
        and str(row.get("scope_reference") or "").strip()
    )


def execute_chain_revalidation(program: dict, plans: list[dict], validator,
                               *, delay: float = 3.0,
                               component_inventory: list[dict] | None = None,
                               start_offset: int = 0,
                               cursor_digest: str = "",
                               cursor_state: dict | None = None,
                               max_components: int = 10000,
                               rate_limit_checker=None) -> dict:
    """Page through component revalidation without losing failed or deferred work."""
    import hashlib
    import json

    handle = str((program or {}).get("handle") or "")
    if not handle or not isinstance(plans, list):
        return {
            "status": "NO_CHAIN_COMPONENTS", "components_revalidated": 0,
            "candidate_components": 0, "coverage_complete": True,
            "cycle_complete": True, "next_offset": 0,
            "validator_status_counts": {}, "nested_status_counts": {},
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
    digest_changed = bool(cursor_digest and cursor_digest != inventory_digest)
    if digest_changed:
        offset = 0
    prior_state = cursor_state if isinstance(cursor_state, dict) else {}
    if (digest_changed or offset == 0 or prior_state.get("cycle_complete") is True
            or prior_state.get("inventory_digest") != inventory_digest):
        prior_pages_clean = True
        prior_completed = 0
        prior_retryable_pending = False
        prior_retries = 0
    else:
        prior_pages_clean = prior_state.get("pages_clean") is True
        prior_completed = max(0, int(prior_state.get("completed_count", 0) or 0))
        prior_retryable_pending = prior_state.get("retryable_pending") is True
        prior_retries = max(0, int(prior_state.get("consecutive_stop_retries", 0) or 0))
    if total:
        offset %= total
    else:
        offset = 0
    limit = max(1, min(int(max_components), 10000))
    page = components[offset:offset + limit]
    results, pending = [], []
    validator_status_counts: dict[str, int] = {}
    nested_status_counts: dict[str, int] = {}
    completed = 0
    processed = 0
    rate_limited = False
    retry_after_seconds = 0
    retryable_pending = False
    consecutive_stop_retries = prior_retries

    for component in page:
        endpoint = str(component["endpoint"])
        scope_ref = str(component["scope_reference"])
        if callable(rate_limit_checker) and rate_limit_checker(endpoint, scope_ref):
            pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                            "status": "DEFERRED_ASSET_RATE_LIMIT"})
            validator_status_counts["DEFERRED_ASSET_RATE_LIMIT"] = (
                validator_status_counts.get("DEFERRED_ASSET_RATE_LIMIT", 0) + 1
            )
            results.append({
                "endpoint": endpoint, "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": "DEFERRED_ASSET_RATE_LIMIT",
                "coverage_complete": False, "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })
            processed += 1
            continue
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
            validator_status_counts[validator_status] = (
                validator_status_counts.get(validator_status, 0) + 1
            )
            nested_rows = [row for row in (outcome.get("results") or []) if isinstance(row, dict)]
            nested_rate_limited = False
            nested_retry_after = 0
            for nested in nested_rows:
                nested_status = str(nested.get("status") or "UNKNOWN").upper()
                nested_status_counts[nested_status] = nested_status_counts.get(nested_status, 0) + 1
                if nested_status == "RATE_LIMITED_STOP" or nested.get("rate_limited") is True:
                    nested_rate_limited = True
                    nested_retry_after = max(
                        nested_retry_after,
                        int(nested.get("retry_after_seconds", 60) or 60),
                    )
            if outcome.get("rate_limited") is True or nested_rate_limited:
                rate_limited = True
                retry_after_seconds = max(
                    retry_after_seconds,
                    int(outcome.get("retry_after_seconds", 0) or 0),
                    nested_retry_after,
                    60,
                )
            is_complete = (
                outcome.get("coverage_complete") is True
                and not nested_rate_limited
                and (checks_run > 0 or validator_status == "NO_ELIGIBLE_ENDPOINTS")
            )
            if not is_complete:
                pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                                "status": validator_status})
            else:
                completed += 1
                processed += 1
                consecutive_stop_retries = 0
            prioritized_nested = sorted(
                nested_rows,
                key=lambda item: (0 if str(item.get("proof_status") or "").upper() == "EVIDENCE_CAPTURED" else 1),
            )[:12]
            results.append({
                "endpoint": endpoint,
                "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": ("COMPONENT_REVALIDATION_COMPLETE" if is_complete
                           else "COMPONENT_REVALIDATION_INCOMPLETE"),
                "validator_status": validator_status,
                "checks_run": checks_run,
                "coverage_complete": is_complete,
                "results": prioritized_nested,
                "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })
            if not is_complete:
                is_batch_stop = (
                    outcome.get("rate_limited") is True
                    or nested_rate_limited
                    or outcome.get("request_budget_exhausted") is True
                )
                if is_batch_stop:
                    if not (outcome.get("rate_limited") is True or nested_rate_limited):
                        consecutive_stop_retries += 1
                        if consecutive_stop_retries >= 3:
                            processed += 1
                            retryable_pending = True
                            consecutive_stop_retries = 0
                            continue
                    break
                processed += 1
                consecutive_stop_retries = 0
                terminal_skip = validator_status in {
                    "NO_SAFE_METHOD_ENDPOINTS", "NO_ELIGIBLE_ENDPOINTS",
                    "SKIPPED_NO_OWNED_FIXTURE", "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                    "BLOCKED_FIXTURE_TEMPLATE", "BLOCKED_SCOPE_RECHECK",
                    "BLOCKED_POLICY", "BLOCKED_POLICY_AUTOMATION_PROHIBITED",
                    "BLOCKED_SCANNER_POLICY_OR_SCOPE", "BLOCKED_ASSET_POLICY_OR_SCOPE",
                }
                if not terminal_skip or outcome.get("response_incomplete") is True:
                    retryable_pending = True
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                            "status": "REVALIDATION_ERROR"})
            validator_status_counts["REVALIDATION_ERROR"] = (
                validator_status_counts.get("REVALIDATION_ERROR", 0) + 1
            )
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
            consecutive_stop_retries += 1
            if consecutive_stop_retries >= 3:
                processed += 1
                retryable_pending = True
                consecutive_stop_retries = 0
                continue
            break

    next_offset = offset + processed
    all_retryable_pending = prior_retryable_pending or retryable_pending
    page_clean = (processed == len(page) and not pending and not retryable_pending
                  and not rate_limited)
    pages_clean = prior_pages_clean and page_clean
    completed_total = prior_completed + completed
    cycle_complete = next_offset >= total and not retryable_pending
    if next_offset >= total:
        next_offset = 0
    coverage_complete = cycle_complete and pages_clean and not all_retryable_pending
    return {
        "status": ("NO_CHAIN_COMPONENTS" if not components
                   else ("COMPONENTS_REVALIDATED" if coverage_complete
                         else ("COMPONENTS_PROCESSED_WITH_GAPS" if cycle_complete
                               else ("COMPONENTS_PARTIALLY_REVALIDATED" if completed
                                     else "COMPONENTS_REVALIDATION_PENDING")))),
        "components_revalidated": completed_total,
        "components_processed": processed,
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
        "cursor_state": {
            "inventory_digest": inventory_digest,
            "pages_clean": pages_clean,
            "completed_count": completed_total,
            "cycle_complete": cycle_complete,
            "retryable_pending": False if cycle_complete else all_retryable_pending,
            "consecutive_stop_retries": consecutive_stop_retries,
        },
        "processed_components": processed,
        "results": results,
        "note": (
            "Component checks were rerun after the validator refreshed program policy "
            "and structured scope. A chain remains unproven until an explicit dependency "
            "edge and reproducible combined security impact are independently demonstrated."
        ),
    }
