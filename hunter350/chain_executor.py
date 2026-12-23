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
    if "\\" in url or any(ord(char) < 32 or ord(char) == 127 for char in url):
        return False
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return bool(
        parsed.scheme == "https" and parsed.hostname
        and parsed.username is None and parsed.password is None
        and "@" not in parsed.netloc and port in (None, 443)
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
    """Page component revalidation while persisting completed, skipped and retryable work."""
    import hashlib
    import json

    handle = str((program or {}).get("handle") or "")
    empty_digest = hashlib.sha256(b"[]").hexdigest()
    if not handle or not isinstance(plans, list):
        return {
            "status": "NO_CHAIN_COMPONENTS", "components_revalidated": 0,
            "components_processed": 0, "candidate_components": 0,
            "coverage_complete": True, "cycle_complete": True, "next_offset": 0,
            "inventory_digest": empty_digest, "cursor_state": {},
            "pending_components": [], "results": [],
            "note": "No valid program or chain plan inventory.",
        }

    raw_components = []
    if isinstance(component_inventory, list):
        raw_components.extend(row for row in component_inventory if isinstance(row, dict))
    else:
        for plan in plans:
            if not isinstance(plan, dict) or str(plan.get("program") or "") != handle:
                continue
            raw_components.extend(
                row for row in plan.get("components", []) if isinstance(row, dict)
            )

    components, seen = [], set()
    for row in raw_components:
        if not _valid_component(row, handle):
            continue
        endpoint = str(row["endpoint"])
        scope_ref = str(row["scope_reference"])
        kind = str(row.get("class") or "").strip().lower()
        identity = (endpoint, scope_ref, kind)
        if identity in seen:
            continue
        seen.add(identity)
        components.append({
            **row, "endpoint": endpoint, "scope_reference": scope_ref,
            "class": kind, "program": handle,
        })
    components.sort(key=lambda row: (
        str(row.get("severity") or "unknown"),
        row["endpoint"], row["scope_reference"], row["class"],
    ))
    total = len(components)
    if not total:
        return {
            "status": "NO_CHAIN_COMPONENTS", "components_revalidated": 0,
            "components_processed": 0, "candidate_components": 0,
            "coverage_complete": True, "cycle_complete": True, "next_offset": 0,
            "inventory_digest": empty_digest, "cursor_state": {},
            "pending_components": [], "results": [],
            "note": "No valid in-scope chain components were available.",
        }

    inventory_digest = hashlib.sha256(json.dumps([
        [row["endpoint"], row["scope_reference"], row["class"],
         str(row.get("severity") or "unknown")]
        for row in components
    ], separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()
    prior_state = cursor_state if isinstance(cursor_state, dict) else {}
    if cursor_digest and cursor_digest != inventory_digest:
        start_offset = 0
        prior_state = {}

    def _keys(name):
        values = prior_state.get(name, [])
        if not isinstance(values, list):
            return set()
        return {
            value for value in values
            if isinstance(value, str) and len(value) == 64
            and all(char in "0123456789abcdef" for char in value)
        }

    completed_keys = _keys("completed_keys")
    gap_keys = _keys("gap_keys")
    pending_keys = _keys("pending_keys")

    def _component_key(component):
        material = "\0".join((
            component["endpoint"], component["scope_reference"], component["class"],
        ))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    limit = max(1, min(int(max_components or 10000), 10000))
    try:
        offset = max(0, int(start_offset or 0))
    except (TypeError, ValueError, OverflowError):
        offset = 0
    if offset >= total:
        offset = 0
    page = components[offset:offset + limit]

    results, pending = [], []
    completed_current = 0
    processed = 0
    visited = 0
    batch_stop = False
    rate_limited = False
    retry_after_seconds = 0
    validator_status_counts = {}
    nested_status_counts = {}
    terminal_statuses = {
        "NO_SAFE_METHOD_ENDPOINTS", "NO_ELIGIBLE_ENDPOINTS",
        "SKIPPED_NO_OWNED_FIXTURE", "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
        "BLOCKED_FIXTURE_TEMPLATE", "BLOCKED_SCOPE_RECHECK", "BLOCKED_POLICY",
        "BLOCKED_POLICY_AUTOMATION_PROHIBITED",
    }
    retryable_statuses = {
        "RATE_LIMITED_STOP", "DEFERRED_REQUEST_BUDGET", "DEFERRED_ENDPOINT_BUDGET",
    }

    for component in page:
        endpoint = component["endpoint"]
        scope_ref = component["scope_reference"]
        component_key = _component_key(component)
        if component_key in completed_keys or component_key in gap_keys:
            processed += 1
            continue

        if callable(rate_limit_checker):
            try:
                asset_deferred = bool(rate_limit_checker(endpoint, scope_ref))
            except Exception:  # noqa: BLE001 - fail closed when the rate ledger is unavailable
                asset_deferred = True
            if asset_deferred:
                pending_keys.add(component_key)
                pending.append({
                    "endpoint": endpoint, "scope_reference": scope_ref,
                    "status": "DEFERRED_ASSET_RATE_LIMIT",
                })
                results.append({
                    "endpoint": endpoint, "scope_reference": scope_ref,
                    "class": component["class"], "status": "DEFERRED_ASSET_RATE_LIMIT",
                    "coverage_complete": False, "proof_status": "NOT_PROVEN",
                    "edge_status": "NOT_EVALUATED",
                })
                processed += 1
                visited += 1
                continue

        parameter_names = component.get("parameter_names")
        if not isinstance(parameter_names, list):
            parameter_names = []
        parameter_names = [
            str(value).strip()[:80] for value in parameter_names if str(value).strip()
        ][:10]
        declared_methods = component.get("declared_methods")
        if not isinstance(declared_methods, list) or not declared_methods:
            declared_methods = ["GET"]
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
                        "declared_methods": [str(value) for value in declared_methods[:8]],
                        "class_hints": [component["class"]],
                    }],
                    "inventory_truncated": False,
                },
            }],
        }
        try:
            outcome = validator(program, inventory, max_checks=1, delay=delay)
            if not isinstance(outcome, dict):
                raise TypeError("validator result must be an object")
            checks_run = max(0, int(outcome.get("checks_run", 0) or 0))
            validator_status = str(outcome.get("status") or "UNKNOWN").upper()
            validator_status_counts[validator_status] = (
                validator_status_counts.get(validator_status, 0) + 1
            )
            raw_results = outcome.get("results")
            nested_rows = raw_results if isinstance(raw_results, list) else []
            nested_statuses = {
                str(row.get("status") or "").upper()
                for row in nested_rows if isinstance(row, dict)
            }
            for nested_status in nested_statuses:
                nested_status_counts[nested_status] = (
                    nested_status_counts.get(nested_status, 0) + 1
                )
            if outcome.get("rate_limited") is True:
                rate_limited = True
                retry_after_seconds = max(
                    retry_after_seconds,
                    max(1, min(int(outcome.get("retry_after_seconds", 60) or 60), 86400)),
                )
            if outcome.get("rate_limited") is True or outcome.get("request_budget_exhausted") is True:
                pending_keys.add(component_key)
                pending.append({
                    "endpoint": endpoint, "scope_reference": scope_ref,
                    "status": validator_status,
                })
                results.append({
                    "endpoint": endpoint, "scope_reference": scope_ref,
                    "class": component["class"], "status": "COMPONENT_REVALIDATION_INCOMPLETE",
                    "validator_status": validator_status, "checks_run": checks_run,
                    "coverage_complete": False, "results": nested_rows[:12],
                    "proof_status": "NOT_PROVEN", "edge_status": "NOT_EVALUATED",
                })
                batch_stop = True
                break

            is_complete = outcome.get("coverage_complete") is True and checks_run > 0
            if is_complete:
                completed_keys.add(component_key)
                pending_keys.discard(component_key)
                completed_current += 1
            else:
                terminal_skip = (
                    validator_status in terminal_statuses
                    or (bool(nested_statuses) and nested_statuses.issubset(terminal_statuses))
                )
                retryable_nested = any(
                    status in retryable_statuses or status.startswith("AUTH_VALIDATOR_ERROR")
                    for status in nested_statuses
                )
                if terminal_skip and not retryable_nested and outcome.get("response_incomplete") is not True:
                    gap_keys.add(component_key)
                    pending_keys.discard(component_key)
                else:
                    pending_keys.add(component_key)
                    pending.append({
                        "endpoint": endpoint, "scope_reference": scope_ref,
                        "status": validator_status,
                    })
            results.append({
                "endpoint": endpoint, "scope_reference": scope_ref,
                "class": component["class"],
                "status": "COMPONENT_REVALIDATION_COMPLETE" if is_complete
                          else "COMPONENT_REVALIDATION_INCOMPLETE",
                "validator_status": validator_status, "checks_run": checks_run,
                "coverage_complete": is_complete, "results": nested_rows[:12],
                "proof_status": "NOT_PROVEN", "edge_status": "NOT_EVALUATED",
            })
            processed += 1
            visited += 1
        except Exception as exc:  # noqa: BLE001 - isolate a failed component and continue the page
            pending_keys.add(component_key)
            pending.append({
                "endpoint": endpoint, "scope_reference": scope_ref,
                "status": "REVALIDATION_ERROR",
            })
            results.append({
                "endpoint": endpoint, "scope_reference": scope_ref,
                "class": component["class"], "status": "REVALIDATION_ERROR",
                "coverage_complete": False, "error_type": type(exc).__name__,
                "proof_status": "NOT_PROVEN", "edge_status": "NOT_EVALUATED",
            })
            processed += 1
            visited += 1

    next_offset = offset + processed
    page_complete = next_offset >= total
    if batch_stop:
        cycle_complete = False
    elif page_complete and pending_keys:
        cycle_complete = False
        next_offset = 0
    else:
        cycle_complete = page_complete
        if cycle_complete:
            next_offset = 0

    completed_total = len(completed_keys)
    gaps_total = len(gap_keys)
    coverage_complete = (
        cycle_complete and completed_total == total and gaps_total == 0
        and not pending_keys and not rate_limited
    )
    prior_visited = max(0, int(prior_state.get("visited_count", 0) or 0))
    visited_total = min(100000, prior_visited + visited)
    if cycle_complete:
        next_cursor_state = {
            "completed_keys": [], "gap_keys": [], "pending_keys": [],
            "completed_count": 0, "gap_count": 0, "visited_count": 0,
        }
    else:
        next_cursor_state = {
            "completed_keys": sorted(completed_keys)[:10000],
            "gap_keys": sorted(gap_keys)[:10000],
            "pending_keys": sorted(pending_keys)[:10000],
            "completed_count": completed_total,
            "gap_count": gaps_total,
            "visited_count": visited_total,
        }
    status = (
        "NO_CHAIN_COMPONENTS" if not components
        else "COMPONENTS_REVALIDATED" if coverage_complete
        else "COMPONENTS_PROCESSED_WITH_GAPS" if cycle_complete
        else "COMPONENTS_PARTIALLY_REVALIDATED" if completed_total
        else "COMPONENTS_REVALIDATION_PENDING"
    )
    return {
        "status": status,
        "components_revalidated": completed_total,
        "components_completed_this_page": completed_current,
        "components_processed": processed,
        "candidate_components": total,
        "pending_components": pending,
        "pending_count": len(pending_keys),
        "validator_status_counts": validator_status_counts,
        "nested_status_counts": nested_status_counts,
        "coverage_complete": coverage_complete,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "cycle_complete": cycle_complete,
        "inventory_digest": inventory_digest,
        "start_offset": offset,
        "next_offset": next_offset,
        "processed_components": processed,
        "cursor_state": next_cursor_state,
        "retryable_pending": bool(pending_keys),
        "results": results,
        "note": (
            "Component checks were rerun after the validator refreshed program policy "
            "and structured scope. A chain remains unproven until an explicit dependency "
            "edge and reproducible combined security impact are independently demonstrated."
        ),
    }
