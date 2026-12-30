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


def completed_cycle_summary(prior_state: dict, candidate_count: int) -> dict:
    """Describe a persisted completed cycle without reporting historical work as current."""
    prior_state = prior_state if isinstance(prior_state, dict) else {}
    historical = max(0, int(
        prior_state.get("historical_components_revalidated",
                        prior_state.get("components_revalidated", 0)) or 0
    ))
    coverage = prior_state.get("coverage_complete") is True
    return {
        "status": "COMPONENT_REVALIDATION_CYCLE_ALREADY_COMPLETE",
        "results": [],
        "components_revalidated": 0,
        "historical_components_revalidated": historical,
        "components_processed": 0,
        "candidate_components": max(0, int(candidate_count or 0)),
        "pending_components": [],
        "next_offset": 0,
        "cycle_complete": True,
        "coverage_complete": coverage,
        "components_with_executed_checks": 0,
        "components_without_executed_checks": 0,
        "validator_status_counts": {},
        "nested_status_counts": {},
        "evidence_package_candidates": 0,
        "current_cycle_executed": False,
    }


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
    else:
        prior_pages_clean = prior_state.get("pages_clean") is True
        prior_completed = max(0, int(prior_state.get("completed_count", 0) or 0))
    if total:
        offset %= total
    else:
        offset = 0
    limit = max(1, min(int(max_components), 10000))
    page = components[offset:offset + limit]
    results, pending = [], []
    completed = 0
    processed = 0
    rate_limited = False
    retry_after_seconds = 0
    retryable_pending = False

    for component in page:
        endpoint = str(component["endpoint"])
        scope_ref = str(component["scope_reference"])
        if callable(rate_limit_checker) and rate_limit_checker(endpoint, scope_ref):
            pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                            "status": "DEFERRED_ASSET_RATE_LIMIT"})
            retryable_pending = True
            results.append({
                "endpoint": endpoint, "scope_reference": scope_ref,
                "class": str(component.get("class") or ""),
                "status": "DEFERRED_ASSET_RATE_LIMIT",
                "coverage_complete": False, "proof_status": "NOT_PROVEN",
                "edge_status": "NOT_EVALUATED",
            })
            # A rate-limited component is still pending work. Keep the cursor
            # on this exact component and stop the page so the next cycle retries
            # it after its asset-specific cooldown instead of silently skipping it.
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
            if outcome.get("rate_limited") is True:
                rate_limited = True
                retry_after_seconds = int(outcome.get("retry_after_seconds", 60) or 60)
            # A completed empty validator inventory is not a revalidated
            # component: no request/check ran, so it cannot count as coverage.
            nested_checks = [
                row for row in outcome.get("results", [])
                if isinstance(row, dict)
            ] if isinstance(outcome.get("results"), list) else []
            non_execution_prefixes = (
                "SKIPPED", "DEFERRED", "BLOCKED", "NOT_RUN", "UNAVAILABLE",
                "NO_", "UNTESTED", "PENDING", "ERROR", "FAILED", "INCOMPLETE", "RATE_LIMITED",
            )
            # A positive aggregate checks_run counter is not enough: malformed
            # adapters and old callers can report checks without returning any
            # per-check outcome. Require at least one explicit executed result.
            executed_checks = [
                row for row in nested_checks
                if str(row.get("status") or "").strip()
                and not str(row.get("status") or "").strip().upper().startswith(
                    non_execution_prefixes
                )
            ]
            is_complete = (
                outcome.get("coverage_complete") is True
                and checks_run > 0
                and bool(executed_checks)
            )
            if not is_complete:
                pending.append({"endpoint": endpoint, "scope_reference": scope_ref,
                                "status": validator_status})
            else:
                completed += 1
                processed += 1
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
                terminal_skip = validator_status in {
                    "NO_SAFE_METHOD_ENDPOINTS", "NO_ELIGIBLE_ENDPOINTS",
                    "SKIPPED_NO_OWNED_FIXTURE", "FIXTURE_ENDPOINT_NOT_IN_DISCOVERED_INVENTORY",
                    "BLOCKED_FIXTURE_TEMPLATE", "BLOCKED_SCOPE_RECHECK",
                    "BLOCKED_POLICY", "BLOCKED_POLICY_AUTOMATION_PROHIBITED",
                }
                retryable = (
                    outcome.get("rate_limited") is True
                    or outcome.get("request_budget_exhausted") is True
                    or outcome.get("response_incomplete") is True
                    or not terminal_skip
                )
                if retryable:
                    # Preserve this exact component as the next cursor item.
                    # Transient errors and incomplete responses must not be
                    # advanced past merely because a later component is runnable.
                    retryable_pending = True
                    break
                processed += 1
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
            break

    # Surface nested validator outcomes separately from component coverage.
    # A completed check is not an independently validated vulnerability.
    validator_status_counts: dict[str, int] = {}
    nested_status_counts: dict[str, int] = {}
    evidence_package_candidates = 0
    components_with_executed_checks = 0
    components_without_executed_checks = 0
    for row in results:
        validator_status = str(
            row.get("validator_status") or row.get("status") or "UNKNOWN"
        ).upper()
        validator_status_counts[validator_status] = (
            validator_status_counts.get(validator_status, 0) + 1
        )
        nested_rows = row.get("results") if isinstance(row.get("results"), list) else []
        has_executed_check = any(
            isinstance(nested, dict)
            and str(nested.get("status") or "").strip()
            and not str(nested.get("status") or "").strip().upper().startswith((
                "SKIPPED", "DEFERRED", "BLOCKED", "NOT_RUN", "UNAVAILABLE",
                "NO_", "NOT_RUN", "UNTESTED", "PENDING", "ERROR", "FAILED", "INCOMPLETE", "RATE_LIMITED",
            ))
            for nested in nested_rows
        )
        if has_executed_check:
            components_with_executed_checks += 1
        elif row.get("endpoint") and row.get("scope_reference"):
            components_without_executed_checks += 1
        for nested in nested_rows:
            if not isinstance(nested, dict):
                continue
            nested_status = ":".join(filter(None, (
                str(nested.get("check") or "").upper(),
                str(nested.get("status") or "").upper(),
            ))) or "UNKNOWN"
            nested_status_counts[nested_status] = nested_status_counts.get(nested_status, 0) + 1
            if (nested.get("proof_status") == "EVIDENCE_CAPTURED"
                    and isinstance(nested.get("evidence_package"), dict)
                    and nested.get("fixture_only") is not True
                    and str(nested.get("proof_origin") or "").upper() != "APPROVED_FIXTURE_ONLY"):
                evidence_package_candidates += 1

    next_offset = offset + processed
    page_clean = (processed == len(page) and not pending and not retryable_pending
                  and not rate_limited)
    pages_clean = prior_pages_clean and page_clean
    completed_total = prior_completed + completed
    cycle_complete = next_offset >= total and not retryable_pending
    if next_offset >= total:
        next_offset = 0
    coverage_complete = cycle_complete and pages_clean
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
        },
        "processed_components": processed,
        "validator_status_counts": validator_status_counts,
        "nested_status_counts": nested_status_counts,
        "evidence_package_candidates": evidence_package_candidates,
        "components_with_executed_checks": components_with_executed_checks,
        "components_without_executed_checks": components_without_executed_checks,
        "current_cycle_executed": components_with_executed_checks > 0,
        "results": results,
        "note": (
            "Component checks were rerun after the validator refreshed program policy "
            "and structured scope. A chain remains unproven until an explicit dependency "
            "edge and reproducible combined security impact are independently demonstrated."
        ),
    }
