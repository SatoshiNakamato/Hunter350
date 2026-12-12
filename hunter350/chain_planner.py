"""Impact-chain hypothesis builder for every retained class of lead.

Low/unrated components remain eligible. Plans are research priorities, never proof
or permission; the live executor must re-check each asset's current program scope.
"""
from __future__ import annotations

from urllib.parse import urlsplit

MAX_CHAIN_PLANS = 250


def _valid_endpoint(value: str) -> bool:
    parsed = urlsplit(str(value or ""))
    return (parsed.scheme == "https" and bool(parsed.hostname)
            and not parsed.username and not parsed.password
            and parsed.port in (None, 443))


def _severity_rank(value: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(
        str(value or "").strip().lower(), 0
    )


CHAIN_CLASS_COMPATIBILITY = {
    "ssrf": {"information_disclosure", "privilege_escalation", "authorization", "idor", "file_handling"},
    "ssrf_open_redirect_chain": {"information_disclosure", "authorization", "privilege_escalation"},
    "open_redirect": {"oauth", "ssrf", "authentication", "jwt"},
    "authorization": {"idor", "privilege_escalation", "business_logic", "information_disclosure", "api_exposure"},
    "authentication": {"authorization", "idor", "privilege_escalation", "api_exposure", "oauth", "jwt"},
    "api_exposure": {"authorization", "idor", "information_disclosure"},
    "idor": {"privilege_escalation", "business_logic", "information_disclosure"},
    "sql_injection": {"information_disclosure", "privilege_escalation", "business_logic"},
    "nosql_injection": {"information_disclosure", "privilege_escalation", "business_logic"},
    "injection": {"information_disclosure", "privilege_escalation"},
    "command_injection": {"information_disclosure", "privilege_escalation"},
    "template_injection": {"xss", "dom_xss", "information_disclosure"},
    "xxe": {"ssrf", "information_disclosure", "path_traversal"},
    "path_traversal": {"information_disclosure", "file_handling"},
    "file_handling": {"xss", "deserialization", "path_traversal"},
    "xss": {"csrf", "business_logic", "authentication"},
    "dom_xss": {"csrf", "business_logic", "authentication"},
    "csrf": {"business_logic", "authorization"},
    "oauth": {"authentication", "authorization", "jwt"},
    "jwt": {"authentication", "authorization", "privilege_escalation"},
    "cache_poisoning": {"cache_deception", "information_disclosure", "xss"},
    "cache_deception": {"information_disclosure"},
    "request_smuggling": {"cache_poisoning", "cache_deception"},
    "graphql": {"authorization", "idor", "information_disclosure"},
    "race_condition": {"business_logic", "authorization", "privilege_escalation"},
    "websocket": {"authorization", "authentication"},
    "prototype_pollution": {"deserialization", "privilege_escalation"},
    "deserialization": {"command_injection", "privilege_escalation"},
    "clickjacking": {"csrf", "business_logic"},
    "cors": {"information_disclosure", "authentication", "authorization"},
    "http_host_header": {"oauth", "authentication", "information_disclosure"},
}


def build_chain_validation_queue(tasks: list[dict], *, max_plans: int = MAX_CHAIN_PLANS,
                                 start_offset: int = 0,
                                 cursor_digest: str = "", cursor_state: dict | None = None,
                                 context_nodes: list[dict] | None = None) -> dict:
    """Page every semantically compatible simple chain path; no fixed depth ceiling.

    The per-call plan count is a throughput budget, not a total search ceiling.
    Components are returned separately and paginated by the live revalidation executor.
    Out-of-scope references are passive context nodes and are never graph vertices
    that can be sent to an active validator.
    """
    import hashlib
    import json
    from itertools import islice

    if not isinstance(tasks, list):
        raise ValueError("tasks must be a list")
    candidates, seen = [], set()
    for task in tasks:
        if not isinstance(task, dict):
            continue
        kind = str(task.get("class") or "").strip().lower()
        endpoint = str(task.get("endpoint") or "")
        program = str(task.get("program") or "")
        scope_ref = str(task.get("scope_reference") or "")
        if not kind or not program or not scope_ref or not _valid_endpoint(endpoint):
            continue
        severity = str(task.get("severity") or "unrated").strip().lower()
        if severity not in {"low", "medium", "high", "critical", "unrated"}:
            severity = "unrated"
        key = (program, scope_ref, endpoint, kind)
        if key in seen:
            continue
        seen.add(key)
        candidates.append({**task, "severity": severity})

    candidates.sort(key=lambda row: (
        -_severity_rank(row.get("severity")),
        str(row.get("program") or ""),
        str(row.get("class") or ""),
        str(row.get("endpoint") or ""),
        str(row.get("scope_reference") or ""),
    ))
    canonical = [
        [str(row["program"]), str(row["scope_reference"]), str(row["endpoint"]),
         str(row["class"]), str(row.get("severity") or "unrated"),
         sorted(str(value).upper() for value in row.get("declared_methods", ["GET"]))]
        for row in candidates
    ]
    contextual_material = sorted(
        (
            str(node.get("program") or ""),
            str(node.get("source_scope_reference") or ""),
            str(node.get("host") or "").lower().rstrip("."),
            str(node.get("scope_status") or ""),
        )
        for node in (context_nodes or []) if isinstance(node, dict)
    )
    candidate_digest = hashlib.sha256(
        json.dumps([canonical, contextual_material], separators=(",", ":"),
                   ensure_ascii=True).encode()
    ).hexdigest()

    # Build a directed compatibility graph. Components on unrelated hosts and
    # different scope references are not combined without an explicit shared scope.
    adjacency: dict[int, list[int]] = {index: [] for index in range(len(candidates))}
    by_program_host: dict[tuple[str, str], list[int]] = {}
    by_program_scope: dict[tuple[str, str], list[int]] = {}
    candidate_hosts = []
    for index, row in enumerate(candidates):
        host = str(urlsplit(str(row["endpoint"])).hostname or "")
        candidate_hosts.append(host)
        by_program_host.setdefault((str(row["program"]), host), []).append(index)
        by_program_scope.setdefault((str(row["program"]), str(row["scope_reference"])), []).append(index)
    for left_index, left in enumerate(candidates):
        allowed_next = CHAIN_CLASS_COMPATIBILITY.get(str(left["class"]), set())
        if not allowed_next:
            continue
        related = set(
            by_program_host.get((str(left["program"]), candidate_hosts[left_index]), [])
            + by_program_scope.get((str(left["program"]), str(left["scope_reference"])), [])
        )
        adjacency[left_index] = sorted(
            right_index for right_index in related
            if right_index != left_index
            and str(candidates[right_index]["class"]) in allowed_next
        )

    def path_generator():
        for start_index in range(len(candidates)):
            stack = [(start_index, [start_index], iter(adjacency[start_index]))]
            while stack:
                current, path, children = stack[-1]
                try:
                    next_index = next(children)
                except StopIteration:
                    stack.pop()
                    continue
                if next_index in path:
                    continue
                existing_classes = {str(candidates[index]["class"]) for index in path}
                if str(candidates[next_index]["class"]) in existing_classes:
                    continue
                next_path = path + [next_index]
                yield [candidates[index] for index in next_path]
                stack.append((next_index, next_path, iter(adjacency[next_index])))

    # Persist the explicit DFS frontier. This avoids recounting or replaying
    # every earlier path on each worker restart, while keeping memory bounded by
    # the active path depth (duplicate classes are prohibited within a path).
    fresh_state = {"next_start": 0, "stack": []}
    state = dict(cursor_state) if isinstance(cursor_state, dict) else fresh_state
    if cursor_digest and cursor_digest != candidate_digest:
        state = fresh_state
    try:
        next_start = int(state.get("next_start", 0))
        raw_stack = state.get("stack", [])
        if next_start < 0 or next_start > len(candidates) or not isinstance(raw_stack, list):
            raise ValueError("invalid DFS cursor")
        stack = []
        for frame in raw_stack:
            if not isinstance(frame, dict):
                raise ValueError("invalid DFS frame")
            node = int(frame.get("node"))
            path = [int(value) for value in frame.get("path", [])]
            child_offset = int(frame.get("child_offset", 0))
            if (node < 0 or node >= len(candidates) or not path
                    or path[-1] != node or any(value < 0 or value >= len(candidates) for value in path)
                    or len(path) > len(candidates)
                    or child_offset < 0 or child_offset > len(adjacency[node])):
                raise ValueError("invalid DFS frame values")
            stack.append({"node": node, "path": path, "child_offset": child_offset})
        if len(stack) > len(candidates):
            raise ValueError("invalid DFS stack depth")
    except (TypeError, ValueError):
        next_start, stack = 0, []

    def next_path():
        nonlocal next_start
        while True:
            if not stack:
                if next_start >= len(candidates):
                    return None
                root = next_start
                next_start += 1
                stack.append({"node": root, "path": [root], "child_offset": 0})
            frame = stack[-1]
            children = adjacency[frame["node"]]
            if frame["child_offset"] >= len(children):
                stack.pop()
                continue
            child = children[frame["child_offset"]]
            frame["child_offset"] += 1
            if child in frame["path"]:
                continue
            classes_in_path = {str(candidates[index]["class"]) for index in frame["path"]}
            if str(candidates[child]["class"]) in classes_in_path:
                continue
            path = frame["path"] + [child]
            stack.append({"node": child, "path": path, "child_offset": 0})
            return [candidates[index] for index in path]

    offset = max(0, int(start_offset or 0))
    # Legacy offset-only cursors are supported for a one-time safe migration.
    if not isinstance(cursor_state, dict):
        for _ in range(offset):
            if next_path() is None:
                break
    limit = max(1, min(int(max_plans), MAX_CHAIN_PLANS))
    selected_groups = []
    for _ in range(limit):
        group = next_path()
        if group is None:
            break
        selected_groups.append(group)
    state_after_page = json.loads(json.dumps({
        "next_start": next_start, "stack": stack,
    }))
    has_more_hypotheses = next_path() is not None
    if has_more_hypotheses:
        next_start = state_after_page["next_start"]
        stack = state_after_page["stack"]
    else:
        next_start, stack = 0, []
    next_cursor_state = {"next_start": next_start, "stack": stack}
    next_offset = offset + len(selected_groups) if has_more_hypotheses else 0
    cycle_complete = not has_more_hypotheses

    context_by_scope: dict[str, list[dict]] = {}
    for node in context_nodes or []:
        if not isinstance(node, dict):
            continue
        program = str(node.get("program") or "")
        scope_ref = str(node.get("source_scope_reference") or "")
        host = str(node.get("host") or "").lower().rstrip(".")
        if (not program or not scope_ref or not host
                or node.get("context_only") is not True
                or node.get("interaction_allowed") is not False
                or node.get("scope_status") not in {"OUT_OF_SCOPE", "IN_SCOPE_OTHER_ASSET"}):
            continue
        safe = {
            "host": host[:253], "scheme": "https",
            "source": str(node.get("source") or "reference")[:40],
            "source_scope_reference": scope_ref[:120],
            "scope_status": str(node.get("scope_status")),
            "context_only": True, "interaction_allowed": False,
            "relationship": "PASSIVE_REFERENCE_ONLY",
        }
        context_by_scope.setdefault(program + "::" + scope_ref, []).append(safe)

    plans = []
    for group in selected_groups:
        classes = [item["class"] for item in group]
        severities = [item["severity"] for item in group]
        scope_references = sorted({item["scope_reference"] for item in group})
        dependencies = []
        for scope_ref in scope_references:
            dependencies.extend(context_by_scope.get(group[0]["program"] + "::" + scope_ref, []))
        plans.append({
            "id": "chain-" + str(offset + len(plans) + 1),
            "program": group[0]["program"],
            "scope_references": scope_references,
            "component_task_ids": [str(item.get("id") or "") for item in group],
            "component_classes": classes,
            "component_severities": severities,
            "components": [{
                "task_id": str(item.get("id") or ""),
                "endpoint": item["endpoint"],
                "scope_reference": item["scope_reference"],
                "class": item["class"],
                "severity": item["severity"],
                "declared_methods": list(item.get("declared_methods") or ["GET"]),
                "parameter_names": (
                    [str(item.get("parameter"))[:80]] if item.get("parameter") else
                    [str(value)[:80] for value in item.get("query_parameter_names", [])
                     if str(value).strip()][:10]
                ),
            } for item in group],
            "endpoints": [item["endpoint"] for item in group],
            "contextual_dependencies": dependencies,
            "status": "CHAIN_HYPOTHESIS_REQUIRES_COMPONENT_AND_EDGE_VALIDATION",
            "proof_status": "NOT_PROVEN",
            "severity_assessment": "UNRATED_PENDING_COMBINED_IMPACT_EVIDENCE",
            "priority_score": sum(_severity_rank(value) for value in severities),
            "test_objective": (
                "Investigate whether adjacent, semantically compatible components share "
                "a trust boundary or form a reproducible path to greater confidentiality, "
                "integrity, or availability impact. Re-check every active component's "
                "current program scope and policy. Contextual dependency nodes are passive-only."
            ),
            "required_evidence": [
                "Current program eligibility, policy, and scope for every active component",
                "Independent reproduction of each component",
                "A demonstrated dependency or shared trust boundary between adjacent components",
                "A reproducible combined security consequence",
                "Alternative explanations and duplicate/root-cause overlap reviewed",
                "Combined severity assessed against the program rubric",
            ],
        })

    component_inventory = [{
        "program": item["program"],
        "endpoint": item["endpoint"],
        "scope_reference": item["scope_reference"],
        "class": item["class"],
        "severity": item["severity"],
        "declared_methods": list(item.get("declared_methods") or ["GET"]),
        "parameter_names": (
            [str(item.get("parameter"))[:80]] if item.get("parameter") else
            [str(value)[:80] for value in item.get("query_parameter_names", [])
             if str(value).strip()][:10]
        ),
    } for item in candidates]
    return {
        "status": "READY" if plans else "EMPTY",
        "plans": plans,
        "component_inventory": component_inventory,
        "candidate_count": len(candidates),
        "candidate_digest": candidate_digest,
        "hypothesis_offset": offset,
        "next_hypothesis_offset": next_offset,
        "total_hypotheses": None,
        "total_hypotheses_known": False,
        "next_cursor_state": next_cursor_state,

        "hypotheses_processed": len(selected_groups),
        "hypothesis_cycle_complete": cycle_complete,
        "low_and_unrated_included": True,
        "hypothesis_combinations_truncated": not cycle_complete,
        "all_candidates_retained_for_component_revalidation": len(component_inventory) == len(candidates),
    }
