"""Cross-cycle lead retrieval and safe follow-up queue construction."""
from __future__ import annotations

from urllib.parse import urlsplit


def followup_scan_result(leads: list[dict]) -> dict:
    """Rebuild a minimal inventory from retained HTTPS endpoints.

    Stored endpoints contain no query values. Only the original parameter name
    is reused; current scope and policy are rechecked by the live validator.
    """
    observations = []
    seen = set()
    for lead in leads:
        if not isinstance(lead, dict):
            continue
        url = str(lead.get("target_url") or "")
        parsed = urlsplit(url)
        scope_ref = str(lead.get("scope_reference") or "")
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.port not in (None, 443) or not scope_ref):
            continue
        key = (url, scope_ref)
        if key in seen:
            continue
        seen.add(key)
        parameter = str(lead.get("parameter") or "").strip()
        observations.append({
            "url": url,
            "scope_reference": scope_ref,
            "surface_manifest": {"endpoints": [{
                "url": url,
                "source": "persistent_lead_followup",
                "query_parameter_names": [parameter] if parameter else [],
                "class_hints": [],
            }]},
        })
    return {"status": "RETAINED_LEAD_FOLLOWUP", "scanned": [], "observations": observations}


def lead_chain_tasks(program_handle: str, leads: list[dict]) -> list[dict]:
    """Translate retained lead metadata into chain hypotheses, never proof."""
    aliases = {
        "cors_preflight": "cors",
        "reflected_input_canary": "xss",
        "sql_syntax_error_canary": "sql_injection",
        "template_expression_canary": "template_injection",
        "open_redirect_canary": "open_redirect",
        "graphql_typename_read_only": "graphql",
        "passive_http_security_posture": "information_disclosure",
    }
    rows, seen = [], set()
    for lead in leads:
        if not isinstance(lead, dict) or lead.get("program") != program_handle:
            continue
        endpoint = str(lead.get("target_url") or "")
        scope_ref = str(lead.get("scope_reference") or "")
        raw_kind = str(lead.get("check") or lead.get("class") or "").strip().lower()
        kind = aliases.get(raw_kind, raw_kind)
        if not endpoint or not scope_ref or not kind:
            continue
        key = (endpoint, scope_ref, kind)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "id": str(lead.get("fingerprint") or "")[:64],
            "program": program_handle,
            "endpoint": endpoint,
            "scope_reference": scope_ref,
            "class": kind,
            "parameter": str(lead.get("parameter") or "")[:80],
            "query_parameter_names": (
                [str(lead.get("parameter"))[:80]] if lead.get("parameter") else []
            ),
            "severity": "unrated",
            "source": "persistent_lead_ledger",
            "status": "LEAD_ONLY",
            "proof_status": "NOT_PROVEN",
        })
    return rows
