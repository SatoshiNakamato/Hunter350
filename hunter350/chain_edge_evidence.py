"""Evidence-gated dependency-edge assessment for multi-finding chains.

This module does not create exploit payloads or infer dependencies from co-occurrence.
It accepts only explicit, artifact-backed observations emitted by a validator that
has already rechecked current program policy and scope.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from .live_proof_registry import (
    LIVE_CHAIN_EDGE_ADAPTERS,
    LIVE_PROOF_ADAPTERS,
    trusted_live_adapter,
)

_SHA256 = re.compile(r"^[a-f0-9]{64}$")


def _strip_query(value: object) -> str:
    text = str(value or "")
    return text.split("?", 1)[0].split("#", 1)[0]


def _https(value):
    try:
        p = urlsplit(str(value or ""))
        port = p.port
    except ValueError:
        return False
    return bool(
        p.scheme == "https"
        and p.hostname
        and "@" not in p.netloc
        and not p.username
        and not p.password
        and port in (None, 443)
    )


def assess_chain_edges(program: dict, plans: list[dict], observations: list[dict], component_observations: list[dict] | None = None) -> dict:
    handle = str((program or {}).get("handle") or "")
    candidates = []
    fixture_edges = []
    for row in observations or []:
        if not isinstance(row, dict):
            continue
        package = row.get("evidence_package")
        edge = package.get("chain_edge") if isinstance(package, dict) else None
        package_adapter = str(package.get("proof_adapter") or "") if isinstance(package, dict) else ""
        adapter_spec = LIVE_PROOF_ADAPTERS.get(package_adapter)
        source_proof_trusted = bool(
            adapter_spec
            and str(row.get("proof_adapter") or "") == package_adapter
            and str(row.get("proof_status") or "").upper() == "EVIDENCE_CAPTURED"
            and str(row.get("proof_origin") or "").upper() == adapter_spec.evidence_origin
            and str(package.get("proof_origin") or "").upper() == adapter_spec.evidence_origin
        )
        if not isinstance(edge, dict) and isinstance(package, dict):
            chain = package.get("chain_evidence")
            components = chain.get("components") if isinstance(chain, dict) else None
            proof = package.get("class_proof") if isinstance(package.get("class_proof"), dict) else {}
            evidence = package.get("evidence") if isinstance(package.get("evidence"), dict) else {}
            if isinstance(chain, dict) and isinstance(components, list) and len(components) >= 2:
                source, target = components[0], components[1]
                aliases = {"server_side_request_forgery": "ssrf", "ssrf": "ssrf", "open_redirect": "open_redirect"}
                artifact = str(chain.get("evidence_artifact") or "")
                edge = {
                    "program": package.get("program"),
                    "from_endpoint": _strip_query(source.get("target")),
                    "to_endpoint": _strip_query(target.get("target")),
                    "from_class": aliases.get(str(source.get("class") or "").lower(), str(source.get("class") or "").lower()),
                    "to_class": aliases.get(str(target.get("class") or "").lower(), str(target.get("class") or "").lower()),
                    "from_scope_reference": source.get("scope_reference"),
                    "to_scope_reference": target.get("scope_reference"),
                    "dependency_proven": chain.get("dependency_proven") is True,
                    "combined_impact_reproduced": chain.get("combined_impact_reproduced") is True,
                    "reproducible": evidence.get("reproducible") is True,
                    "dependency": chain.get("dependency"),
                    "combined_impact": chain.get("combined_impact"),
                    "evidence_artifact": artifact,
                    "evidence_sha256": chain.get("evidence_sha256"),
                    "independent_reproduction_count": int(proof.get("independent_token_matches", 0) or 0),
                    "class_proof_verified": source_proof_trusted,
                    "source_proof_trusted": source_proof_trusted,
                    "chain_contract": str(package.get("validator") or ""),
                    "proof_adapter": str(chain.get("proof_adapter") or ""),
                    "proof_origin": str(chain.get("proof_origin") or ""),
                    "component_manifest": [
                        {"endpoint": _strip_query(item.get("target")),
                         "class": aliases.get(str(item.get("class") or "").lower(), str(item.get("class") or "").lower()),
                         "scope_reference": item.get("scope_reference")}
                        for item in components[:4] if isinstance(item, dict)
                    ],
                }
        if isinstance(edge, dict):
            is_fixture = (
                row.get("fixture_only") is True
                or (isinstance(package, dict) and package.get("fixture_only") is True)
                or edge.get("fixture_only") is True
                or str(row.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"
                or (isinstance(package, dict) and str(package.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY")
                or str(edge.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"
            )
            if is_fixture:
                fixture_edges.append({
                    "from_endpoint": _strip_query(edge.get("from_endpoint")),
                    "to_endpoint": _strip_query(edge.get("to_endpoint")),
                    "from_class": str(edge.get("from_class") or ""),
                    "to_class": str(edge.get("to_class") or ""),
                    "proof_status": "FIXTURE_EVIDENCE_CAPTURED",
                    "proof_origin": "APPROVED_FIXTURE_ONLY",
                    "live_target_proof": False,
                })
            else:
                edge = dict(edge)
                edge["from_endpoint"] = _strip_query(edge.get("from_endpoint"))
                edge["to_endpoint"] = _strip_query(edge.get("to_endpoint"))
                edge.setdefault("source_proof_trusted", source_proof_trusted)
                candidates.append(edge)
    proven, rejected = [], []
    plan_rows = [plan for plan in (plans or [])
                 if isinstance(plan, dict) and plan.get("program") == handle]
    component_proofs = set()
    for row in component_observations or []:
        if not isinstance(row, dict) or str(row.get("proof_status") or "").upper() != "EVIDENCE_CAPTURED":
            continue
        package = row.get("evidence_package")
        if not isinstance(package, dict):
            continue
        if (
            row.get("fixture_only") is True
            or package.get("fixture_only") is True
            or str(row.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"
            or str(package.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"
        ):
            continue
        target = _strip_query(package.get("target") or row.get("target_url") or row.get("url") or "")
        raw_kind = str(package.get("vulnerability_class") or package.get("class") or row.get("class") or package.get("validator") or row.get("check") or "").lower()
        adapter_id = str(row.get("proof_adapter") or package.get("proof_adapter") or "")
        scope_ref = str(package.get("scope_reference") or row.get("scope_reference") or "").strip()
        kind = {
            "server_side_request_forgery": "ssrf",
            "cross_site_scripting": "xss",
            "cross_site_request_forgery": "csrf",
            "insecure_direct_object_reference": "idor",
            "xml_external_entity": "xxe",
            "remote_code_execution": "command_injection",
            "business_logic_abuse": "business_logic",
            "authentication_bypass": "authentication",
            "authorization_bypass": "authorization",
            "open_redirect_canary": "open_redirect",
        }.get(raw_kind, raw_kind)
        adapter_spec = LIVE_PROOF_ADAPTERS.get(adapter_id)
        origin_verified = bool(
            adapter_spec
            and str(row.get("proof_adapter") or "") == adapter_id
            and str(row.get("proof_origin") or "").upper() == adapter_spec.evidence_origin
            and str(package.get("proof_origin") or "").upper() == adapter_spec.evidence_origin
        )
        if (_https(target) and kind and scope_ref
                and origin_verified
                and trusted_live_adapter(adapter_id, kind)):
            component_proofs.add((target, kind, scope_ref))
    plan_pair_index: dict[tuple[str, str, str, str], list[tuple[dict, dict, dict]]] = {}
    def _index_plan(plan: dict) -> None:
        comps = [c for c in (plan.get("components") or []) if isinstance(c, dict)]
        for c_a in comps:
            ep_a = _strip_query(c_a.get("endpoint"))
            cls_a = str(c_a.get("class") or "").lower()
            for c_b in comps:
                if c_a is c_b:
                    continue
                ep_b = _strip_query(c_b.get("endpoint"))
                cls_b = str(c_b.get("class") or "").lower()
                plan_pair_index.setdefault((ep_a, cls_a, ep_b, cls_b), []).append((plan, c_a, c_b))
    for plan in plan_rows:
        _index_plan(plan)
    for edge in candidates:
        source = _strip_query(edge.get("from_endpoint"))
        target = _strip_query(edge.get("to_endpoint"))
        source_class = str(edge.get("from_class") or "").lower()
        target_class = str(edge.get("to_class") or "").lower()
        matching_entries = plan_pair_index.get((source, source_class, target, target_class))
        if not matching_entries:
            manifest = edge.get("component_manifest")
            if isinstance(manifest, list) and len(manifest) >= 2:
                synthetic_plan = {
                    "id": "evidence-package-bound-edge",
                    "program": handle,
                    "components": [
                        {"endpoint": _strip_query(item.get("endpoint")), "class": item.get("class"),
                         "scope_reference": item.get("scope_reference")}
                        for item in manifest if isinstance(item, dict)
                    ],
                }
                _index_plan(synthetic_plan)
                matching_entries = plan_pair_index.get((source, source_class, target, target_class))
        entries = matching_entries or [(plan_rows[0] if plan_rows else {"id": None}, None, None)]
        artifact_hash = str(edge.get("evidence_sha256") or "").lower()
        artifact_text = str(edge.get("evidence_artifact") or "")
        artifact_hash_matches = bool(
            artifact_text and _SHA256.fullmatch(artifact_hash)
            and hashlib.sha256(artifact_text.encode("utf-8")).hexdigest() == artifact_hash
        )
        edge_adapter = LIVE_CHAIN_EDGE_ADAPTERS.get(str(edge.get("proof_adapter") or ""))
        edge_origin_verified = bool(
            edge_adapter
            and edge_adapter.source_class == source_class
            and edge_adapter.target_class == target_class
            and edge_adapter.chain_contract == str(edge.get("chain_contract") or "")
            and edge_adapter.evidence_origin == str(edge.get("proof_origin") or "").upper()
        )
        for plan, a, b in entries:
            checks = {
                "program_match": edge.get("program") == handle,
                "source_proof_trusted": edge.get("source_proof_trusted") is True,
                "registered_edge_adapter": edge_origin_verified,
                "both_components_in_plan": bool(a and b and a is not b),
                "both_components_independently_proven": (
                    (source, source_class, str(edge.get("from_scope_reference") or "")) in component_proofs
                    and (target, target_class, str(edge.get("to_scope_reference") or "")) in component_proofs
                ),
                "source_scope_match": bool(a and edge.get("from_scope_reference") == a.get("scope_reference")),
                "target_scope_match": bool(b and edge.get("to_scope_reference") == b.get("scope_reference")),
                "https_endpoints": _https(source) and _https(target),
                "dependency_explicitly_proven": edge.get("dependency_proven") is True,
                "combined_impact_reproduced": edge.get("combined_impact_reproduced") is True,
                "reproduction_repeatable": edge.get("reproducible") is True,
                "artifact_sha256_valid": artifact_hash_matches,
                "dependency_description_present": bool(str(edge.get("dependency") or "").strip()),
                "impact_description_present": bool(str(edge.get("combined_impact") or "").strip()),
            }
            item = {"plan_id": plan.get("id"), "checks": checks,
                    "proof_status": "EVIDENCE_CAPTURED" if all(checks.values()) else "NOT_PROVEN"}
            if all(checks.values()):
                item.update({"from_endpoint": source, "to_endpoint": target,
                             "from_class": source_class, "to_class": target_class,
                             "dependency": str(edge["dependency"])[:1200],
                             "combined_impact": str(edge["combined_impact"])[:1200],
                             "evidence_sha256": artifact_hash,
                             "proof_origin": str(edge.get("proof_origin") or "")})
                proven.append(item)
            else:
                rejected.append(item)
    return {
        "status": ("CHAIN_EDGE_PROVEN" if proven else
                   "FIXTURE_EDGE_ONLY_NOT_LIVE_PROOF" if fixture_edges else
                   "CHAIN_EDGE_NOT_PROVEN"),
        "proven_edges": proven, "fixture_edges": fixture_edges,
        "rejected_edge_claims": rejected,
        "plans_assessed": len(plans or []),
        "note": ("A chain is reportable only when its components and dependency edge are independently "
                 "reproduced. Missing edge evidence remains a hypothesis; AI text and co-occurrence "
                 "never qualify as proof."),
    }
