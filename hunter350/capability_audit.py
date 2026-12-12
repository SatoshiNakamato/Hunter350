"""Honest runtime capability inventory for the live research worker.

Readiness is not proof: this module reports which research paths can run and
which still require owned fixtures or protocol-specific engineering.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from .class_validators import CLASS_SPECS, coverage_catalog
from .chain_fixture_adapter import chain_fixture_readiness
from .live_proof_registry import live_adapter_catalog


def build_capability_snapshot() -> dict[str, Any]:
    catalog = coverage_catalog()
    rows = {}
    categories = Counter()
    for name, spec in CLASS_SPECS.items():
        runtime = catalog.get(name, {})
        if spec.mode in {"signal_only", "bounded_live_signal"}:
            category = "LIVE_TARGET_SIGNAL_ONLY"
            proof = "NOT_REPORT_PROOF"
        elif spec.mode == "bounded_live_proof":
            category = "LIVE_TARGET_PROOF_ADAPTER"
            proof = "REQUIRES_CAPTURED_CLASS_EVIDENCE"
        elif spec.mode == "owned_callback":
            category = "LIVE_TARGET_CALLBACK_WITH_RESEARCHER_ENDPOINT"
            proof = "REQUIRES_VERIFIED_CALLBACK_AND_IMPACT"
        elif spec.mode in {"owned_fixture", "owned_browser_fixture"}:
            category = "RESEARCHER_OWNED_FIXTURE_ONLY"
            proof = "FIXTURE_EVIDENCE_ONLY"
        elif spec.mode == "approved_fixture":
            category = "APPROVED_FIXTURE_ONLY"
            proof = "FIXTURE_EVIDENCE_ONLY"
        else:
            category = "NOT_AUTOMATED"
            proof = "NOT_PROVEN"
        categories[category] += 1
        rows[name] = {
            "category": category,
            "adapter": spec.adapter,
            "runtime_ready": runtime.get("runtime_ready") is True,
            "runtime_status": runtime.get("runtime_status", "UNKNOWN"),
            "proof_status": proof,
            "required_evidence": list(spec.evidence),
            "prohibited_methods": list(spec.forbidden),
        }
    return {
        "schema_version": 1,
        "classes_total": len(rows),
        "class_status_counts": dict(categories),
        "classes": rows,
        "live_proof_adapters": live_adapter_catalog(),
        "chain_capabilities": {
            "generic_live_chain_engine": {
                "status": "EVIDENCE_GATED_MULTI_HOP_ENGINE",
                "supports_multi_hop": True,
                "component_proofs_require_registered_live_adapters": True,
                "edge_proofs_require_explicit_dependency_and_combined_impact": True,
                "universal_class_live_coverage": False,
                "note": "The engine is class-agnostic; live proof coverage is limited to registered class-specific adapters.",
            },
            "ssrf_to_open_redirect_to_owned_callback": {
                "status": "BOUNDED_CLASS_SPECIFIC_LIVE_EDGE_ADAPTER",
                "runtime_ready": catalog.get("ssrf_open_redirect_chain", {}).get("runtime_ready") is True,
                "proof_requirement": "two independent callback-token matches, current scope for both hops, and reproducible combined impact",
            },
            "other_dependency_edges": {
                "status": (
                    "APPROVED_FIXTURE_EDGE_ADAPTER_AVAILABLE"
                    if chain_fixture_readiness().get("ready") else
                    "APPROVED_FIXTURE_EDGE_ADAPTER_CONFIG_REQUIRED"
                ),
                "runtime_ready": chain_fixture_readiness().get("ready") is True,
                "live_target_status": "NOT_UNIVERSALLY_AUTOMATED",
                "proof_requirement": "independently proven components, current scope for both components and the approved edge fixture, explicit dependency, reproducible combined impact, and SHA-256-verified artifact; fixture proof is not live-target proof",
                "configured_fixture_edges": chain_fixture_readiness().get("configured_edges", 0),
            },
        },
        "meaning": (
            "Runtime readiness means an adapter or required configuration is present; "
            "it does not mean the class has been exercised against a live target or "
            "that a vulnerability exists. Only a validated, class-specific evidence "
            "package can establish a finding."
        ),
        "report_submission_enabled": False,
    }
