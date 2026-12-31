"""Honest runtime capability inventory for the live research worker.

Readiness is not proof: this module reports which research paths can run and
which still require owned fixtures or protocol-specific engineering.
"""
from __future__ import annotations

import os
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

from .chain_fixture_adapter import chain_fixture_readiness
from .class_validators import CLASS_SPECS, coverage_catalog
from .live_proof_registry import live_adapter_catalog, live_chain_edge_adapter_catalog
from .nuclei_runner import _nuclei_enabled, owned_interactsh_url
from .research_resources import count_wordlist_entries

# Genuine live-target signal checks executed by
# autonomous_validation.run_autonomous_live_checks, per class. A class listed
# here has live SIGNAL execution (category B in the phase-4 audit) even when
# its report-grade proof remains fixture-only; this never upgrades proof.
_LIVE_SIGNAL_CHECKS = {
    "cors": ("CORS_PREFLIGHT",),
    "http_host_header": ("HOST_HEADER_ORIGIN_CANARY",),
    "cache_deception": ("CACHE_DECEPTION_SUFFIX_CANARY",),
    "xss": ("REFLECTED_INPUT_CANARY",),
    "sql_injection": ("SQL_SYNTAX_ERROR_CANARY",),
    "open_redirect": ("OPEN_REDIRECT_CANARY",),
    "graphql": ("GRAPHQL_TYPENAME_READ_ONLY",),
    "template_injection": ("TEMPLATE_EXPRESSION_CANARY",),
    "information_disclosure": ("PASSIVE_HTTP_SECURITY_POSTURE",),
}


def _safe_int_env(name: str, default: int, minimum: int = 0, maximum: int | None = None) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    value = max(minimum, value)
    return min(value, maximum) if maximum is not None else value


def build_capability_snapshot() -> dict[str, Any]:
    catalog = coverage_catalog()
    rows = {}
    categories = Counter()
    for name, spec in CLASS_SPECS.items():
        runtime = catalog.get(name, {})
        if spec.mode in {"signal_only", "bounded_live_signal"}:
            category = "LIVE_TARGET_SIGNAL_ONLY"
            proof = "NOT_REPORT_PROOF"
        elif spec.mode in {"bounded_live_proof", "owned_live_proof"}:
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
            # Live signal execution exists independently of proof mode; e.g.
            # sql_injection executes a live differential canary while its
            # report-grade proof remains approved-fixture only.
            "live_signal_checks": list(_LIVE_SIGNAL_CHECKS.get(name, ())),
            "required_evidence": list(spec.evidence),
            "prohibited_methods": list(spec.forbidden),
        }
    from .skill_execution import build_skill_capability_catalog
    skill_capabilities = build_skill_capability_catalog()
    wordlist_counts = count_wordlist_entries()
    nuclei_binary = shutil.which("nuclei")
    nuclei_home = Path(os.getenv("HOME", "/data"))
    nuclei_template_dir = Path(os.getenv(
        "HUNTER350_NUCLEI_TEMPLATE_DIR",
        os.getenv("NUCLEI_TEMPLATES_DIR", str(nuclei_home / "nuclei-templates")),
    ))
    nuclei_enabled = _nuclei_enabled()
    return {
        "schema_version": 1,
        "active_discovery": {
            "wordlist_name": "SecLists raft-large-words.txt",
            "wordlist_entries": wordlist_counts.get("raft_large_words", 0),
            "page_size": 100,
            "surface_endpoint_page_size": _safe_int_env("HUNTER350_MAX_SURFACE_ENDPOINTS_PER_CYCLE", 250, 1),
            "javascript_script_page_size": _safe_int_env("HUNTER350_MAX_JS_SCRIPTS_PER_CYCLE", 20, 1),
            "javascript_document_bytes": 2 * 1024 * 1024,
            "persistent_resume": True,
            "scope_rechecked_before_active_requests": True,
            "active_wordlist_validation": "SCOPE_RECHECKED_HEAD_AND_BOUNDED_RANGE_GET_HOST_ORIGIN_AND_PRIVATE_ROUTE_CACHE_HEADER_CHECKS",
        },
        "nuclei": {
            "enabled": nuclei_enabled,
            "binary_available": bool(nuclei_binary),
            "binary_path": nuclei_binary or "",
            "template_directory": str(nuclei_template_dir),
            "templates_present": nuclei_template_dir.is_dir(),
            "dast_fuzzing_enabled": True,
            "query_parameter_fuzzing_templates_enabled": True,
            "payload_dictionary_templates_enabled": True,
            "read_only_graphql_post_enabled": True,
            "template_preflight_version": "6",
            "template_validation_before_scan": True,
            "network_error_pages_remain_pending": True,
            "default_retries": _safe_int_env("HUNTER350_NUCLEI_RETRIES", 1, 0, 5),
            "rate_limit_default": _safe_int_env("HUNTER350_NUCLEI_RATE_LIMIT", 10, 1),
            "rate_limit_hard_cap": None,
            "max_targets_per_cycle_default": _safe_int_env("HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE", 250, 1),
            "max_targets_per_cycle_hard_cap": None,
            "concurrency_default": _safe_int_env("HUNTER350_NUCLEI_CONCURRENCY", 1, 1),
            "concurrency_configurable": True,
            "bulk_size_default": _safe_int_env("HUNTER350_NUCLEI_BULK_SIZE", 1, 1),
            "bulk_size_configurable": True,
            "template_preflight": "PARSED_YAML_SCOPE_METHOD_BODY_AND_QUERY_DAST_VALIDATION",
            "rescan_interval_seconds": _safe_int_env("HUNTER350_NUCLEI_RESCAN_INTERVAL_SECONDS", 86400, 60),
            "included_tags": ["fuzz", "local", "txt-service", "intrusive"] + (["oast"] if owned_interactsh_url() else []),
            "default_file_ignore_list_overridden_for_preflighted_templates": True,
            "blocked_template_tags": ["dos", "denial-of-service", "stress", "flood", "load-test", "bruteforce", "brute-force", "password-spray", "destructive", "credential-stuffing"],
            "persistent_process_resume": "NUCLEI_SIGINT_RESUME_FILE_ON_PERSISTENT_VOLUME",
            "allowed_http_methods": ["GET", "HEAD", "OPTIONS", "POST_READ_ONLY_GRAPHQL_TYPENAME"],
            "blocked_state_changing_methods": ["PUT", "PATCH", "DELETE", "PROPFIND", "REPORT", "SEARCH", "PURGE", "MKCOL", "MOVE", "COPY", "LOCK", "UNLOCK", "PROPPATCH", "BIND", "UNBIND", "LINK", "UNLINK", "SUBSCRIBE", "UNSUBSCRIBE"],
            "fuzzing_scope": "GET_QUERY_PARAMETER_ONLY; DAST and payload dictionaries are enabled; unsafe, destructive, DoS, brute-force, internal-network and data-extraction payloads are rejected.",
            "raw_pipeline_requests_rejected": True,
            "blocked_http_methods": ["PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "PURGE", "MKCOL", "MOVE", "COPY", "LOCK", "UNLOCK", "PROPPATCH", "BIND", "UNBIND", "LINK", "UNLINK", "SUBSCRIBE", "UNSUBSCRIBE"],
            
            "url_path_scopes_are_template_path_bound": True,
            "raw_output_storage": "EPHEMERAL_SANITIZED_BEFORE_PERSISTENCE",
            "max_targets_per_cycle_environment": "HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE",
            "scope_rechecked_after_scan_before_match_retention": True,
            "query_parameter_fuzzing": True,
            "oast_uses_researcher_owned_server_only": True,
            "owned_oast_configured": bool(owned_interactsh_url()),
            "headless_testing": "SEPARATE_SCOPE_AWARE_PLAYWRIGHT_STAGE",
            "matches_are_report_proof": False,
        },
        "evidence_promotion": {
            "registered_adapter_required": True,
            "origin_bound_proof_required": True,
            "fresh_scope_and_policy_rechecked": True,
            "nuclei_matches_are_report_proof": False,
            "automatic_external_submission": False,
        },
        "classes_total": len(rows),
        "specialist_skills": skill_capabilities,
        "class_status_counts": dict(categories),
        "classes": rows,
        "live_proof_adapters": live_adapter_catalog(),
        "live_chain_edge_adapters": live_chain_edge_adapter_catalog(),
        "chain_capabilities": {
            "generic_live_chain_engine": {
                "status": "EVIDENCE_GATED_MULTI_HOP_ENGINE",
                "supports_multi_hop": True,
                "component_proofs_require_registered_live_adapters": True,
                "edge_proofs_require_explicit_dependency_and_combined_impact": True,
                "universal_class_live_coverage": False,
                "note": "The engine is class-agnostic; live proof coverage is limited to registered class-specific adapters.",
            },
            "scope_protocol_coverage": {
            "explicit_http_url_assets": True,
            "domain_and_wildcard_assets": "HTTP_AND_HTTPS_DEFAULT_PORTS",
            "supported_scope_asset_types": ["URL", "DOMAIN", "WILDCARD"],
            "unsupported_scope_asset_types": ["IP_ADDRESS", "CIDR", "ANDROID_APP", "IOS_APP", "SOURCE_CODE", "OTHER"],
            "nonstandard_ports": False,
            "private_ip_assets": "EXPLICIT_PRIVATE_IP_URL_ASSETS_ONLY_IN_ISOLATED_NUCLEI_PAGES",
            "nuclei_protocols": ["http"],
            "nuclei_non_http_protocols": ["dns", "tcp", "ssl", "websocket", "file", "code"],
            "nuclei_http_workflows": False,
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
        "researcher_email_delivery": {
            "enabled": True,
            "recipient": "Ineed2pnaga@gmail.com",
            "destination_type": "RESEARCHER_REVIEW_ONLY",
            "external_platform_submission": False,
            "evidence_gate_required": True,
        },
    }
