"""Canonical protected runtime modules shared by both self-modification agents.

Security, scope, authorization, validation, evidence, persistence, and worker
lifecycle code must never be modified by an autonomous proposal.
"""
PROTECTED_MODULES = frozenset({
    "__init__.py", "__main__.py", "scope.py", "scope_guard.py", "safe_http.py",
    "policy.py", "rate_policy.py", "engine.py", "autonomous.py",
    "autonomous_validation.py", "registration.py", "registration_discovery.py",
    "account_access.py", "account_vault.py", "browser.py", "surface.py",
    "secret_impact.py", "authz_matrix.py", "validation.py", "validation_engine.py",
    "validators.py", "class_validators.py", "class_proof_contracts.py",
    "approved_fixture_validators.py", "impact_gate.py", "ssrf_validation.py",
    "live_proof_registry.py", "evidence_pipeline.py", "evidence_provenance.py",
    "findings.py", "correlation.py", "reporting.py", "poc_report.py",
    "vulnerability_chaining.py", "chain_planner.py", "chain_executor.py",
    "chain_edge_evidence.py", "chain_fixture_adapter.py", "hackerone.py",
    "nuclei_runner.py", "terminal.py", "upstream_tools.py", "wildcard_discovery.py",
    "research_memory.py", "research_knowledge.py", "research_resources.py",
    "research_tips.py", "research_intelligence.py", "research_evolution.py",
    "self_evolution.py", "adaptive_research.py", "contextual_learning.py",
    "resource_guard.py", "worker.py", "runtime_health.py", "status_dashboard.py",
    "capability_audit.py", "operations.py", "alerts.py", "email_outbox.py",
    "email_delivery.py", "public_research.py", "poc_intelligence.py",
    "self_maintenance.py", "engineering_agent.py",
})
