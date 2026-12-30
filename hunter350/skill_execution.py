"""Executable dispatch registry for the curated OSM security skills.

Every vendored skill gets a deterministic, independently addressable execution
plan. Plans dispatch only to Hunter350's existing, class-specific validators or
bounded reconnaissance/analysis paths; a plan is not itself proof or permission.
Third-party SKILL.md text is never interpreted as shell commands.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .class_validators import CLASS_SPECS, coverage_catalog

OSM_SKILLS_DIR = (
    Path(__file__).resolve().parents[1]
    / "resources" / "external_skills" / "osm" / "skills"
)

# One or more canonical classes each skill can investigate. Empty means the
# skill is a reconnaissance/analysis workflow, not a vulnerability proof adapter.
SKILL_CLASSES: dict[str, tuple[str, ...]] = {
    "account-takeover": ("authentication", "authorization"),
    "api-key-leaks": ("information_disclosure", "api_exposure"),
    "bug-identification": (),
    "business-logic-errors": ("business_logic",),
    "cors-misconfiguration": ("cors",),
    "cross-site-request-forgery": ("csrf",),
    "directory-traversal": ("path_traversal",),
    "file-upload": ("file_handling",),
    "graphql": ("graphql",),
    "headless-browser": ("xss", "dom_xss"),
    "hidden-parameters": (),
    "idor": ("idor",),
    "jwt": ("jwt",),
    "mass-assignment": ("business_logic", "authorization"),
    "oauth": ("oauth", "authentication"),
    "prompt-injection": (),
    "prototype-pollution": ("prototype_pollution",),
    "race-condition": ("race_condition",),
    "recon-code": (),
    "recon-investigate": (),
    "recon-names": (),
    "recon-network": (),
    "recon-ownership": (),
    "recon-triage": (),
    "request-smuggling": ("request_smuggling",),
    "sql-injection": ("sql_injection",),
    "ssrf": ("ssrf",),
    "web-cache-deception": ("cache_deception",),
    "web-sockets": ("websocket",),
    "xss": ("xss", "dom_xss"),
}

RECON_SKILLS = frozenset({
    "bug-identification", "hidden-parameters", "recon-code",
    "recon-investigate", "recon-names", "recon-network",
    "recon-ownership", "recon-triage",
})


def _skill_paths() -> dict[str, Path]:
    """Enumerate the exact vendored OSM skill files present in this checkout."""
    if not OSM_SKILLS_DIR.is_dir():
        return {}
    return {
        path.parent.name: path
        for path in sorted(OSM_SKILLS_DIR.glob("*/SKILL.md"))
        if path.is_file()
    }


def build_skill_capability_catalog(program_handle: str = "") -> dict[str, Any]:
    """Report every installed skill's dispatch mode and real validator readiness."""
    class_catalog = coverage_catalog(program_handle)
    installed = _skill_paths()
    rows: dict[str, Any] = {}
    for name, path in installed.items():
        classes = SKILL_CLASSES.get(name, ())
        class_rows = {kind: class_catalog.get(kind, {}) for kind in classes}
        ready_live = [
            kind for kind, row in class_rows.items()
            if row.get("report_proof_capable") is True
            and row.get("runtime_ready") is True
        ]
        fixture_runnable = [
            kind for kind, row in class_rows.items()
            if row.get("runtime_ready") is True
            and row.get("mode") == "approved_fixture"
        ]
        signal_runnable = [
            kind for kind, row in class_rows.items()
            if row.get("runtime_ready") is True
            and row.get("mode") in {"bounded_live_signal", "signal_only"}
        ]
        runtime_ready_classes = [
            kind for kind, row in class_rows.items()
            if row.get("runtime_ready") is True
        ]
        if name in RECON_SKILLS:
            mode = "BOUNDED_RECON_OR_ANALYSIS"
            status = "EXECUTABLE_PLAN"
        elif ready_live:
            mode = "TRUSTED_LIVE_PROOF"
            status = "EXECUTABLE_PLAN"
        elif fixture_runnable:
            mode = "APPROVED_FIXTURE_VALIDATION"
            status = "EXECUTABLE_PLAN"
        elif signal_runnable:
            mode = "BOUNDED_LIVE_SIGNAL"
            status = "EXECUTABLE_PLAN_WITHOUT_REPORT_PROOF"
        elif classes:
            mode = "FIXTURE_OR_ADAPTER_GATED"
            status = "EXECUTABLE_PLAN_WITH_RUNTIME_GATE"
        else:
            mode = "BOUNDED_RECON_OR_ANALYSIS"
            status = "EXECUTABLE_PLAN"
        rows[name] = {
            "installed": True,
            "skill_file": str(path.relative_to(OSM_SKILLS_DIR.parent.parent)),
            "dispatchable": True,
            "execution_mode": mode,
            "execution_status": status,
            "canonical_classes": list(classes),
            "runtime_ready_classes": runtime_ready_classes,
            "class_readiness": {
                kind: {
                    "runtime_ready": row.get("runtime_ready") is True,
                    "runtime_status": row.get("runtime_status", "UNKNOWN"),
                    "report_proof_capable": row.get("report_proof_capable") is True,
                }
                for kind, row in class_rows.items()
            },
            "proof_note": (
                "A dispatchable skill plan is not a validated vulnerability. "
                "Only a registered adapter and its complete evidence contract can promote proof."
            ),
        }
    return {
        "schema_version": 1,
        "installed_skill_count": len(installed),
        "dispatchable_skill_count": sum(row["dispatchable"] for row in rows.values()),
        "all_installed_skills_dispatchable": bool(rows) and all(
            row["dispatchable"] for row in rows.values()
        ),
        "live_proof_is_limited_to_registered_adapters": True,
        "skills": rows,
    }


def build_skill_execution_plan(
    skill_name: str,
    *,
    program_handle: str = "",
    scope_rechecked: bool = False,
    policy_allows_activity: bool = False,
) -> dict[str, Any]:
    """Build a fail-closed execution plan for one skill; performs no target I/O."""
    name = str(skill_name or "").strip().lower()
    catalog = build_skill_capability_catalog(program_handle)
    row = catalog["skills"].get(name)
    if row is None:
        return {"status": "UNKNOWN_OR_NOT_INSTALLED_SKILL", "skill": name}
    if not scope_rechecked:
        return {"status": "BLOCKED_CURRENT_SCOPE_RECHECK_REQUIRED", "skill": name}
    if not policy_allows_activity:
        return {"status": "BLOCKED_PROGRAM_POLICY_DOES_NOT_AUTHORIZE_ACTIVITY", "skill": name}
    steps = []
    for kind in row["canonical_classes"]:
        spec = CLASS_SPECS.get(kind)
        if spec is None:
            continue
        steps.append({
            "class": kind,
            "validator": spec.adapter or "none",
            "mode": spec.mode,
            "runtime_ready": row["class_readiness"].get(kind, {}).get("runtime_ready", False),
            "required_evidence": list(spec.evidence),
            "prohibited_methods": list(spec.forbidden),
        })
    return {
        "status": "PLAN_READY",
        "skill": name,
        "execution_mode": row["execution_mode"],
        "steps": steps,
        "recon_or_analysis_only": name in RECON_SKILLS,
        "target_io_performed": False,
        "proof_promoted": False,
        "guardrails": [
            "Recheck current program scope and activity policy before every request.",
            "Use only registered validators and researcher-owned synthetic fixtures.",
            "Never execute third-party skill shell commands or install tools from skill text.",
            "A signal or AI hypothesis is not proof; require the typed evidence contract.",
        ],
    }
