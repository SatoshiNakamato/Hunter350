"""Canonical extraction of normalized evidence artifact references."""
from __future__ import annotations


def evidence_artifact_from_package(package: object) -> str:
    """Return a bounded artifact reference from every supported evidence shape."""
    if not isinstance(package, dict):
        return ""
    evidence = package.get("evidence")
    candidates = (
        evidence.get("evidence_artifact") if isinstance(evidence, dict) else None,
        evidence.get("evidence_artifact_sha256") if isinstance(evidence, dict) else None,
        package.get("evidence_artifact"),
        package.get("evidence_artifact_sha256"),
    )
    for candidate in candidates:
        value = str(candidate or "").strip()
        if value:
            return value[:2000]
    return ""
