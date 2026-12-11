"""Class-specific controlled-fixture validation adapters.

The adapters below exercise an explicitly researcher-owned fixture service. They
never send these probes to HackerOne targets. The fixture service implements the
Hunter350 test contract and returns before/after observations for synthetic data.
Only loopback fixture URLs are accepted so a misconfiguration cannot turn this
runner into an arbitrary remote request engine.
"""
from __future__ import annotations

import json
import os
import secrets
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .class_validators import CLASS_SPECS, qualify_class_evidence

FIXTURE_PATH = "/__hunter350__/v1/validate"
TIMEOUT_SECONDS = 5
MAX_RESPONSE_BYTES = 16_384

# Nine engineering groups cover the advanced families requested in the A-Z plan.
FIXTURE_GROUPS = {
    "injection": ("sql_injection", "nosql_injection", "command_injection", "template_injection"),
    "browser": ("dom_xss", "xss", "csrf", "clickjacking"),
    "file_and_parser": ("xxe", "path_traversal", "file_handling", "deserialization"),
    "logic_and_concurrency": ("business_logic", "race_condition"),
    "cache_and_http": ("cache_poisoning", "cache_deception", "request_smuggling", "http_host_header"),
    "identity_and_tokens": ("jwt", "oauth", "authentication"),
    "authorization": ("idor", "authorization", "privilege_escalation", "api_exposure"),
    "network_and_chains": ("ssrf", "ssrf_open_redirect_chain", "open_redirect", "websocket"),
    "disclosure_and_runtime": ("information_disclosure", "prototype_pollution", "cors", "graphql"),
}


def _fixture_base() -> str | None:
    raw = os.getenv("H350_CLASS_FIXTURE_URL", "").strip()
    if not raw:
        return None
    parsed = urlsplit(raw)
    # Strict loopback-only HTTP service: no public IP, DNS name, or HTTPS remote.
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        return None
    return raw.rstrip("/")


def _request_fixture(base: str, vulnerability_class: str) -> dict:
    token = "h350-fixture-" + secrets.token_hex(12)
    body = json.dumps({
        "class": vulnerability_class,
        "correlation_token": token,
        "data_policy": "synthetic_only",
        "execution_policy": "fixture_local_only",
    }).encode("utf-8")
    request = Request(
        base + FIXTURE_PATH,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": "Hunter350-Fixture-Validator/1.0"},
    )
    try:
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except (HTTPError, URLError, TimeoutError, OSError):
        return {"status": "FIXTURE_UNAVAILABLE", "qualified": False}
    if len(raw) > MAX_RESPONSE_BYTES:
        return {"status": "FIXTURE_RESPONSE_TOO_LARGE", "qualified": False}
    try:
        result = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"status": "FIXTURE_INVALID_RESPONSE", "qualified": False}
    if not isinstance(result, dict) or result.get("correlation_token") != token:
        return {"status": "FIXTURE_CORRELATION_MISMATCH", "qualified": False}
    return result


def run_class_fixture_suite(*, program_authorized: bool = False,
                            scope_rechecked: bool = False) -> dict:
    """Run all registered class cases against the configured local fixture service.

    The local lab must affirm researcher ownership, synthetic data, and repeatable
    evidence. This result is a validator regression result, never a live-program
    finding and never eligible for report email.
    """
    base = _fixture_base()
    if not base:
        return {
            "status": "SKIPPED_NO_LOCAL_FIXTURE",
            "fixture_only": True,
            "reportable_findings": 0,
            "classes_tested": 0,
            "groups": list(FIXTURE_GROUPS),
        }
    if not (program_authorized and scope_rechecked):
        return {
            "status": "BLOCKED_AUTHORIZATION_CONTEXT",
            "fixture_only": True,
            "reportable_findings": 0,
            "classes_tested": 0,
        }

    results = []
    for group, classes in FIXTURE_GROUPS.items():
        for kind in classes:
            if kind not in CLASS_SPECS:
                continue
            raw = _request_fixture(base, kind)
            if raw.get("status") in {"FIXTURE_UNAVAILABLE", "FIXTURE_RESPONSE_TOO_LARGE",
                                     "FIXTURE_INVALID_RESPONSE", "FIXTURE_CORRELATION_MISMATCH"}:
                return {
                    "status": raw["status"],
                    "fixture_only": True,
                    "reportable_findings": 0,
                    "classes_tested": len(results),
                    "results": results,
                }
            evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
            # Fixture-only proof has separate labels and cannot be reused as live
            # program evidence. It must still satisfy each class evidence contract.
            proof = dict(evidence)
            proof.update({
                "scope_rechecked": True,
                "program_authorized": True,
                "researcher_owned_test_data": raw.get("researcher_owned_test_data") is True,
                "reproducible": raw.get("reproducible") is True,
                "evidence_artifact": str(raw.get("evidence_artifact") or ""),
                "impact_statement": str(raw.get("impact_statement") or ""),
            })
            qualified = qualify_class_evidence(kind, proof)
            results.append({
                "group": group,
                "class": kind,
                "status": "FIXTURE_CONTRACT_PASSED" if qualified.get("qualified") else raw.get("status", qualified.get("status", "NOT_PROVEN")),
                "qualified": bool(qualified.get("qualified")),
                "missing": qualified.get("missing", []),
                "fixture_only": True,
                "reportable": False,
            })
    return {
        "status": "COMPLETED",
        "mode": "synthetic_contract_self_test",
        "fixture_only": True,
        "reportable_findings": 0,
        "classes_tested": len(results),
        "classes_contracts_passed": sum(row["qualified"] for row in results),
        "results": results,
    }


def fixture_class_catalog() -> dict:
    return {
        group: [{"class": kind, "mode": CLASS_SPECS[kind].mode,
                 "required_evidence": list(CLASS_SPECS[kind].evidence)}
                for kind in classes if kind in CLASS_SPECS]
        for group, classes in FIXTURE_GROUPS.items()
    }
