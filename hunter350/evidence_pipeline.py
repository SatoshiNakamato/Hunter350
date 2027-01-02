"""Impact-gated evidence ingestion, duplicate review, and chain reporting."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

from .alerts import send_detailed_report
from .email_outbox import FindingConflictError
from .live_proof_registry import (
    LIVE_CHAIN_EDGE_ADAPTERS,
    LIVE_PROOF_ADAPTERS,
    trusted_live_adapter,
)
from .poc_report import render_poc_report
from .policy import activity_policy_allows
from .program_library import fetch_program_details, fetch_structured_scopes
from .reporting import redact
from .research_memory import ResearchMemory
from .scope import scope_asset_from_api, url_is_in_scope
from .validators import validate_evidence_package
from .vulnerability_chaining import (
    IMPACT_WEIGHTS,
    discover_chains,
    explain_chain_rejections,
)


class EvidencePackageError(ValueError):
    pass

_URL = re.compile(r"https?://[^\s?#]+(?:\?[^\s#]*)?(?:#[^\s]*)?", re.IGNORECASE)


def _endpoint_identity(value: str) -> tuple[str, str, int, str] | None:
    """Canonical HTTP(S) scheme/host/port/path identity, excluding query and fragment values."""
    try:
        parsed = urlsplit(str(value or ""))
        if (parsed.scheme.lower() not in {"https", "http"} or not parsed.hostname
                or parsed.username or parsed.password
                or parsed.port not in (None, 443 if parsed.scheme.lower() == "https" else 80)):
            return None
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        return parsed.scheme.lower(), host, parsed.port or (443 if parsed.scheme.lower() == "https" else 80), parsed.path or "/"
    except (TypeError, ValueError, UnicodeError):
        return None


def _safe_text(value, limit: int = 2000) -> str:
    """Redact secrets and query values before any evidence reaches email."""
    text = redact(str(value or ""))
    text = _URL.sub(lambda match: match.group(0).split("?", 1)[0].split("#", 1)[0], text)
    return text[:limit]

def _read_regular_bytes(path: Path, label: str, max_bytes: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise EvidencePackageError(f"{label} could not be opened safely.") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise EvidencePackageError(f"{label} must be a single-link regular file.")
        if metadata.st_size > max_bytes:
            raise EvidencePackageError(f"{label} exceeds its configured size limit.")
        with os.fdopen(os.dup(fd), "rb") as stream:
            payload = stream.read(max_bytes + 1)
        if len(payload) > max_bytes:
            raise EvidencePackageError(f"{label} exceeds its configured size limit.")
        return payload
    finally:
        os.close(fd)

_CHAIN_CLASS_ALIASES = {
    "server_side_request_forgery": "ssrf", "owned_callback_ssrf": "ssrf",
    "cross_site_scripting": "xss", "isolated_browser_dom_canary": "xss",
    "isolated_browser_xss_canary": "xss", "reflected_input_canary": "xss",
    "cross_site_request_forgery": "csrf",
    "insecure_direct_object_reference": "idor",
    "xml_external_entity": "xxe",
    "remote_code_execution": "command_injection",
    "business_logic_abuse": "business_logic",
    "authentication_bypass": "authentication",
    "authorization_bypass": "authorization",
    "owned_synthetic_authorization": "authorization",
    "sql_syntax_error_canary": "sql_injection",
    "template_expression_canary": "template_injection",
    "graphql_read_only": "graphql",
    "cors_preflight": "cors",
}


def _chain_finding_class(finding: dict) -> str:
    # Package root causes arrive hyphenated ("server-side-request-forgery")
    # while assessor edge classes use underscored vulnerability classes.
    raw = str(finding.get("root_cause") or "").strip().lower().replace("-", "_")
    return _CHAIN_CLASS_ALIASES.get(raw, raw)


_CHAIN_CONTRACT_VALIDATORS = {
    str(spec.chain_contract) for spec in LIVE_CHAIN_EDGE_ADAPTERS.values()
}


def _resolve_chain_edges(edges: list[dict], findings: list[dict]) -> list[dict]:
    """Map persisted proven edges onto persisted findings, fail-closed.

    An edge resolves only when exactly one finding matches each side by
    (target, class). Ambiguous or missing matches are dropped: attaching
    an edge to a guessed finding would fabricate a chain relationship
    the evidence does not establish. Findings produced by chain-edge
    adapters are edge evidence, not independent components (their
    target/class duplicate the source component they traverse), so they
    are excluded from matching rather than treated as ambiguity.
    """
    by_endpoint_class: dict[tuple[str, str], list[str]] = {}
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("id") or "")
        if finding_id.rsplit("-", 1)[0] in _CHAIN_CONTRACT_VALIDATORS:
            continue
        key = (str(finding.get("target") or ""), _chain_finding_class(finding))
        by_endpoint_class.setdefault(key, []).append(finding_id)
    resolved = []
    for edge in edges or []:
        if not isinstance(edge, dict):
            continue
        def _edge_class(value) -> str:
            raw = str(value or "").strip().lower().replace("-", "_")
            return _CHAIN_CLASS_ALIASES.get(raw, raw)

        from_ids = by_endpoint_class.get(
            (str(edge.get("from_endpoint") or ""), _edge_class(edge.get("from_class"))),
            [],
        )
        to_ids = by_endpoint_class.get(
            (str(edge.get("to_endpoint") or ""), _edge_class(edge.get("to_class"))),
            [],
        )
        if len(from_ids) != 1 or len(to_ids) != 1 or from_ids[0] == to_ids[0]:
            continue
        artifact = str(edge.get("evidence_sha256") or "").strip()
        if not artifact:
            continue
        resolved.append({
            "source": from_ids[0], "target": to_ids[0],
            "dependency": str(edge.get("dependency") or ""),
            "combined_impact": str(edge.get("combined_impact") or ""),
            "evidence_artifact": artifact,
            "dependency_proven": True,
            "reproducible": True,
        })
    return resolved


def _live_chain_finding(package: dict, result, duplicate: dict, provenance: dict) -> dict:
    """Project a gate-validated live package into the discover_chains shape."""
    proof = package.get("evidence") if isinstance(package.get("evidence"), dict) else {}
    severity = str(package.get("severity") or "unrated").strip().lower()
    if severity not in {"critical", "high", "medium", "low", "informational", "unrated"}:
        severity = "unrated"
    return {
        "id": f"{getattr(result, 'validator', '')}-{str(duplicate.get('fingerprint') or '')[:12]}",
        "program": str(package.get("program") or ""),
        "target": str(package.get("target") or ""),
        "root_cause": str(package.get("root_cause") or getattr(result, "validator", "")),
        "impact_type": getattr(result, "impact_type", "unknown"),
        "severity": severity,
        "scope_confirmed": proof.get("scope_confirmed") is True,
        "policy_allows_test": proof.get("policy_allows_test") is True,
        "reproducible": proof.get("reproducible") is True,
        "actual_security_failure": proof.get("actual_security_failure") is True,
        "demonstrated_impact": proof.get("demonstrated_impact") is True,
        "researcher_controlled_data": proof.get("researcher_controlled_data") is True,
        "evidence_artifact": (
            _safe_text(proof.get("evidence_artifact"))
            + "; normalized-record-sha256=" + str(provenance.get("sha256") or "")
        ),
        "impact_statement": _safe_text(proof.get("impact_statement")),
        "reproduction_steps": _safe_text(proof.get("reproduction_steps")),
    }


def _evidence_storage_paths() -> tuple[Path, Path]:
    """Resolve private persistent evidence and provenance locations."""
    state_path = os.getenv("HUNTER350_RESEARCH_STATE", "").strip()
    base = Path(state_path).parent if state_path else Path(".hunter350-state")
    root = Path(os.getenv("HUNTER350_EVIDENCE_ROOT", str(base / "evidence")))
    manifest = Path(os.getenv(
        "HUNTER350_EVIDENCE_PROVENANCE_PATH",
        str(base / "evidence-provenance.jsonl"),
    ))
    return root, manifest


def _provenance_delivery_check(expected_event_hashes=()) -> tuple[bool, str]:
    """Verify the full provenance ledger before any report email cites it.

    Recording already revalidates the ledger hash chain on every append, but
    recorded artifact files are never re-hashed afterwards; this check closes
    that gap at the exact point of reliance (delivery). Failure withholds the
    email while retaining persisted records for operator repair and re-ingest.

    When the caller expects specific just-recorded events, an absent ledger
    or a ledger missing those events (deleted or replaced between recording
    and delivery) fails closed: the email would otherwise cite provenance
    hashes that no intact ledger contains. With no expected events, an
    absent ledger means nothing has been persisted in this storage view
    (fresh install), so there is nothing to verify.
    """
    root, manifest = _evidence_storage_paths()
    expected = {str(item or "") for item in expected_event_hashes if str(item or "")}
    if not manifest.exists():
        if expected:
            return False, "LEDGER_MISSING"
        return True, "NO_LEDGER_RECORDED"
    from .evidence_provenance import verify_provenance

    try:
        result = verify_provenance(root, manifest)
    except Exception as exc:  # noqa: BLE001 - fail closed at the delivery boundary
        return False, type(exc).__name__
    status = str(result.get("status") or "UNKNOWN")
    if status != "VERIFIED":
        return False, status
    if expected:
        try:
            ledger = _read_regular_bytes(manifest, "Provenance ledger", 16 * 1024 * 1024)
            present = set()
            for line in ledger.splitlines():
                if line.strip():
                    present.add(str(json.loads(line).get("event_hash") or ""))
        except Exception:  # noqa: BLE001 - fail closed at the delivery boundary
            return False, "LEDGER_UNREADABLE"
        if not expected <= present:
            return False, "LEDGER_EVENT_MISSING"
    return True, status


def _delivery_idempotency_key(subject: str, event_hashes) -> str:
    """Stable outbox key from provenance identity, immune to re-render drift.

    Rendered bodies contain volatile lines (generation timestamp, duplicate
    disposition) that change on replay; keying the outbox on those would
    resend the same finding, including after an UNCERTAIN SMTP outcome.
    """
    material = str(subject or "") + "\0" + "\0".join(
        sorted({str(item or "") for item in event_hashes if str(item or "")}))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


_DELIVERY_STATE_PRIORITY = ("UNCERTAIN", "FAILED", "PENDING", "SENDING", "UNKNOWN", "SENT")


def _worst_delivery_state(states) -> str:
    """Most conservative overall state across per-finding delivery rows."""
    present = {str(state or "UNKNOWN").upper() for state in states if str(state or "")}
    for candidate in _DELIVERY_STATE_PRIORITY:
        if candidate in present:
            return candidate
    return "UNKNOWN"


def _already_queued_finding_states(event_hashes) -> dict[str, tuple[str, str]]:
    """Map provenance event hash -> (state, last_error_type) for queued findings.

    A finding already present in the durable outbox — in any state,
    including SENT or quarantined UNCERTAIN — must never be emailed again
    merely because a later batch changed composition around it. Lookup
    failures fail open for dedup only: enqueueing re-checks the outbox and
    fails closed before any send.
    """
    from .email_outbox import report_finding_status

    states: dict[str, tuple[str, str]] = {}
    for event_hash in dict.fromkeys(
            str(item or "") for item in event_hashes if str(item or "")):
        try:
            row = report_finding_status(event_hash)
        except Exception as exc:  # noqa: BLE001 - dedup lookup only; enqueue revalidates
            print(f"Evidence outbox finding lookup unavailable: {type(exc).__name__}")
            continue
        if row is not None:
            states[event_hash] = (
                str(row.get("state") or "UNKNOWN"),
                str(row.get("last_error_type") or ""),
            )
    return states


def _record_validated_evidence(package: dict, result, duplicate: dict) -> dict:
    """Persist a normalized, redacted evidence record and hash it into the ledger.

    This record is derived from validator output; it is not a raw HTTP capture.
    Original request/response files must be retained separately when a validator
    or researcher has them.
    """
    root, manifest = _evidence_storage_paths()
    if root.is_symlink():
        raise EvidencePackageError("Evidence root must not be a symbolic link.")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root = root.resolve(strict=True)
    os.chmod(root, 0o700)
    proof = package.get("evidence") if isinstance(package.get("evidence"), dict) else {}
    steps = package.get("reproduction_steps") or proof.get("reproduction_steps") or []
    if isinstance(steps, str):
        steps = [steps]
    if not isinstance(steps, (list, tuple)):
        steps = []
    record = {
        "record_type": "NORMALIZED_EVIDENCE_RECORD_NOT_RAW_CAPTURE",
        "program": _safe_text(package.get("program"), 120),
        "target": _safe_text(package.get("target"), 500),
        "scope_reference": _safe_text(package.get("scope_reference"), 160),
        "title": _safe_text(package.get("title"), 240),
        "validator": _safe_text(package.get("validator"), 100),
        "vulnerability_class": _safe_text(
            package.get("vulnerability_class") or package.get("class"), 100
        ),
        "impact_type": _safe_text(result.impact_type, 100),
        "proof_adapter": _safe_text(package.get("proof_adapter"), 160),
        "proof_origin": _safe_text(package.get("proof_origin"), 100),
        "finding_fingerprint": str(duplicate.get("fingerprint") or "")[:64],
        "validation_status": _safe_text(result.status, 80),
        "evidence_summary": _safe_text(proof.get("evidence_artifact"), 5000),
        "impact_statement": _safe_text(proof.get("impact_statement"), 3000),
        "reproduction_steps": [_safe_text(step, 1000) for step in steps[:20]],
        "proof_checks": {
            key: proof.get(key) is True
            for key in (
                "scope_confirmed", "policy_allows_test", "reproducible",
                "actual_security_failure", "demonstrated_impact",
                "researcher_controlled_data", "alternative_explanations_checked",
                "non_destructive",
            )
        },
    }
    # Preserve the minimum sanitized chain contract needed to independently
    # re-load a hash-verified finding into chain analysis after restart. Never
    # persist callback tokens, full query strings, or raw request/response data.
    chain = package.get("chain_evidence")
    if isinstance(chain, dict):
        components = chain.get("components")
        record["chain_evidence"] = {
            "proof_status": _safe_text(chain.get("proof_status"), 80),
            "reproducible": proof.get("reproducible") is True,
            "dependency_proven": chain.get("dependency_proven") is True,
            "combined_impact_reproduced": chain.get("combined_impact_reproduced") is True,
            "dependency": _safe_text(chain.get("dependency"), 1200),
            "combined_impact": _safe_text(chain.get("combined_impact"), 1200),
            "evidence_artifact": _safe_text(chain.get("evidence_artifact"), 3000),
            "evidence_sha256": _safe_text(chain.get("evidence_sha256"), 64),
            "proof_adapter": _safe_text(chain.get("proof_adapter"), 160),
            "proof_origin": _safe_text(chain.get("proof_origin"), 100),
            "components": [
                {"class": _safe_text(row.get("class"), 80),
                 "target": _safe_text(row.get("target"), 500),
                 "scope_reference": _safe_text(row.get("scope_reference"), 160)}
                for row in components[:4] if isinstance(row, dict)
            ] if isinstance(components, list) else [],
        }
        typed_proof = package.get("class_proof")
        typed_proof = typed_proof if isinstance(typed_proof, dict) else {}
        chain_proof_fields = (
            "independent_token_matches", "callback_event_count",
            "callback_token_sha256", "redirector_scope_reference",
            "redirector_dependency_verified", "combined_impact_reproduced",
            "researcher_callback_owned", "local_file_read",
            "internal_network_access", "third_party_data_accessed",
        )
        record["class_proof"] = {
            key: (typed_proof.get(key) if type(typed_proof.get(key)) in {bool, int} else
                  _safe_text(typed_proof.get(key), 160))
            for key in chain_proof_fields if key in typed_proof
        }
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    program_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(package.get("program") or "unknown"))[:80]
    if program_slug in {"", ".", ".."}:
        program_slug = "unknown"
    relative = Path(program_slug) / f"{record['finding_fingerprint'][:24] or 'finding'}-{digest[:16]}.json"
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.parent.is_symlink():
        raise EvidencePackageError("Evidence record directory must not be a symbolic link.")
    if target.resolve().parent != target.parent.resolve():
        raise EvidencePackageError("Evidence record path escaped its evidence directory.")
    os.chmod(target.parent, 0o700)
    if target.is_symlink():
        raise EvidencePackageError("Evidence record path must not be a symbolic link.")
    try:
        fd = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except FileExistsError as exc:
        if target.is_symlink() or not target.is_file():
            raise EvidencePackageError("Existing evidence record is not a regular file.") from exc
        # A concurrent worker may have created the file but not finished
        # writing it; bounded settle-retry, final hash must still match.
        for _attempt in range(50):
            existing = _read_regular_bytes(target, "Existing evidence record", 64 * 1024)
            if hashlib.sha256(existing).hexdigest() == digest:
                break
            time.sleep(0.01)
        else:
            raise EvidencePackageError("Existing evidence record failed its content hash.") from exc
    else:
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
    from .evidence_provenance import record_evidence_event

    event = record_evidence_event(
        root, [target], manifest,
        event_type="EVIDENCE_VALIDATED",
        details={
            "program": record["program"],
            "finding_fingerprint": record["finding_fingerprint"],
            "proof_adapter": record["proof_adapter"],
            "scope_reference": record["scope_reference"],
            "record_type": record["record_type"],
        },
    )
    artifact = event["artifacts"][0]
    return {
        "artifact_path": str(target),
        "manifest_path": str(manifest),
        "sha256": str(artifact["sha256"]),
        "event_hash": str(event["event_hash"]),
        "sequence": int(event["sequence"]),
        "relative_path": str(artifact["path"]),
    }


def load_package(path: str) -> dict:
    try:
        payload = _read_regular_bytes(Path(path), "Evidence package", 2 * 1024 * 1024)
        value = json.loads(payload.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, EvidencePackageError) as exc:
        raise EvidencePackageError("Evidence package could not be read safely.") from exc
    if not isinstance(value, dict) or not isinstance(value.get("packages"), list):
        raise EvidencePackageError("Package must contain a packages array.")
    if not value["packages"]:
        raise EvidencePackageError("At least one evidence package is required.")
    if len(value["packages"]) > 50:
        raise EvidencePackageError("Evidence package exceeds the 50-finding processing limit.")
    return value

def _manual_package_authorization(item: dict) -> tuple[bool, str]:
    """Rebind imported evidence to the current manual policy, exact scope, and trusted adapter."""
    handle = str(item.get("program") or "").strip()
    target = str(item.get("target") or "").strip()
    scope_reference = str(item.get("scope_reference") or "").strip()
    adapter_id = str(item.get("proof_adapter") or "").strip()
    proof_origin = str(item.get("proof_origin") or "").strip()
    vulnerability_class = str(item.get("validator") or "").strip().lower()
    if item.get("fixture_only") is True or str(item.get("proof_status") or "").upper() in {
        "FIXTURE_PROOF_CAPTURED", "APPROVED_FIXTURE_ONLY",
    }:
        return False, "FIXTURE_ONLY_EVIDENCE"
    adapter = LIVE_PROOF_ADAPTERS.get(adapter_id)
    if (not trusted_live_adapter(adapter_id, vulnerability_class) or adapter is None
            or adapter.evidence_origin != proof_origin):
        return False, "UNTRUSTED_PROOF_ADAPTER_ORIGIN"
    if not handle or not target or not scope_reference:
        return False, "MISSING_PROGRAM_TARGET_OR_SCOPE_REFERENCE"
    try:
        program = fetch_program_details(handle)
        if program.get("research_eligible") is not True or str(program.get("handle") or "") != handle:
            return False, "MANUAL_PROGRAM_NOT_ELIGIBLE"
        policy = str(program.get("policy") or "")
        if not activity_policy_allows(policy, activity="active_validation"):
            return False, "CURRENT_PROGRAM_POLICY_DOES_NOT_ALLOW_ACTIVE_VALIDATION"
        for raw in fetch_structured_scopes(handle):
            asset = scope_asset_from_api(raw, handle)
            if (asset is None or asset.scope_reference != scope_reference
                    or not asset.eligible_for_submission or not url_is_in_scope(target, asset)):
                continue
            if not activity_policy_allows(policy, asset.instruction, activity="active_validation"):
                return False, "CURRENT_ASSET_POLICY_DOES_NOT_ALLOW_ACTIVE_VALIDATION"
            return True, "CURRENT_MANUAL_POLICY_AND_SCOPE_CONFIRMED"
    except Exception as exc:  # noqa: BLE001 - imported evidence fails closed
        return False, "MANUAL_POLICY_SCOPE_UNAVAILABLE_" + type(exc).__name__
    return False, "TARGET_OR_SCOPE_REFERENCE_NOT_IN_CURRENT_MANUAL_SCOPE"


def process_evidence_package(path: str) -> int:
    case = load_package(path)
    memory = ResearchMemory()
    validated, pending, duplicates = [], [], []
    for item in case["packages"]:
        if not isinstance(item, dict):
            raise EvidencePackageError("Every package entry must be an object.")
        result = validate_evidence_package(item)
        if result.reportable:
            authorized, authorization_status = _manual_package_authorization(item)
            if not authorized:
                pending.append({
                    "package": item, "result": result,
                    "authorization_status": authorization_status,
                })
                continue
        record = {
            "program": item.get("program"), "target": item.get("target"),
            "root_cause": item.get("root_cause") or item.get("validator"),
            "vulnerability_type": item.get("validator"),
            "impact_type": item.get("impact_type", "unknown"),
            "status": result.status,
        }
        duplicate = memory.record_finding(record)
        summary = {"package": item, "result": result, "duplicate": duplicate}
        if result.reportable:
            try:
                summary["provenance"] = _record_validated_evidence(item, result, duplicate)
            except Exception as exc:  # noqa: BLE001 - evidence must be persisted before report delivery
                summary["provenance_error"] = type(exc).__name__
                pending.append(summary)
                continue
            validated.append(summary)
            if duplicate["disposition"] == "POSSIBLE_DUPLICATE_REVIEW":
                duplicates.append(summary)
        else:
            pending.append(summary)

    if validated:
        provenance_ok, provenance_status = _provenance_delivery_check(
            [row["provenance"]["event_hash"] for row in validated])
        if not provenance_ok:
            for row in validated:
                row["provenance_error"] = "PROVENANCE_" + provenance_status
            pending.extend(validated)
            validated = []
            duplicates = []

    chain_findings = []
    for row in validated:
        item, result = row["package"], row["result"]
        proof = item["evidence"]
        chain_findings.append({
            "id": str(item.get("id") or result.validator + "-" + row["duplicate"]["fingerprint"][:12]),
            "program": str(item.get("program") or ""),
            "target": str(item.get("target") or ""),
            "root_cause": str(item.get("root_cause") or result.validator),
            "impact_type": result.impact_type,
            "scope_confirmed": proof.get("scope_confirmed") is True,
            "policy_allows_test": proof.get("policy_allows_test") is True,
            "reproducible": proof.get("reproducible") is True,
            "actual_security_failure": proof.get("actual_security_failure") is True,
            "demonstrated_impact": proof.get("demonstrated_impact") is True,
            "researcher_controlled_data": proof.get("researcher_controlled_data") is True,
            "evidence_artifact": (
                _safe_text(proof.get("evidence_artifact"))
                + "; normalized-record-sha256=" + row["provenance"]["sha256"]
            ),
            "impact_statement": _safe_text(proof.get("impact_statement")),
            "reproduction_steps": _safe_text(proof.get("reproduction_steps")),
        })
    dependencies = case.get("dependencies", [])
    if not isinstance(dependencies, list):
        raise EvidencePackageError("dependencies must be an array.")
    chains = discover_chains(chain_findings, dependencies) if chain_findings else []
    rejected_chains = (
        explain_chain_rejections(chain_findings, dependencies) if chain_findings else []
    )
    memory.record_run("EVIDENCE_INGESTED", {
        "validated": len(validated), "pending": len(pending),
        "possible_duplicates": len(duplicates), "chains": len(chains),
        "rejected_chain_dependencies": len(rejected_chains),
    })

    # Do not email weak or unauthorized leads. Only current, trusted, validated packages are sent.
    # Findings already queued in the durable outbox (including SENT and
    # quarantined UNCERTAIN) are excluded so a changed batch composition
    # cannot re-email them alongside genuinely new findings.
    queued_states = _already_queued_finding_states(
        [row["provenance"]["event_hash"] for row in validated]) if validated else {}
    new_rows = [row for row in validated
                if row["provenance"]["event_hash"] not in queued_states]
    def _compose_manual(subset):
        lines = [
            "HUNTER350 — IMPACT-VALIDATED EVIDENCE PACKAGE", "",
            "Manual review only. No report was submitted to any external platform.",
            f"Validated packages: {len(validated)}",
            f"Possible duplicate fingerprints: {len(duplicates)} (review, not automatic rejection)",
            f"Evidence-backed chains: {len(chains)}",
            f"Rejected chain dependencies: {len(rejected_chains)}", "",
        ]
        for rejected in rejected_chains[:5]:
            lines.append(
                "- rejected dependency "
                + _safe_text(
                    f"{rejected.get('source')}->{rejected.get('target')}: "
                    f"{','.join(rejected.get('reasons') or [])}",
                    160,
                )
            )
        if rejected_chains:
            lines.append("")
        for row in subset:
            item, result, dup = row["package"], row["result"], row["duplicate"]
            try:
                program_url = str(fetch_program_details(str(item.get("program") or "")).get("url") or "")
            except Exception:  # noqa: BLE001 - link is decorative; authorization already re-verified above
                program_url = ""
            lines.extend([
                render_poc_report(item, result, dup, program_url=program_url),
                "Evidence record: " + row["provenance"]["relative_path"],
                "Evidence record SHA-256: " + row["provenance"]["sha256"],
                "Provenance event: #" + str(row["provenance"]["sequence"]),
                "Provenance event SHA-256: " + row["provenance"]["event_hash"],
                "Record type: normalized validator record, not raw HTTP capture.",
                "", "---", "",
            ])
        if chains:
            lines += ["## Demonstrated vulnerability chains", "",
                      "A chain is included only when each component passed its own evidence gate and every dependency edge passed the explicit combined-impact contract.", ""]
            for chain_index, chain in enumerate(chains, 1):
                lines += [
                    f"### Chain {chain_index}: {' → '.join(chain['finding_ids'])}",
                    f"**Program:** {_safe_text(chain['program'], 120)}",
                    f"**Combined demonstrated impact:** {_safe_text(chain['combined_impact'], 2500)}",
                    f"**Severity:** {chain['combined_severity']} — {chain['severity_status']}",
                    f"**Internal priority:** {chain['priority_score']}/100 (not a CVSS score or automatic severity upgrade)",
                    "**Component targets:**",
                ]
                lines.extend(f"- {_safe_text(target, 500)}" for target in chain.get("targets", []))
                lines.append("**Component evidence artifacts:**")
                lines.extend(f"- {_safe_text(artifact, 1600)}" for artifact in chain.get("evidence_artifacts", []))
                lines.append("**Dependency-edge evidence:**")
                lines.extend(f"- {_safe_text(artifact, 1600)}" for artifact in chain.get("edge_evidence", []))
        return "\n".join(lines)

    # As in the live path, a concurrent worker may queue an overlapping
    # finding between the partition pre-check and enqueue; the outbox
    # transaction then inserts nothing and reports the conflict, and we
    # recompose with only the genuinely new findings.
    attempt_rows = list(new_rows)
    while attempt_rows:
        try:
            send_detailed_report(
                _compose_manual(attempt_rows),
                idempotency_key=_delivery_idempotency_key(
                    "[Hunter-350] Validated vulnerability report — manual review",
                    [row["provenance"]["event_hash"] for row in attempt_rows]),
                finding_keys=[row["provenance"]["event_hash"] for row in attempt_rows],
            )
            break
        except FindingConflictError as conflict:
            attempt_rows = [row for row in attempt_rows
                            if row["provenance"]["event_hash"]
                            not in conflict.conflicting_keys]
    return len(validated)

def process_live_evidence_results(results: list[dict], program_handle: str, *, program: dict | None = None) -> dict:
    """Promote only explicit adapter-produced evidence packages through the full report gate.

    Ordinary scanner observations, AI hypotheses, and chain components are ignored.
    Each package must be bound to the same program and endpoint as its originating
    result, then pass validate_evidence_package before any email is sent.
    """
    memory = ResearchMemory()
    validated, pending, fixture_only_withheld = [], 0, 0
    seen = set()
    handle = str(program_handle or "").strip()
    current_program = {}
    policy_allowed = False
    if isinstance(program, dict) and str(program.get("handle") or "") == handle:
        try:
            # Re-fetch policy immediately before promoting evidence to an email.
            # The original discovery record may be stale after a policy change.
            current_program = fetch_program_details(handle)
            policy_allowed = bool(
                isinstance(current_program, dict)
                and str(current_program.get("handle") or "") == handle
                and current_program.get("research_eligible") is True
                and activity_policy_allows(
                    str(current_program.get("policy") or ""),
                    activity="active_validation",
                )
            )
        except Exception:  # noqa: BLE001 - fail closed when current policy cannot be verified
            current_program = {}
            policy_allowed = False
    current_scope_assets = []
    if policy_allowed:
        try:
            current_scope_assets = [
                asset for raw in fetch_structured_scopes(handle)
                if (asset := scope_asset_from_api(raw, handle)) is not None
            ]
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            current_scope_assets = []
    # Researcher-owned approved fixtures are deliberately not report sources.
    # Only adapters that can capture production-target evidence are trusted here.
    for row in results or []:
        if not isinstance(row, dict):
            continue
        package = row.get("evidence_package")
        if not isinstance(package, dict):
            continue
        # Researcher-owned fixtures validate adapter behavior only. They are never
        # bounty-target findings and must never enter the email/report pipeline.
        if (row.get("fixture_only") is True
                or str(row.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"
                or str(package.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY"):
            # Synthetic fixture evidence is intentionally withheld from the live
            # report pipeline. It is not an unresolved production finding and
            # must not hold the program's evidence gate or scope cursor open.
            fixture_only_withheld += 1
            continue
        adapter = str(row.get("proof_adapter") or "")
        if str(row.get("proof_status") or "").upper() != "EVIDENCE_CAPTURED":
            pending += 1
            continue
        adapter_spec = LIVE_PROOF_ADAPTERS.get(adapter)
        if adapter_spec is None:
            pending += 1
            continue
        expected_origin = adapter_spec.evidence_origin
        if (str(row.get("proof_origin") or "").upper() != expected_origin
                or str(package.get("proof_origin") or "").upper() != expected_origin):
            pending += 1
            continue
        if str(package.get("proof_adapter") or "") != adapter:
            pending += 1
            continue
        vulnerability_class = str(
            package.get("vulnerability_class") or package.get("class")
            or package.get("validator") or ""
        ).strip().lower()
        aliases = {
            "server_side_request_forgery": "ssrf",
            "cross_site_scripting": "xss",
            "isolated_browser_dom_canary": "xss",
            "owned_callback_ssrf": "ssrf",
        }
        vulnerability_class = aliases.get(vulnerability_class, vulnerability_class)
        if not trusted_live_adapter(adapter, vulnerability_class):
            pending += 1
            continue
        if str(package.get("program") or "") != str(program_handle or ""):
            pending += 1
            continue
        source_url = str(row.get("url") or row.get("target_url") or "")
        package_url = str(package.get("target") or "")
        source_scope = str(row.get("scope_reference") or "").strip()
        package_scope = str(package.get("scope_reference") or "").strip()
        # The evidence package must be bound to the exact scope record that
        # produced its source observation. Missing references are not accepted.
        if (not source_scope or not package_scope or source_scope != package_scope
                or _endpoint_identity(source_url) is None
                or _endpoint_identity(source_url) != _endpoint_identity(package_url)):
            pending += 1
            continue
        if not policy_allowed or not any(
            asset.eligible_for_submission
            and asset.scope_reference == source_scope
            and activity_policy_allows(
                str(current_program.get("policy") or ""),
                asset.instruction,
                activity="active_validation",
            )
            and url_is_in_scope(source_url, asset)
            for asset in current_scope_assets
        ):
            pending += 1
            continue
        try:
            result = validate_evidence_package(package)
        except (TypeError, ValueError, KeyError):
            pending += 1
            continue
        if not result.reportable:
            pending += 1
            continue
        duplicate = memory.record_finding({
            "program": program_handle,
            "target": package_url,
            "root_cause": package.get("root_cause") or package.get("validator"),
            "vulnerability_type": package.get("validator"),
            "impact_type": package.get("impact_type"),
            "status": result.status,
        })
        try:
            provenance = _record_validated_evidence(package, result, duplicate)
        except Exception:  # noqa: BLE001 - do not email evidence that could not be persisted
            pending += 1
            continue
        identity = (duplicate["fingerprint"], str(package.get("title") or ""))
        if identity in seen:
            continue
        seen.add(identity)
        validated.append((package, result, duplicate, provenance))

    email_sent = False
    email_status = "NOT_QUEUED"
    error_type = ""
    if validated:
        memory.save()
        provenance_ok, provenance_status = _provenance_delivery_check(
            [item[3]["event_hash"] for item in validated])
        if not provenance_ok:
            pending += len(validated)
            validated = []
            email_status = "WITHHELD_PROVENANCE_" + provenance_status
            error_type = provenance_status
    # Cross-cycle chaining (supplementary; never blocks finding delivery):
    # persist this batch's validated findings as chain components, then
    # correlate the full persisted set with assessor-proven edges. A chain
    # is presented only when it involves a finding from this batch and its
    # signature has not already been delivered in an earlier email.
    chain_findings_persisted = 0
    chains: list[dict] = []
    chains_delivered = 0
    composed_chain_signatures: list[str] = []
    try:
        if validated:
            current_chain_findings = [
                _live_chain_finding(package, result, duplicate, provenance)
                for package, result, duplicate, provenance in validated
            ]
            chain_findings_persisted = memory.record_validated_chain_findings(
                handle, current_chain_findings,
            )
            persisted_findings = [
                row for row in memory.validated_chain_findings(handle)
                if str(row.get("impact_type") or "unknown") in IMPACT_WEIGHTS
            ]
            dependencies = _resolve_chain_edges(
                memory.chain_edges_for(handle), persisted_findings,
            )
            if persisted_findings and dependencies:
                chains = discover_chains(persisted_findings, dependencies)
    except Exception:  # noqa: BLE001 - chain presentation must not lose validated findings
        chain_findings_persisted = 0
        chains = []

    # Exclude findings already in the durable outbox (any state): a later
    # batch must not re-email them merely because composition changed, and
    # an UNCERTAIN finding stays quarantined. Only genuinely new findings
    # are composed/sent below; the batch key is derived from that subset.
    queued_states: dict[str, tuple[str, str]] = {}
    new_validated = validated
    if validated:
        queued_states = _already_queued_finding_states(
            [item[3]["event_hash"] for item in validated])
        if queued_states:
            new_validated = [item for item in validated
                             if item[3]["event_hash"] not in queued_states]
    if new_validated:
        def _compose_live(subset):
            subset_ids = {
                f"{getattr(result, 'validator', '')}-{str(duplicate.get('fingerprint') or '')[:12]}"
                for _package, result, duplicate, _provenance in subset
            }
            try:
                already_delivered = memory.delivered_chain_signatures(handle)
            except Exception:  # noqa: BLE001 - supplementary chain bookkeeping only
                already_delivered = set()
            section_chains = []
            for chain in chains:
                signature = "\x1f".join(chain.get("finding_ids", []))
                if (any(fid in subset_ids for fid in chain.get("finding_ids", []))
                        and signature not in already_delivered):
                    section_chains.append(chain)
            composed_chain_signatures[:] = [
                "\x1f".join(chain.get("finding_ids", [])) for chain in section_chains
            ]
            lines = [
                "HUNTER350 — AUTONOMOUS EVIDENCE GATE PASSED",
                "",
                "Manual review only. No report was submitted to any external platform.",
                f"Program: {_safe_text(program_handle, 120)}",
                f"Evidence packages passed: {len(validated)}",
                f"Incomplete or unbound packages withheld: {pending}",
                f"Demonstrated chains in this report: {len(section_chains)}",
                "",
            ]
            for package, result, duplicate, provenance in subset:
                try:
                    program_url = str(fetch_program_details(str(program_handle or "")).get("url") or "")
                except Exception:  # noqa: BLE001 - link is decorative; authorization already re-verified above
                    program_url = ""
                lines.extend([
                    render_poc_report(package, result, duplicate, program_url=program_url),
                    "Evidence record: " + provenance["relative_path"],
                    "Evidence record SHA-256: " + provenance["sha256"],
                    "Provenance event: #" + str(provenance["sequence"]),
                    "Provenance event SHA-256: " + provenance["event_hash"],
                    "Record type: normalized validator record, not raw HTTP capture.",
                    "", "---", "",
                ])
            if section_chains:
                lines += ["## Demonstrated vulnerability chains", "",
                          "Each component passed its own evidence gate in this or an earlier cycle, and every dependency edge passed the explicit combined-impact contract. Severity is not auto-upgraded by chain length.", ""]
                for chain_index, chain in enumerate(section_chains, 1):
                    lines += [
                        f"### Chain {chain_index}: {' → '.join(chain['finding_ids'])}",
                        f"**Program:** {_safe_text(chain['program'], 120)}",
                        f"**Combined demonstrated impact:** {_safe_text(chain['combined_impact'], 2500)}",
                        f"**Severity:** {chain['combined_severity']} — {chain['severity_status']}",
                        f"**Internal priority:** {chain['priority_score']}/100 (not a CVSS score or automatic severity upgrade)",
                        "**Component targets:**",
                    ]
                    lines.extend(f"- {_safe_text(target, 500)}" for target in chain.get("targets", []))
                    lines.append("**Component evidence artifacts:**")
                    lines.extend(f"- {_safe_text(artifact, 1600)}" for artifact in chain.get("evidence_artifacts", []))
                    lines.append("**Dependency-edge evidence:**")
                    lines.extend(f"- {_safe_text(artifact, 1600)}" for artifact in chain.get("edge_evidence", []))
            lines.append(
                "Reconfirm current policy/scope, inspect any separately retained original request/response captures, "
                "and submit manually if appropriate. The linked normalized record is not a raw HTTP capture."
            )
            subject = f"[Hunter350] {len(subset)} evidence-backed PoC report(s) — {_safe_text(program_handle, 100)}"
            return "\n".join(lines), subject

        # A concurrent worker may queue an overlapping finding between the
        # partition pre-check above and enqueue. The outbox transaction
        # detects that (FindingConflictError) and inserted nothing; drop
        # the conflicting findings, recompose with the remainder, and
        # retry. Genuinely new findings are never dropped by a conflict
        # on a different finding.
        attempt = list(new_validated)
        delivery = _NO_DELIVERY = object()
        try:
            while attempt:
                body_text, subject = _compose_live(attempt)
                try:
                    delivery = send_detailed_report(
                        body_text, subject=subject,
                        idempotency_key=_delivery_idempotency_key(
                            subject, [item[3]["event_hash"] for item in attempt]),
                        finding_keys=[item[3]["event_hash"] for item in attempt])
                    break
                except FindingConflictError as conflict:
                    for finding_key, state_row in conflict.states.items():
                        queued_states[finding_key] = (
                            str(state_row.get("state") or "UNKNOWN"),
                            str(state_row.get("last_error_type") or ""),
                        )
                    for finding_key in conflict.conflicting_keys:
                        queued_states.setdefault(finding_key, ("UNKNOWN", ""))
                    attempt = [item for item in attempt
                               if item[3]["event_hash"] not in conflict.conflicting_keys]
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            error_type = type(exc).__name__
            email_status = "OUTBOX_ERROR"
        if delivery is not _NO_DELIVERY:
            if composed_chain_signatures:
                chains_delivered = len(composed_chain_signatures)
                try:
                    memory.record_delivered_chain_signatures(
                        handle, composed_chain_signatures,
                    )
                except Exception as exc:  # noqa: BLE001 - already queued; signature bookkeeping is best-effort
                    print(f"Chain delivery signature recording skipped: {type(exc).__name__}")
            print(
                "Evidence report email outbox: "
                + str(delivery.get("state") if isinstance(delivery, dict) else "UNKNOWN")
            )
            if isinstance(delivery, dict):
                email_status = str(delivery.get("state") or "UNKNOWN")
                email_sent = email_status == "SENT"
                error_type = str(delivery.get("last_error_type") or "")
            else:
                email_status = "UNKNOWN"
                email_sent = False
        elif not attempt and queued_states and email_status != "OUTBOX_ERROR":
            email_status = _worst_delivery_state(
                [state for state, _error in queued_states.values()])
            email_sent = email_status == "SENT"
            error_type = next(
                (err for state, err in queued_states.values()
                 if state == email_status and err), "")
            print(f"Evidence report email outbox: {email_status} "
                  "(all validated findings already queued; not resent).")
        if queued_states and delivery is not _NO_DELIVERY:
            overall = _worst_delivery_state(
                [state for state, _error in queued_states.values()] + [email_status])
            if overall != email_status:
                email_status = overall
                email_sent = overall == "SENT"
                if not error_type:
                    error_type = next(
                        (err for state, err in queued_states.values()
                         if state == overall and err), "")
    elif queued_states:
        email_status = _worst_delivery_state(
            [state for state, _error in queued_states.values()])
        email_sent = email_status == "SENT"
        error_type = next(
            (err for state, err in queued_states.values()
             if state == email_status and err), "")
        print(f"Evidence report email outbox: {email_status} "
              "(all validated findings already queued; not resent).")
    elif error_type:
        print(f"Evidence report email: {email_status} (validated evidence retained; repair provenance to deliver).")
    else:
        print("Evidence report email: NOT_QUEUED (normal; no finding passed the live evidence gate).")
    return {"validated": len(validated), "pending": pending,
            "fixture_only_withheld": fixture_only_withheld,
            "chain_findings_persisted": chain_findings_persisted,
            "chains_discovered": len(chains), "chains_delivered": chains_delivered,
            "email_sent": email_sent, "email_status": email_status,
            "error_type": error_type, "external_submissions": 0}
