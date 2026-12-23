"""Impact-gated evidence ingestion, duplicate review, and chain reporting."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from .alerts import send_detailed_report
from .evidence_artifacts import evidence_artifact_from_package
from .hackerone import fetch_program_details, fetch_structured_scopes
from .live_proof_registry import LIVE_PROOF_ADAPTERS, trusted_live_adapter
from .poc_report import render_poc_report
from .policy import activity_policy_allows
from .reporting import redact
from .research_memory import ResearchMemory
from .scope import scope_asset_from_api, url_is_in_scope
from .scope_guard import ScopeAuthorizationGuard
from .validators import validate_evidence_package
from .vulnerability_chaining import discover_chains


class EvidencePackageError(ValueError):
    pass

_URL = re.compile(r"https?://[^\s?#]+(?:\?[^\s#]*)?(?:#[^\s]*)?", re.IGNORECASE)


def _stable_report_identity(rows: list[dict]) -> str:
    """Hash stable finding identity, excluding volatile report rendering timestamps."""
    identities = []
    for row in rows or []:
        package = row.get("package") if isinstance(row, dict) else None
        if not isinstance(package, dict):
            continue
        provenance = row.get("provenance") if isinstance(row.get("provenance"), dict) else {}
        artifact = evidence_artifact_from_package(package)
        proof = package.get("evidence") if isinstance(package.get("evidence"), dict) else {}
        digest = str(proof.get("evidence_artifact_sha256") or provenance.get("sha256") or "")
        if not digest and artifact:
            digest = hashlib.sha256(artifact.encode("utf-8")).hexdigest()
        identities.append("|".join((
            str(package.get("program") or "").strip().lower(),
            str(package.get("scope_reference") or "").strip(),
            str(package.get("vulnerability_class") or package.get("class") or package.get("validator") or "").strip().lower(),
            str(package.get("target") or "").split("?", 1)[0].split("#", 1)[0],
            digest,
        )))
    return hashlib.sha256("\n".join(sorted(identities)).encode("utf-8")).hexdigest()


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
        existing = target.read_bytes()
        if hashlib.sha256(existing).hexdigest() != digest:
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
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidencePackageError("Evidence package could not be read.") from exc
    if not isinstance(value, dict) or not isinstance(value.get("packages"), list):
        raise EvidencePackageError("Package must contain a packages array.")
    if not value["packages"]:
        raise EvidencePackageError("At least one evidence package is required.")
    if len(value["packages"]) > 50:
        raise EvidencePackageError("Evidence package exceeds the 50-finding processing limit.")
    return value

def _assert_live_package_current(item: dict) -> None:
    """Require a registered production adapter and fresh program/scope authorization."""
    if item.get("fixture_only") is True or str(item.get("proof_origin") or "").upper() == "APPROVED_FIXTURE_ONLY":
        raise EvidencePackageError("Fixture-only evidence cannot enter the live report pipeline.")
    adapter = str(item.get("proof_adapter") or "")
    spec = LIVE_PROOF_ADAPTERS.get(adapter)
    origin = str(item.get("proof_origin") or "").upper()
    if spec is None or origin != spec.evidence_origin:
        raise EvidencePackageError("Evidence package does not use a registered live proof adapter.")
    if not str(item.get("program") or "").strip():
        raise EvidencePackageError("Evidence package is missing its HackerOne program handle.")
    kind = str(item.get("vulnerability_class") or item.get("class") or item.get("validator") or "").strip().lower()
    aliases = {
        "server_side_request_forgery": "ssrf",
        "cross_site_scripting": "xss",
        "owned_callback_ssrf_redirect_chain": "ssrf_open_redirect_chain",
    }
    kind = aliases.get(kind, kind)
    if not trusted_live_adapter(adapter, kind):
        raise EvidencePackageError("Evidence package adapter/class pairing is not trusted.")
    handle = str(item.get("program") or "")
    target = str(item.get("target") or "")
    scope_ref = str(item.get("scope_reference") or "").strip()
    if not target or not scope_ref:
        raise EvidencePackageError("Evidence package is missing its exact target or scope reference.")
    try:
        program = fetch_program_details(handle)
        assets = [
            asset for raw in fetch_structured_scopes(handle)
            if (asset := scope_asset_from_api(raw, handle)) is not None
        ]
    except Exception as exc:  # noqa: BLE001 - fail closed on current policy/scope retrieval
        raise EvidencePackageError("Current program policy/scope could not be refreshed.") from exc
    policy = str(program.get("policy") or "")
    if not activity_policy_allows(policy, activity="active_validation"):
        raise EvidencePackageError("Current program policy does not permit active validation.")
    asset = next((
        candidate for candidate in assets
        if candidate.eligible_for_submission
        and candidate.scope_reference == scope_ref
        and activity_policy_allows(policy, candidate.instruction, activity="active_validation")
        and url_is_in_scope(target, candidate)
    ), None)
    if asset is None:
        raise EvidencePackageError("Evidence target is not in current eligible structured scope.")
    guard = ScopeAuthorizationGuard(program, asset, target)
    if not guard(force=True):
        raise EvidencePackageError("Fresh scope/policy authorization check failed.")


def process_evidence_package(path: str) -> int:
    case = load_package(path)
    memory = ResearchMemory()
    validated, pending, duplicates = [], [], []
    for item in case["packages"]:
        if not isinstance(item, dict):
            raise EvidencePackageError("Every package entry must be an object.")
        _assert_live_package_current(item)
        result = validate_evidence_package(item)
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
    memory.record_run("EVIDENCE_INGESTED", {
        "validated": len(validated), "pending": len(pending),
        "possible_duplicates": len(duplicates), "chains": len(chains),
    })

    # Do not email weak leads. Validated packages get one consolidated, redacted PoC email.
    if validated:
        lines = [
            "HUNTER350 — IMPACT-VALIDATED EVIDENCE PACKAGE", "",
            "Manual review only. No HackerOne report was submitted.",
            f"Validated packages: {len(validated)}",
            f"Possible duplicate fingerprints: {len(duplicates)} (review, not automatic rejection)",
            f"Evidence-backed chains: {len(chains)}", "",
        ]
        for row in validated:
            item, result, dup = row["package"], row["result"], row["duplicate"]
            program_url = f"https://hackerone.com/{str(item.get('program') or '').strip()}"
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
                lines += [
                    "",
                    "Severity must be assessed against the current program rubric; chain length and component labels do not independently increase severity.",
                    "",
                ]
        lines += [
            "## Manual review",
            "Reconfirm current policy/scope, inspect any separately retained original request/response captures, compare possible duplicates, and submit manually if appropriate. The linked normalized record is not a raw HTTP capture.",
            "Email content is redacted and excludes URL query values. Do not put credentials or real-user data in evidence packages.",
        ]
        program_label = _safe_text(validated[0]["package"].get("program") or "multi-program", 100)
        subject = f"[Hunter350] {len(validated)} evidence-backed PoC report(s) — {program_label}"
        delivery = send_detailed_report("\n".join(lines), subject=subject, idempotency_material=_stable_report_identity(validated))
        print(
            "Evidence report email outbox: "
            + str(delivery.get("state") if isinstance(delivery, dict) else "UNKNOWN")
        )
    print(f"Evidence ingestion complete: {len(validated)} validated, {len(pending)} incomplete, {len(duplicates)} possible duplicates, {len(chains)} chains.")
    return 0


def deliver_deferred_report(draft: dict | None) -> dict:
    """Deliver a previously validated report only after chain assessment/handoff."""
    if not isinstance(draft, dict) or not draft.get("body") or not draft.get("subject"):
        return {"email_sent": False, "email_status": "NOT_QUEUED", "error_type": ""}
    try:
        delivery = send_detailed_report(
            str(draft["body"]), subject=str(draft["subject"]),
            idempotency_material=str(draft.get("idempotency_material") or ""),
        )
        status = str(delivery.get("state") or "UNKNOWN") if isinstance(delivery, dict) else "UNKNOWN"
        return {
            "email_sent": status == "SENT", "email_status": status,
            "error_type": str(delivery.get("last_error_type") or "") if isinstance(delivery, dict) else "",
        }
    except Exception as exc:  # noqa: BLE001 - durable outbox owns retry state
        return {"email_sent": False, "email_status": "OUTBOX_ERROR", "error_type": type(exc).__name__}


def process_live_evidence_results(results: list[dict], program_handle: str, *, program: dict | None = None, memory: ResearchMemory | None = None, defer_email: bool = False) -> dict:
    """Promote only explicit adapter-produced evidence packages through the full report gate.

    Ordinary scanner observations, AI hypotheses, and chain components are ignored.
    Each package must be bound to the same program and endpoint as its originating
    result, then pass validate_evidence_package before any email is sent.
    """
    memory = memory if memory is not None else ResearchMemory()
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
        identity = (
            str(package.get("program") or program_handle).strip().lower(),
            package_scope,
            str(package.get("validator") or "").strip().lower(),
            str(package_url).split("?", 1)[0].split("#", 1)[0],
            evidence_artifact_from_package(package),
        )
        if identity in seen:
            continue
        seen.add(identity)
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
        validated.append((package, result, duplicate, provenance))

    email_sent = False
    email_status = "NOT_QUEUED"
    error_type = ""
    email_draft = None
    if validated:
        memory.save()
        lines = [
            "HUNTER350 — AUTONOMOUS EVIDENCE GATE PASSED",
            "",
            "Manual review only. No HackerOne report was submitted.",
            f"Program: {_safe_text(program_handle, 120)}",
            f"Evidence packages passed: {len(validated)}",
            f"Incomplete or unbound packages withheld: {pending}",
            "",
        ]
        for package, result, duplicate, provenance in validated:
            program_url = f"https://hackerone.com/{str(program_handle or '').strip()}"
            lines.extend([
                render_poc_report(package, result, duplicate, program_url=program_url),
                "Evidence record: " + provenance["relative_path"],
                "Evidence record SHA-256: " + provenance["sha256"],
                "Provenance event: #" + str(provenance["sequence"]),
                "Provenance event SHA-256: " + provenance["event_hash"],
                "Record type: normalized validator record, not raw HTTP capture.",
                "", "---", "",
            ])
        lines.append(
            "Reconfirm current policy/scope, inspect any separately retained original request/response captures, "
            "and submit manually if appropriate. The linked normalized record is not a raw HTTP capture."
        )
        subject = f"[Hunter350] {len(validated)} evidence-backed PoC report(s) — {_safe_text(program_handle, 100)}"
        report_body = "\n".join(lines)
        report_identity = _stable_report_identity(validated)
        if defer_email:
            email_draft = {"body": report_body, "subject": subject,
                           "idempotency_material": report_identity}
            email_status = "DEFERRED_CHAIN_ASSESSMENT"
        else:
            try:
                delivery = send_detailed_report(
                    report_body, subject=subject, idempotency_material=report_identity,
                )
                print("Evidence report email outbox: " + str(delivery.get("state") if isinstance(delivery, dict) else "UNKNOWN"))
                if isinstance(delivery, dict):
                    email_status = str(delivery.get("state") or "UNKNOWN")
                    email_sent = email_status == "SENT"
                    error_type = str(delivery.get("last_error_type") or "")
                else:
                    email_status = "UNKNOWN"
                    email_sent = False
            except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                error_type = type(exc).__name__
                email_status = "OUTBOX_ERROR"
    else:
        print("Evidence report email: NOT_QUEUED (normal; no finding passed the live evidence gate).")
    return {"validated": len(validated), "pending": pending,
            "fixture_only_withheld": fixture_only_withheld,
            "email_sent": email_sent, "email_status": email_status,
            "error_type": error_type, "email_draft": email_draft, "hackerone_submissions": 0}
