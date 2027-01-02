"""Self-evolution: scope watching, coverage measurement, and evidence-to-tip learning.

Three autonomous self-improvement capabilities directed by the operator:

1. Scope watching - the program's published scope is snapshotted (throttled
   daily) and diffed; new, removed, or re-instructed in-scope assets are
   logged and recorded as research anomalies so newly exposed surface is
   hunted automatically.
2. Coverage heat-map - discovered endpoints versus actually-tested
   endpoints (from the knowledge-store test ledger) and per-class research
   statistics, logged every cycle so coverage gaps are always visible.
3. Evidence-to-tip learning - when a validation row reaches
   EVIDENCE_CAPTURED, the proven technique is drafted as a structured tip
   in the runtime tips store (deduped, capped, guardrailed) so future
   cycles reason from what actually worked; the engineering agent may
   promote runtime tips into the committed library.
"""
from __future__ import annotations

import hashlib
import logging
from urllib.parse import urlsplit

_LOG = logging.getLogger(__name__)

MAX_AUTO_TIPS_PER_CYCLE = 3
MAX_AUTO_TIPS_PER_PROGRAM = 40
SCOPE_WATCH_INTERVAL_SECONDS = 86_400

_TIP_GUARDRAILS = (
    "In-scope target only; researcher-owned accounts, synthetic records, or the "
    "operator's own identifiers; single bounded attempts; non-destructive; stop on "
    "429/403 or lockout; technique proven on this program, still hypothesis for others."
)


def _endpoint_fingerprint(url: str) -> str:
    try:
        parsed = urlsplit(str(url or ""))
        identity = "|".join((
            parsed.scheme.lower(), (parsed.hostname or "").lower(),
            str(parsed.port or ""), parsed.path or "/",
        ))
    except (TypeError, ValueError):
        identity = ""
    return hashlib.sha256(identity.encode("utf-8")).hexdigest() if identity else ""


def watch_scope_changes(memory, handle: str, *, fetch_scopes=None,
                        program_policy: str = "", force: bool = False) -> dict:
    """Snapshot the program's live scope daily and log any diff as an anomaly.

    Returns ``{"changed": bool, "added": [...], "removed": [...],
    "re instructed": count}``. A fetch or storage failure is reported as
    ``{"changed": False, "error": ...}`` and never breaks the research cycle.
    """
    handle = str(handle or "").strip()
    if not handle:
        return {"changed": False, "error": "NO_HANDLE"}
    try:
        import time as _time

        snapshots = memory.state.setdefault("scope_snapshots", {})
        previous = snapshots.get(handle) if isinstance(snapshots.get(handle), dict) else {}
        now = _time.time()
        last = float(previous.get("checked_epoch") or 0)
        if not force and now - last < SCOPE_WATCH_INTERVAL_SECONDS \
                and previous.get("assets") is not None:
            return {"changed": False, "throttled": True}
        fetch_scopes = fetch_scopes or _default_fetch_scopes
        raw_assets = fetch_scopes(handle)
        assets = []
        for row in raw_assets or []:
            if not isinstance(row, dict):
                continue
            identifier = str(row.get("asset_identifier") or row.get("identifier")
                             or row.get("url") or "").strip()
            if not identifier:
                continue
            assets.append({
                "id": identifier[:180],
                "type": str(row.get("asset_type") or row.get("type") or "")[:40],
                "instruction": str(row.get("instruction") or "")[:160],
            })
        if not assets:
            snapshots[handle] = {"checked_epoch": now, "assets": previous.get("assets") or [],
                                 "policy": str(program_policy)[:400], "updated_at": _stamp()}
            memory.save()
            return {"changed": False, "empty_scope": True}
        previous_assets = {
            str(row.get("id")): row for row in (previous.get("assets") or [])
            if isinstance(row, dict)
        }
        current_assets = {row["id"]: row for row in assets}
        added = sorted(set(current_assets) - set(previous_assets))
        removed = sorted(set(previous_assets) - set(current_assets))
        reinstructed = sorted(
            asset_id for asset_id in set(previous_assets) & set(current_assets)
            if str(previous_assets[asset_id].get("instruction") or "")
            != str(current_assets[asset_id].get("instruction") or "")
        )
        policy_changed = (
            bool(previous.get("policy")) and str(program_policy)[:400] != previous.get("policy")
        )
        snapshots[handle] = {"checked_epoch": now, "assets": assets,
                             "policy": str(program_policy)[:400], "updated_at": _stamp()}
        memory.save()
        changed = bool(added or removed or reinstructed or policy_changed)
        if changed and previous_assets:
            summary = (f"scope watch @{handle}: +{len(added)} new / -{len(removed)} removed / "
                       f"{len(reinstructed)} re-instructed"
                       + ("; policy changed" if policy_changed else ""))
            # Persist the change in research memory first (always available),
            # then best-effort into the knowledge-store anomaly ledger.
            memory.state.setdefault("scope_watch_events", {}).setdefault(handle, []).append(
                {"at": _stamp(), "summary": summary, "added": added[:10],
                 "removed": removed[:10], "reinstructed": reinstructed[:10],
                 "policy_changed": bool(policy_changed)})
            memory.state["scope_watch_events"][handle] = \
                memory.state["scope_watch_events"][handle][-40:]
            memory.save()
            try:
                from .research_knowledge import KnowledgeStore
                store = KnowledgeStore()
                for asset_id in added[:5]:
                    store.record_anomaly(
                        f"scope watch: new in-scope asset {asset_id}",
                        program=handle, disposition="SCOPE_ADDED")
                store.record_anomaly(summary, program=handle, disposition="SCOPE_CHANGED")
            except Exception as exc:  # noqa: BLE001 - anomaly ledger is best-effort
                _LOG.warning("Scope change persisted but anomaly ledger failed: error_type=%s", type(exc).__name__)
            return {"changed": True, "added": added[:10], "removed": removed[:10],
                    "reinstructed": reinstructed[:10], "policy_changed": policy_changed,
                    "summary": summary}
        return {"changed": False, "first_snapshot": not previous_assets}
    except Exception as exc:  # noqa: BLE001 - self-evolution never breaks the research cycle
        return {"changed": False, "error": type(exc).__name__}


def _default_fetch_scopes(handle: str):
    from .program_library import fetch_structured_scopes
    return fetch_structured_scopes(handle)


def _stamp() -> str:
    from datetime import UTC, datetime
    return datetime.now(UTC).isoformat()


def coverage_heatmap(memory, handle: str, inventory: dict | None = None) -> dict:
    """Discovered-versus-tested endpoint coverage and per-class research state.

    Endpoint identity uses the same privacy-minimal fingerprint as the
    knowledge-store test ledger, so no URL content is retained. The knowledge
    store is optional: a missing database yields zero tested coverage rather
    than a failure.
    """
    handle = str(handle or "").strip()
    observed: set[str] = set()
    inventory_endpoints: list[dict] = []
    for observation in (inventory or {}).get("observations", []) or []:
        if not isinstance(observation, dict):
            continue
        manifest = observation.get("surface_manifest") or {}
        for endpoint in manifest.get("endpoints", []) or []:
            if isinstance(endpoint, dict):
                inventory_endpoints.append(endpoint)
                fingerprint = _endpoint_fingerprint(str(endpoint.get("url") or "").strip())
                if fingerprint:
                    observed.add(fingerprint)

    # Discovery is paginated; retain the union across cycles so a new page
    # cannot make the denominator shrink when the next cycle sees another slice.
    inventories = memory.state.setdefault("coverage_endpoint_fingerprints", {})
    prior_inventory = inventories.get(handle, [])
    if not isinstance(prior_inventory, list):
        prior_inventory = []
    known_endpoints = {str(value) for value in prior_inventory if value}
    known_endpoints.update(observed)
    # Persist hashes only, never URLs, hosts, paths, or query values.
    inventories[handle] = sorted(known_endpoints)[:20000]
    known_endpoints = set(inventories[handle])

    tested: set[str] = set()
    try:
        from .research_knowledge import KnowledgeStore
        store = KnowledgeStore()
        if store.path.exists():
            tested = store.tested_endpoint_fingerprints(handle, channel="live")
    except Exception:  # noqa: BLE001 - coverage is advisory, never a cycle blocker
        tested = set()
    by_class = {}
    for kind, stats in (memory.class_research_stats(handle) or {}).items():
        if isinstance(stats, dict):
            by_class[str(kind)[:60]] = {
                "attempts": int(stats.get("attempts") or 0),
                "signals": int(stats.get("signal_count") or 0),
                "proofs": int(stats.get("proof_count") or 0),
            }
    coverage = {
        "endpoints": len(known_endpoints),
        "tested": len(known_endpoints & tested),
        "ledger_tests": len(tested),
        "by_class": by_class,
    }
    if inventory_endpoints:
        # Advisory method/version/interface variant counts for this
        # cycle's inventory (counts only; no URLs are persisted here).
        try:
            from .research_intelligence import method_variant_summary
            coverage["method_variant_summary"] = method_variant_summary(inventory_endpoints)
        except Exception:  # noqa: BLE001 - coverage is advisory, never a cycle blocker
            coverage["method_variant_summary"] = None
    coverage["coverage_pct"] = (
        round(100.0 * coverage["tested"] / coverage["endpoints"], 1)
        if coverage["endpoints"] else 0.0
    )
    try:
        history = memory.state.setdefault("coverage_history", {}).setdefault(handle, [])
        history.append({"at": _stamp(), **{k: coverage[k] for k in ("endpoints", "tested", "coverage_pct")}})
        memory.state["coverage_history"][handle] = history[-60:]
        memory.save()
    except Exception as exc:  # noqa: BLE001 - history is best-effort
        _LOG.warning("Coverage history was not persisted: error_type=%s", type(exc).__name__)
    return coverage


def draft_tips_from_proven_findings(memory, handle: str, results: list[dict]) -> int:
    """Turn EVIDENCE_CAPTURED outcomes into runtime technique tips.

    One tip per (class, host) combination, deduped forever per program,
    bounded per cycle and per program, so the library grows from what actually
    proved out on the operator's targets. Tips carry the standard guardrails
    and are immediately usable in research prompts.
    """
    handle = str(handle or "").strip()
    if not handle:
        return 0
    emitted_key = f"auto_tips:{handle}"
    emitted = memory.state.get(emitted_key)
    emitted = emitted if isinstance(emitted, dict) else {}
    drafted = 0
    seen_hosts: set[str] = set()
    for result in results or []:
        if drafted >= MAX_AUTO_TIPS_PER_CYCLE or len(emitted) >= MAX_AUTO_TIPS_PER_PROGRAM:
            break
        if not isinstance(result, dict):
            continue
        if str(result.get("proof_status") or "").upper() != "EVIDENCE_CAPTURED":
            continue
        kind = str(result.get("class") or result.get("check") or "").strip().lower()[:60]
        endpoint = str(result.get("endpoint") or result.get("url") or "").strip()
        if not kind or not endpoint:
            continue
        host = (urlsplit(endpoint).hostname or "").lower()
        if not host or (kind, host) in seen_hosts:
            continue
        seen_hosts.add((kind, host))
        tip_key = f"{kind}|{host}"[:130]
        if tip_key in emitted:
            continue
        signals = [str(s)[:100] for s in (result.get("signals") or [])[:6] if str(s).strip()]
        tip = {
            "id": f"AUTO-{handle[:20].upper()}-{kind[:30].upper()}-"
                  + hashlib.sha256(tip_key.encode()).hexdigest()[:8].upper(),
            "title": f"Validated on this program: {kind} proof captured at {host}",
            "category": "program-validated-technique",
            "classes": [kind],
            "technique": (
                f"On @{handle}, the {kind} technique captured reproducible evidence at "
                f"{host} (researcher-owned context). Root-cause detail: "
                + str(result.get("detail") or result.get("rationale") or "see evidence package")[:600]
            ),
            "how_to_test": [
                "Replay the same technique shape against a researcher-owned account or synthetic record first.",
                "Capture the minimal evidence package (marker/signal) exactly as in the proven run.",
                "Stop at evidence; never escalate destructively.",
            ],
            "impact_signals": signals or ["reproducible evidence package captured"],
            "guardrails": _TIP_GUARDRAILS,
        }
        from .research_tips import record_runtime_tip
        if record_runtime_tip(tip):
            emitted[tip_key] = _stamp()
            drafted += 1
    if drafted:
        memory.state[emitted_key] = emitted
        memory.save()
    return drafted
