""""Bounded dispatcher for explicitly configured, researcher-owned live validators.

Only explicitly configured, evidence-gated validators can be dispatched. Gemini output
never supplies a plan. Every validator re-fetches current program policy/scope.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

MAX_PLANS = 5
SUPPORTED = {"authorization", "api_exposure", "ssrf"}


class BatchConfigurationError(ValueError):
    pass


def load_batch(raw: str) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw.strip():
        raise BatchConfigurationError("Validation batch configuration is empty.")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BatchConfigurationError("Validation batch must be valid JSON.") from exc
    if not isinstance(value, dict) or not isinstance(value.get("plans"), list):
        raise BatchConfigurationError("Validation batch must be an object containing a plans array.")
    plans = value["plans"]
    if not plans or len(plans) > MAX_PLANS:
        raise BatchConfigurationError(f"Provide between 1 and {MAX_PLANS} validation plans.")
    clean = []
    for index, entry in enumerate(plans, 1):
        if not isinstance(entry, dict) or entry.get("type") not in SUPPORTED:
            raise BatchConfigurationError(
                f"Plan {index}: only authorization, api_exposure, and ssrf validators are currently executable."
            )
        plan = entry.get("plan")
        if not isinstance(plan, dict):
            raise BatchConfigurationError(f"Plan {index}: plan must be a JSON object.")
        clean.append({"type": entry["type"], "plan": plan})
    return {"plans": clean}


def run_validation_batch(raw: str) -> dict[str, Any]:
    """Run up to five preconfigured plans; each validator rechecks policy and scope."""
    from .validation import run_auth_plan, run_validation_plan
    from .ssrf_validation import run_ssrf_plan

    batch = load_batch(raw)
    results = []
    for index, entry in enumerate(batch["plans"], 1):
        suffix = {"api_exposure": ".auth.json", "authorization": ".authorization.json", "ssrf": ".ssrf.json"}[entry["type"]]
        runner = {"api_exposure": run_auth_plan, "authorization": run_validation_plan, "ssrf": run_ssrf_plan}[entry["type"]]
        path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", suffix=suffix, delete=False
            ) as handle:
                json.dump(entry["plan"], handle)
                path = handle.name
            runner(path)
            results.append({"index": index, "type": entry["type"], "status": "COMPLETED"})
        except Exception as exc:
            # Never serialize exception messages: they may contain target data or secrets.
            results.append({
                "index": index, "type": entry["type"],
                "status": "BLOCKED_OR_FAILED", "reason": type(exc).__name__,
            })
        finally:
            if path:
                try:
                    Path(path).unlink(missing_ok=True)
                except OSError:
                    pass
    return {
        "status": "COMPLETED" if all(x["status"] == "COMPLETED" for x in results) else "PARTIAL",
        "plans_run": len(results),
        "results": results,
        "hackerone_submissions": 0,
        "email_recipient": "Ineed2pnaga@gmail.com",
    }


def run_validation_batch_from_env() -> int:
    """Run optional fixture-backed validators, or cleanly skip when unconfigured.

    The normal discovery/recon/Gemini research workflow does not depend on this
    optional secret. Missing researcher-owned fixtures are not a hunt failure.
    """
    raw = os.getenv("HUNTER350_VALIDATION_BATCH_JSON", "")
    if not raw.strip():
        print(
            "Optional live-validation adapters skipped: no validation plans configured. "
            "Autonomous HackerOne discovery and scoped research are unaffected."
        )
        return 0
    result = run_validation_batch(raw)
    print(
        "Validation batch finished: "
        f"{result['plans_run']} plan(s), status={result['status']}; "
        "PoCs remain email-only; no HackerOne submission."
    )
    for item in result["results"]:
        print(f"Plan {item['index']} ({item['type']}): {item['status']}"
              + (f" [{item['reason']}]" if item.get("reason") else ""))
    return 0 if result["status"] == "COMPLETED" else 1
