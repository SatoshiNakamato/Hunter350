"""Runtime enforcement for the captured Wickr HackerOne policy baseline.

The baseline is deny-only and never grants scope. Live HackerOne policy and
structured scope remain mandatory before any target-facing operation.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit


class WickrPolicyError(ValueError):
    """The captured Wickr policy cannot safely authorize this operation."""


_DEFAULT_BASELINE = (
    Path(__file__).resolve().parent.parent
    / "config"
    / "wickr_hackerone_policy_baseline.json"
)
_RATE_LOCK = threading.Lock()
_LAST_REQUEST: dict[str, float] = {}


def is_wickr_handle(handle: object) -> bool:
    return str(handle or "").strip().casefold() == "wickr"


def is_wickr_host(host: object) -> bool:
    value = str(host or "").strip().rstrip(".").casefold()
    return value == "wickr.com" or value.endswith(".wickr.com")


@lru_cache(maxsize=4)
def _read_baseline(path: str) -> dict:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise WickrPolicyError("Wickr policy baseline is missing or unreadable.") from exc
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise WickrPolicyError("Wickr policy baseline schema is invalid.")
    if value.get("program_handle") != "wickr":
        raise WickrPolicyError("Wickr policy baseline handle does not match.")
    source = value.get("source")
    runtime = value.get("runtime_enforcement")
    rows = value.get("scope_assets")
    policy = value.get("policy")
    if (not isinstance(source, dict)
            or source.get("authoritative_for_live_authorization") is not False
            or source.get("freshness") != "historical_baseline_only"
            or not isinstance(runtime, dict)
            or runtime.get("live_policy_and_structured_scope_refresh_required") is not True
            or runtime.get("stale_baseline_may_grant_authorization") is not False
            or runtime.get("unknown_asset_or_hostname") != "deny"
            or runtime.get("wildcard_expansion") != "never"
            or not isinstance(rows, list) or len(rows) != 14
            or not isinstance(policy, dict)):
        raise WickrPolicyError("Wickr policy baseline is incomplete or unsafe.")
    rate = policy.get("scanner_rate_limit")
    if (not isinstance(rate, dict)
            or rate.get("max_requests_per_second_per_asset") != 5
            or rate.get("applies_to") != "scanners"):
        raise WickrPolicyError("Wickr scanner rate limit is missing or invalid.")
    required_denies = {"www.wickr.com", "support.wickr.com"}
    denied = {
        str(row.get("identifier") or "").casefold()
        for row in rows if isinstance(row, dict)
        and row.get("type") == "DOMAIN"
        and row.get("eligible_for_submission") is False
    }
    if not required_denies.issubset(denied):
        raise WickrPolicyError("Wickr explicit scope exclusions are missing.")
    software_rows = [
        row for row in rows if isinstance(row, dict) and row.get("type") == "OTHER"
    ]
    if (len(software_rows) != 11
            or any(row.get("eligible_for_submission") is not True
                   or "No hostname inference" not in str(row.get("mapping_rule") or "")
                   for row in software_rows)):
        raise WickrPolicyError("Wickr software assets must remain unmapped and unresolved by default.")
    required_prohibitions = (
        "social_engineering", "post_exploitation",
        "data_modification_or_destruction", "service_interruption_or_degradation",
        "unauthorized_data_access",
    )
    if any(policy.get(key) != "prohibited" for key in required_prohibitions):
        raise WickrPolicyError("Wickr prohibited-activity rules are incomplete.")
    identity = policy.get("test_identity")
    callbacks = str(policy.get("callbacks") or "").casefold()
    aliases = str(policy.get("common_email_aliases") or "").casefold()
    if (not isinstance(identity, dict)
            or identity.get("email_and_network_names_must_begin_or_end_with") != "H1"
            or not str(identity.get("user_agent_format") or "").startswith("wickrvrpresearcher_")
            or "no third-party" not in callbacks
            or "owned and controlled" not in callbacks
            or not all(alias in aliases for alias in ("support@", "sales@", "info@"))
            or not str(policy.get("disclosure") or "").strip()
            or runtime.get("automatic_hackerone_submission") is not False
            or runtime.get("human_review_before_submission") is not True):
        raise WickrPolicyError("Wickr identity, callback, disclosure, or submission rules are incomplete.")
    return value


def get_wickr_policy_baseline(path: str | Path | None = None) -> dict:
    """Load and validate the deny-only policy record; never infer permissions."""
    return _read_baseline(str(Path(path) if path is not None else _DEFAULT_BASELINE))


def wickr_baseline_ready() -> bool:
    try:
        get_wickr_policy_baseline()
        return True
    except WickrPolicyError:
        return False


def wickr_host_is_denied(host: object) -> bool:
    """Fail closed on an invalid baseline; deny exact ineligible domain rows."""
    value = str(host or "").strip().rstrip(".").casefold()
    if not value:
        return True
    try:
        baseline = get_wickr_policy_baseline()
    except WickrPolicyError:
        return True
    return any(
        str(row.get("identifier") or "").casefold() == value
        and row.get("type") == "DOMAIN"
        and row.get("eligible_for_submission") is False
        for row in baseline["scope_assets"] if isinstance(row, dict)
    )


def wickr_test_identity_has_h1_marker(value: object, *, email: bool = False) -> bool:
    """Check the required H1 prefix/suffix on a network or email identity."""
    identity = str(value or "").strip()
    if email:
        identity = identity.split("@", 1)[0]
    normalized = identity.casefold()
    return normalized.startswith("h1") or normalized.endswith("h1")


def wickr_user_agent() -> str:
    """Build the exact required program User-Agent from the operator's H1 handle."""
    username = os.getenv("HUNTER350_HACKERONE_USERNAME", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", username):
        raise WickrPolicyError(
            "HUNTER350_HACKERONE_USERNAME is required for Wickr target requests."
        )
    return f"wickrvrpresearcher_{username}"


def effective_scanner_rate(handle: object, requested_rate: int) -> int:
    """Clamp scanner concurrency to the published per-asset Wickr ceiling."""
    rate = max(1, int(requested_rate))
    if not is_wickr_handle(handle):
        return rate
    baseline = get_wickr_policy_baseline()
    ceiling = int(
        baseline["policy"]["scanner_rate_limit"]["max_requests_per_second_per_asset"]
    )
    return min(rate, ceiling)


def pace_wickr_request(host: object) -> None:
    """Enforce the captured maximum of five requests/second per Wickr hostname."""
    value = str(host or "").strip().rstrip(".").casefold()
    if not is_wickr_host(value):
        return
    baseline = get_wickr_policy_baseline()
    maximum = int(
        baseline["policy"]["scanner_rate_limit"]["max_requests_per_second_per_asset"]
    )
    interval = 1.0 / maximum
    with _RATE_LOCK:
        now = time.monotonic()
        wait = max(0.0, interval - (now - _LAST_REQUEST.get(value, 0.0)))
        if wait:
            time.sleep(wait)
        _LAST_REQUEST[value] = time.monotonic()


def apply_wickr_request_policy(request):
    """Apply Wickr's required User-Agent and per-host request pacing."""
    host = urlsplit(str(request.full_url)).hostname or ""
    if not is_wickr_host(host):
        return request
    request.add_header("User-agent", wickr_user_agent())
    pace_wickr_request(host)
    return request
