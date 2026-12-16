"""Short-interval, fail-closed authorization checks for scoped operations."""
from __future__ import annotations

import threading
import time

from .policy import asset_automation_policy_status, automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope

_PERMISSION_STATUSES = {
    "AUTOMATION_ALLOWED": frozenset({"AUTOMATION_ALLOWED"}),
    "AUTOMATED_SCANNING_ALLOWED": frozenset({
        "AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED",
    }),
    "BROWSER_AUTOMATION_ALLOWED": frozenset({"AUTOMATION_ALLOWED"}),
    # Scope-only operations avoid the per-program detail endpoint, but they
    # still honor the discovered program policy and asset-specific restrictions.
    "SCOPE_ONLY": frozenset({
        "AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED",
    }),
}

_CACHE: dict[tuple[str, str], dict] = {}
_LOCK = threading.RLock()


def clear_scope_guard_cache(handle: str | None = None) -> None:
    """Clear cached authorization state; intended for tests and explicit refreshes."""
    with _LOCK:
        if handle:
            selected = str(handle)
            for key in tuple(_CACHE):
                if key[0] == selected:
                    _CACHE.pop(key, None)
        else:
            _CACHE.clear()


class ScopeAuthorizationGuard:
    """Recheck discovered program policy and refresh exact structured scope."""

    def __init__(
        self, program: dict, asset, url: str, *,
        interval_seconds: float = 5.0,
        required_permission: str = "AUTOMATION_ALLOWED",
    ):
        self.program = dict(program or {})
        self.asset = asset
        self.url = str(url or "")
        self.required_permission = str(required_permission or "").strip().upper()
        if self.required_permission not in _PERMISSION_STATUSES:
            raise ValueError("Unsupported scope-guard permission level.")
        self._allowed_statuses = _PERMISSION_STATUSES[self.required_permission]
        self.interval_seconds = max(1.0, min(float(interval_seconds), 30.0))
        self._last_check = 0.0
        self._authorized = False
        self.reason = "NOT_CHECKED"

    def __call__(self, *, force: bool = False) -> bool:
        now = time.monotonic()
        handle = str(self.program.get("handle") or "").strip()
        if not handle:
            self._last_check = now
            self._authorized = False
            self.reason = "MISSING_PROGRAM_HANDLE"
            return False

        cache_key = (handle, self.required_permission)
        with _LOCK:
            cached = _CACHE.get(cache_key)
            # Successful policy/scope snapshots use the configured freshness
            # interval. Transient API failures use a short cooldown so one
            # HackerOne outage cannot poison every class in a long fixture batch.
            refresh_interval = (
                float(cached.get("retry_interval_seconds", self.interval_seconds))
                if cached else self.interval_seconds
            )
            if force or not cached or now - float(cached.get("checked_at", 0)) >= refresh_interval:
                cached = self._refresh(handle, now, self._allowed_statuses, self.program, self.required_permission)
                _CACHE[cache_key] = cached

        self._last_check = now
        if cached.get("authorized") is not True:
            self._authorized = False
            self.reason = str(cached.get("reason") or "AUTHORIZATION_REFRESH_FAILED")
            return False

        current = next((
            item for item in cached.get("assets", [])
            if item is not None
            and item.scope_reference == self.asset.scope_reference
            and item.eligible_for_submission
            and asset_automation_policy_status(
                item.instruction, str(cached["program"].get("policy") or "")
            ) in self._allowed_statuses
            and url_is_in_scope(self.url, item)
        ), None)
        self._authorized = current is not None
        self.reason = "AUTHORIZED" if self._authorized else "CURRENT_SCOPE_ASSET_BLOCKED"
        return self._authorized

    @staticmethod
    def _refresh(
        handle: str, checked_at: float, allowed_statuses: frozenset[str],
        program: dict, required_permission: str,
    ) -> dict:
        try:
            from .hackerone import fetch_program_details, fetch_structured_scopes

            # Scope-only and scanner-only operations reuse the authenticated
            # discovery record. Structured scope is still refreshed from HackerOne.
            if required_permission in {"SCOPE_ONLY", "AUTOMATED_SCANNING_ALLOWED", "BROWSER_AUTOMATION_ALLOWED"}:
                # Recon and scanner-only operations use the authenticated program
                # discovery snapshot. Refresh exact structured scope independently;
                # avoid a redundant per-program details request in the same cycle.
                current_program = dict(program or {})
                policy_status = automation_policy_status(
                    str(current_program.get("policy") or "")
                )
                if (current_program.get("handle") != handle
                        or current_program.get("research_eligible") is not True):
                    return {"checked_at": checked_at, "authorized": False,
                            "reason": "CURRENT_PROGRAM_INELIGIBLE",
                            "program": current_program, "assets": []}
                if policy_status not in allowed_statuses:
                    return {"checked_at": checked_at, "authorized": False,
                            "reason": "CURRENT_PROGRAM_POLICY_BLOCKED",
                            "program": current_program, "assets": []}
            else:
                current_program = fetch_program_details(handle)
                if (current_program.get("handle") != handle
                        or current_program.get("research_eligible") is not True
                        or automation_policy_status(str(current_program.get("policy") or ""))
                           not in allowed_statuses):
                    return {"checked_at": checked_at, "authorized": False,
                            "reason": "CURRENT_PROGRAM_POLICY_BLOCKED", "program": current_program,
                            "assets": []}
            raw_scopes = fetch_structured_scopes(handle)
            current_assets = [scope_asset_from_api(row, handle) for row in raw_scopes]
            return {"checked_at": checked_at, "authorized": True, "reason": "AUTHORIZED",
                    "program": current_program, "assets": current_assets}
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            # HackerOneError messages are deliberately sanitized in hackerone.py
            # and contain only safe configuration/HTTP status diagnostics.
            detail = (": " + str(exc)[:240]) if type(exc).__name__ == "HackerOneError" else ""
            return {"checked_at": checked_at, "authorized": False,
                    "reason": "AUTHORIZATION_REFRESH_" + type(exc).__name__ + detail,
                    "program": {}, "assets": [], "retry_interval_seconds": 5.0}
