"""Short-interval, fail-closed authorization checks for active target requests."""
from __future__ import annotations

import os
import threading
import time

from .policy import automation_policy_status, asset_automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope

_AUTOMATION_ALLOWED = {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}

_CACHE: dict[str, dict] = {}
_LOCK = threading.RLock()


def clear_scope_guard_cache(handle: str | None = None) -> None:
    """Clear cached authorization state; intended for tests and explicit refreshes."""
    with _LOCK:
        if handle:
            _CACHE.pop(str(handle), None)
        else:
            _CACHE.clear()


class ScopeAuthorizationGuard:
    """Refresh current program policy and exact scope at least every few seconds."""

    def __init__(self, program: dict, asset, url: str, *, interval_seconds: float = 5.0):
        self.program = dict(program or {})
        self.asset = asset
        self.url = str(url or "")
        self.interval_seconds = max(1.0, min(float(interval_seconds), 30.0))
        self._last_check = 0.0
        self._authorized = False
        self.reason = "NOT_CHECKED"

    def __call__(self, *, force: bool = False) -> bool:
        now = time.monotonic()
        handle = str(self.program.get("handle") or "").strip()
        if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
            self._last_check = now
            self._authorized = False
            self.reason = "GLOBAL_AUTOMATION_APPROVAL_DISABLED"
            with _LOCK:
                if handle:
                    _CACHE.pop(handle, None)
            return False
        if not handle:
            self._last_check = now
            self._authorized = False
            self.reason = "MISSING_PROGRAM_HANDLE"
            return False

        with _LOCK:
            cached = _CACHE.get(handle)
            if force or not cached or now - float(cached.get("checked_at", 0)) >= self.interval_seconds:
                cached = self._refresh(handle, now)
                _CACHE[handle] = cached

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
            ) in _AUTOMATION_ALLOWED
            and url_is_in_scope(self.url, item)
        ), None)
        self._authorized = current is not None
        self.reason = "AUTHORIZED" if self._authorized else "CURRENT_SCOPE_ASSET_BLOCKED"
        return self._authorized

    @staticmethod
    def _refresh(handle: str, checked_at: float) -> dict:
        if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
            return {"checked_at": checked_at, "authorized": False,
                    "reason": "GLOBAL_AUTOMATION_APPROVAL_DISABLED",
                    "program": {}, "assets": []}
        try:
            from .hackerone import fetch_program_details, fetch_structured_scopes

            current_program = fetch_program_details(handle)
            if (current_program.get("handle") != handle
                    or current_program.get("research_eligible") is not True
                    or automation_policy_status(str(current_program.get("policy") or ""))
                       not in _AUTOMATION_ALLOWED):
                return {"checked_at": checked_at, "authorized": False,
                        "reason": "CURRENT_PROGRAM_POLICY_BLOCKED", "program": current_program,
                        "assets": []}
            raw_scopes = fetch_structured_scopes(handle)
            current_assets = [scope_asset_from_api(row, handle) for row in raw_scopes]
            return {"checked_at": checked_at, "authorized": True, "reason": "AUTHORIZED",
                    "program": current_program, "assets": current_assets}
        except Exception as exc:
            return {"checked_at": checked_at, "authorized": False,
                    "reason": "AUTHORIZATION_REFRESH_" + type(exc).__name__,
                    "program": {}, "assets": []}
