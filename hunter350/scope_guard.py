"""Short-interval, fail-closed authorization checks for scoped operations."""
from __future__ import annotations

import threading
import time

from .policy import (
    activity_policy_allows,
    asset_automation_policy_status,
    automation_policy_status,
)
from .scope import scope_asset_from_api, url_is_in_scope

__all__ = [
    "ScopeAuthorizationGuard", "asset_automation_policy_status",
    "automation_policy_status", "clear_scope_guard_cache",
]

_PERMISSION_ACTIVITIES = {
    "AUTOMATION_ALLOWED": "active_validation",
    "AUTOMATED_SCANNING_ALLOWED": "scanner",
    "BROWSER_AUTOMATION_ALLOWED": "browser_automation",
    "SCOPE_ONLY": "scope_inventory",
    "ACCOUNT_CREATION_ALLOWED": "account_creation",
}

_CACHE: dict[tuple[str, str], dict] = {}
_REFRESH_LOCKS: dict[tuple[str, str], threading.Lock] = {}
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
        if self.required_permission not in _PERMISSION_ACTIVITIES:
            raise ValueError("Unsupported scope-guard permission level.")
        self._activity = _PERMISSION_ACTIVITIES[self.required_permission]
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
            refresh_interval = (
                float(cached.get("retry_interval_seconds", self.interval_seconds))
                if cached else self.interval_seconds
            )
            fresh = bool(
                cached and now - float(cached.get("checked_at", 0)) < refresh_interval
            )
            if not force and fresh:
                snapshot = cached
                refresh_lock = None
            else:
                snapshot = None
                refresh_lock = _REFRESH_LOCKS.get(cache_key)
                if refresh_lock is None:
                    if len(_REFRESH_LOCKS) >= 256:
                        _REFRESH_LOCKS.pop(next(iter(_REFRESH_LOCKS)))
                    refresh_lock = threading.Lock()
                    _REFRESH_LOCKS[cache_key] = refresh_lock

        if snapshot is None and refresh_lock is not None:
            # Serialize refreshes per program/permission without holding the
            # global cache lock across HackerOne network I/O.
            with refresh_lock:
                now = time.monotonic()
                with _LOCK:
                    cached = _CACHE.get(cache_key)
                    refresh_interval = (
                        float(cached.get("retry_interval_seconds", self.interval_seconds))
                        if cached else self.interval_seconds
                    )
                    fresh = bool(
                        cached and now - float(cached.get("checked_at", 0)) < refresh_interval
                    )
                    snapshot = cached if (not force and fresh) else None
                if snapshot is None:
                    snapshot = self._refresh(
                        handle, now, self._activity, self.program,
                        self.required_permission,
                    )
                    with _LOCK:
                        _CACHE[cache_key] = snapshot

        self._last_check = time.monotonic()
        if not snapshot or snapshot.get("authorized") is not True:
            self._authorized = False
            self.reason = str((snapshot or {}).get("reason") or "AUTHORIZATION_REFRESH_FAILED")
            return False

        current = next((
            item for item in snapshot.get("assets", [])
            if item is not None
            and item.scope_reference == self.asset.scope_reference
            and item.eligible_for_submission
            and activity_policy_allows(
                str(snapshot["program"].get("policy") or ""),
                item.instruction,
                activity=self._activity,
            )
            and url_is_in_scope(self.url, item)
        ), None)
        self._authorized = current is not None
        self.reason = "AUTHORIZED" if self._authorized else "CURRENT_SCOPE_ASSET_BLOCKED"
        return self._authorized
    @staticmethod
    def _refresh(
        handle: str, checked_at: float, activity: str,
        program: dict, required_permission: str,
    ) -> dict:
        try:
            from .hackerone import fetch_program_details, fetch_structured_scopes

            # Every target-facing operation must use a freshly fetched public
            # program policy, regardless of permission class. Discovery snapshots
            # are never an authorization source.
            current_program = fetch_program_details(handle)

            if (current_program.get("handle") != handle
                    or current_program.get("research_eligible") is not True
                    or not activity_policy_allows(
                        str(current_program.get("policy") or ""),
                        activity=activity,
                    )):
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
