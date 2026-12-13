"""Short-interval, fail-closed authorization checks for active target requests."""
from __future__ import annotations

import time

from .policy import automation_policy_status, asset_automation_policy_status
from .scope import scope_asset_from_api, url_is_in_scope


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
        if not force and now - self._last_check < self.interval_seconds:
            return self._authorized
        self._last_check = now
        self._authorized = False
        self.reason = "AUTHORIZATION_REFRESH_FAILED"
        try:
            from .hackerone import fetch_program_details, fetch_structured_scopes

            handle = str(self.program.get("handle") or "").strip()
            if not handle:
                self.reason = "MISSING_PROGRAM_HANDLE"
                return False
            current_program = fetch_program_details(handle)
            if (current_program.get("handle") != handle
                    or current_program.get("research_eligible") is not True
                    or automation_policy_status(str(current_program.get("policy") or ""))
                       != "AUTOMATION_ALLOWED"):
                self.reason = "CURRENT_PROGRAM_POLICY_BLOCKED"
                return False

            raw_scopes = fetch_structured_scopes(handle)
            current_assets = [
                scope_asset_from_api(row, handle)
                for row in raw_scopes
            ]
            matched = any(
                current is not None
                and current.scope_reference == self.asset.scope_reference
                and current.eligible_for_submission
                and asset_automation_policy_status(
                    current.instruction, str(current_program.get("policy") or "")
                ) == "AUTOMATION_ALLOWED"
                and url_is_in_scope(self.url, current)
                for current in current_assets
            )
            if not matched:
                self.reason = "CURRENT_SCOPE_ASSET_BLOCKED"
                return False
            self._authorized = True
            self.reason = "AUTHORIZED"
            return True
        except Exception as exc:
            self.reason = "AUTHORIZATION_REFRESH_" + type(exc).__name__
            return False
