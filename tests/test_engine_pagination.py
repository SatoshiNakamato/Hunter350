"""Regression tests for fair scope pagination under rate limits and revocation."""
import unittest
from unittest.mock import patch

from hunter350.engine import scan_program
from hunter350.scope import ScopedAsset


class _Guard:
    reason = "AUTHORIZATION_REVOKED"

    def __init__(self, allowed=True, reason="AUTHORIZATION_REVOKED"):
        self.allowed = allowed
        self.reason = reason

    def __call__(self):
        return self.allowed


class EnginePaginationTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "hcaptcha",
            "name": "hCaptcha",
            "url": "https://github.com/hCaptcha/bounties",
            "policy": "AUTOMATED_SCANNING_ALLOWED",
            "research_eligible": True,
        }
        self.assets = [
            ScopedAsset(
                identifier="first.example.com", asset_type="DOMAIN",
                eligible_for_submission=True, eligible_for_bounty=True,
                instruction="", max_severity="high",
                scope_reference="scope-first", program_handle="hcaptcha",
            ),
            ScopedAsset(
                identifier="second.example.com", asset_type="DOMAIN",
                eligible_for_submission=True, eligible_for_bounty=True,
                instruction="", max_severity="high",
                scope_reference="scope-second", program_handle="hcaptcha",
            ),
        ]
        self.urls = [
            "https://first.example.com/",
            "https://second.example.com/",
        ]
        self.manifest = {
            "inventory_digest": "d" * 64,
            "next_surface_cursor": {},
            "surface_complete": True,
            "wordlist_complete": True,
            "rate_limited": False,
            "endpoints": [],
            "external_references": [],
        }

    def _scan(self, *, rate_limit_checker=None, guards=None, observe_result=None):
        guards = list(guards or [_Guard(True), _Guard(True)])
        observe_result = observe_result or {"url": self.urls[0], "status": 200, "observations": []}
        with (
            patch("hunter350.engine.fetch_structured_scopes", return_value=[{}, {}]),
            patch("hunter350.engine.scope_asset_from_api", side_effect=self.assets),
            patch("hunter350.engine.observation_targets", side_effect=[[self.urls[0]], [self.urls[1]]]),
            patch("hunter350.engine.activity_policy_allows", return_value=True),
            patch("hunter350.engine.ScopeAuthorizationGuard", side_effect=guards) as guard_factory,
            patch(
                "hunter350.engine.observe_url",
                side_effect=observe_result if callable(observe_result) else None,
                return_value=None if callable(observe_result) else observe_result,
            ) as observe,
            patch("hunter350.engine.discover_surface", return_value=dict(self.manifest)),
            patch("hunter350.engine.shutil.which", return_value=None),
            patch("hunter350.engine.heavy_stage_deferred", return_value=(False, "")),
            patch("hunter350.engine.time.sleep"),
            patch("hunter350.terminal.run_terminal_recon", return_value={"status": "OK", "commands": []}),
        ):
            result = scan_program(
                self.program, max_assets=2, asset_offset=0,
                asset_cursor_digest="", rate_limit_checker=rate_limit_checker,
            )
        return result, guard_factory, observe

    def test_http_recon_requires_scanner_permission_at_each_asset(self):
        _result, guards, _observe = self._scan()
        self.assertEqual(guards.call_count, 2)
        for call in guards.call_args_list:
            self.assertEqual(
                call.kwargs.get("required_permission"),
                "AUTOMATED_SCANNING_ALLOWED",
            )

    def test_rate_limited_asset_does_not_block_other_page_assets(self):
        calls = []

        def rate_limited(url, scope_reference):
            calls.append((url, scope_reference))
            return url == self.urls[0]

        def observe_url(url, **_kwargs):
            return {"url": url, "status": 200, "observations": []}

        result, _guards, observe = self._scan(
            rate_limit_checker=rate_limited, observe_result=observe_url,
        )
        coverage = result["scope_coverage"]
        self.assertEqual(calls, [
            (self.urls[0], "scope-first"),
            (self.urls[1], "scope-second"),
        ])
        observe.assert_called_once()
        self.assertEqual(result["status"], "DEFERRED_ASSET_RATE_LIMIT")
        self.assertTrue(result["deferred_rate_limited"])
        self.assertEqual(result["scanned"], [self.urls[1]])
        self.assertEqual(coverage["page_end_exclusive"], 2)
        self.assertEqual(coverage["next_offset"], 0)
        self.assertTrue(coverage["page_complete"])
        self.assertTrue(coverage["cycle_complete"])
        self.assertFalse(coverage["coverage_complete"])

    def test_http_rate_limit_keeps_current_target_at_cursor(self):
        result, _guards, observe = self._scan(observe_result={
            "url": self.urls[0], "status": 429, "rate_limited": True,
            "retry_after_seconds": 120, "observations": [],
        })
        coverage = result["scope_coverage"]
        observe.assert_called_once()
        self.assertEqual(result["status"], "RATE_LIMITED")
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after_seconds"], 120)
        self.assertEqual(result["scanned"], [])
        self.assertEqual(coverage["page_end_exclusive"], 0)
        self.assertEqual(coverage["next_offset"], 0)
        self.assertFalse(coverage["page_complete"])
        self.assertFalse(coverage["cycle_complete"])
        self.assertFalse(coverage["coverage_complete"])

    def test_authorization_revocation_stops_page_without_advancing_cursor(self):
        result, guards, observe = self._scan(guards=[_Guard(False)])
        coverage = result["scope_coverage"]
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION")
        self.assertTrue(result["authorization_revoked"])
        self.assertEqual(result["scanned"], [])
        self.assertEqual(guards.call_count, 1)
        observe.assert_not_called()
        self.assertEqual(coverage["page_end_exclusive"], 0)
        self.assertEqual(coverage["next_offset"], 0)
        self.assertFalse(coverage["page_complete"])
        self.assertFalse(coverage["cycle_complete"])
        self.assertFalse(coverage["coverage_complete"])

    def test_asset_only_permission_block_does_not_block_other_assets(self):
        result, guards, observe = self._scan(guards=[
            _Guard(False, reason="CURRENT_SCOPE_ASSET_BLOCKED"),
            _Guard(True),
        ], observe_result=lambda url, **_kwargs: {
            "url": url, "status": 200, "observations": [],
        })
        coverage = result["scope_coverage"]
        self.assertEqual(result["status"], "BLOCKED_ASSET_POLICY")
        self.assertFalse(result["authorization_revoked"])
        self.assertTrue(result["asset_authorization_blocked"])
        self.assertEqual(guards.call_count, 2)
        observe.assert_called_once()
        self.assertEqual(result["scanned"], [self.urls[1]])
        self.assertEqual(coverage["next_offset"], 0)
        self.assertTrue(coverage["cycle_complete"])
        self.assertFalse(coverage["coverage_complete"])
        self.assertTrue(any(
            row.get("reason") == "CURRENT_SCOPE_ASSET_BLOCKED"
            for row in coverage["scope_inventory_gaps"]
        ))

    def test_mid_request_authorization_revocation_does_not_skip_target(self):
        result, _guards, observe = self._scan(observe_result={
            "url": self.urls[0], "status": "BLOCKED_AUTHORIZATION",
            "authorization_revoked": True, "observations": [],
        })
        coverage = result["scope_coverage"]
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION")
        self.assertTrue(result["authorization_revoked"])
        self.assertEqual(result["scanned"], [])
        observe.assert_called_once()
        self.assertEqual(coverage["next_offset"], 0)
        self.assertFalse(coverage["page_complete"])
        self.assertFalse(coverage["cycle_complete"])


if __name__ == "__main__":
    unittest.main()
