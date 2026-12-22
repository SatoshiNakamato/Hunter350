"""Regression tests for complete approved class fixture pagination."""
import os
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from hunter350.approved_fixture_validators import (
    SUPPORTED_FIXTURES,
    _auto_fixture_row,
    _current_asset,
    run_approved_fixture_validators,
)


class ApprovedFixturePaginationTests(unittest.TestCase):
    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.guard_patcher = patch(
            "hunter350.approved_fixture_validators.ScopeAuthorizationGuard",
            side_effect=lambda *args, **kwargs: (lambda **inner: True),
        )
        self.guard_patcher.start()
        self.addCleanup(self.guard_patcher.stop)


    def test_fixture_http_error_preserves_status_code(self):
        from hunter350.approved_fixture_validators import _request_fixture

        error = HTTPError(
            "https://fixture.example/check", 404, "Not Found", {}, None
        )
        opener = Mock()
        opener.open.side_effect = error
        with patch("hunter350.approved_fixture_validators._public_fixture_host",
                   return_value=True), \
             patch("hunter350.approved_fixture_validators.safe_https_opener",
                   return_value=opener):
            result = _request_fixture(
                "clickjacking",
                {"url": "https://fixture.example/check", "fixture_id": "fixture",
                 "target_url": "https://example.com/api/resource"},
                {"handle": "sample-program"},
                type("Asset", (), {"scope_reference": "scope-a"})(),
            )
        self.assertEqual(result["status"], "FIXTURE_REQUEST_FAILED")
        self.assertEqual(result["http_status"], 404)

    def test_global_approval_environment_flag_does_not_gate_owned_fixtures(self):
        readiness = {"configured": False, "ready_classes": [], "blocked_classes": {}}
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.approved_fixture_validators.fixture_readiness",
                   return_value=readiness), \
             patch("hunter350.approved_fixture_validators.fetch_structured_scopes") as scopes:
            result = run_approved_fixture_validators({"handle": "sample-program"})
        self.assertEqual(result["status"], "NO_APPROVED_FIXTURES_CONFIGURED")
        scopes.assert_not_called()

    def test_current_authorization_revocation_blocks_fixture_post(self):
        candidate = min(SUPPORTED_FIXTURES)
        ready = {"configured": True, "ready_classes": [candidate], "blocked_classes": {}}
        row = {"url": "https://fixture.example/check", "fixture_id": "fixture",
               "target_url": "https://example.com/api/resource", "scope_reference": "scope-a"}
        asset = object()
        with patch("hunter350.approved_fixture_validators.fixture_readiness", return_value=ready), \
             patch("hunter350.approved_fixture_validators._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \
             patch("hunter350.approved_fixture_validators.fetch_structured_scopes", return_value=[]), \
             patch("hunter350.approved_fixture_validators._auto_fixture_row",
                   return_value=(row, asset, "")), \
             patch("hunter350.approved_fixture_validators._current_asset", return_value=(asset, "")), \
             patch("hunter350.approved_fixture_validators.ScopeAuthorizationGuard",
                   return_value=type("DeniedGuard", (), {
                       "reason": "TEST_AUTHORIZATION_REVOKED",
                       "__call__": lambda self, **kwargs: False,
                   })()), \
             patch("hunter350.approved_fixture_validators._request_fixture") as request:
            result = run_approved_fixture_validators(
                {"handle": "sample-program"}, [{"class": candidate}], limit=1
            )
        self.assertEqual(result["results"][0]["status"], "BLOCKED_AUTHORIZATION")
        self.assertEqual(
            result["authorization_reason_counts"],
            {"TEST_AUTHORIZATION_REVOKED": 1},
        )
        request.assert_not_called()
        self.assertEqual(result["checks_run"], 0)
        self.assertFalse(result["results"][0].get("fixture_request_attempted", False))

    def test_missing_fixture_mapping_is_reported_and_cursor_advances(self):
        candidate = min(SUPPORTED_FIXTURES)
        ready = {"configured": True, "ready_classes": [candidate], "blocked_classes": {}}
        with patch("hunter350.approved_fixture_validators.fixture_readiness", return_value=ready), \
             patch("hunter350.approved_fixture_validators._fixture_map", return_value={}), \
             patch("hunter350.approved_fixture_validators.fetch_structured_scopes", return_value=[]):
            result = run_approved_fixture_validators(
                {"handle": "sample-program"}, [{"class": candidate}], limit=1,
            )
        self.assertEqual(result["results"][0]["status"], "FIXTURE_MAPPING_MISSING")
        self.assertEqual(result["processed_classes"], 1)
        self.assertTrue(result["cycle_complete"])
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["checks_run"], 0)

    def test_fixture_classes_execute_concurrently_and_rate_limit_is_recorded(self):
        from threading import Barrier, Lock

        classes = sorted(SUPPORTED_FIXTURES)[:3]
        ready = {"configured": True, "ready_classes": classes, "blocked_classes": {}}
        row = {"url": "https://fixture.example/check", "fixture_id": "fixture",
               "target_url": "https://example.com/api/resource",
               "scope_reference": "scope-a"}
        asset = object()
        barrier = Barrier(2, timeout=3)
        active = 0
        peak_active = 0
        started = 0
        lock = Lock()

        def concurrent_request(kind, *args, **kwargs):
            nonlocal active, peak_active, started
            with lock:
                active += 1
                started += 1
                peak_active = max(peak_active, active)
                wait_for_pair = started <= 2
            try:
                if wait_for_pair:
                    barrier.wait()
                return {"class": kind, "status": "FIXTURE_RATE_LIMITED",
                        "rate_limited": True, "retry_after_seconds": 90}
            finally:
                with lock:
                    active -= 1

        with patch("hunter350.approved_fixture_validators.fixture_readiness",
                   return_value=ready), \
             patch("hunter350.approved_fixture_validators._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \
             patch("hunter350.approved_fixture_validators.fetch_structured_scopes",
                   return_value=[]), \
             patch("hunter350.approved_fixture_validators._auto_fixture_row",
                   return_value=(row, asset, "")), \
             patch("hunter350.approved_fixture_validators._current_asset",
                   return_value=(asset, "")), \
             patch("hunter350.approved_fixture_validators._request_fixture",
                   side_effect=concurrent_request), \
             patch.dict(os.environ, {"HUNTER350_FIXTURE_CONCURRENCY": "3"}):
            result = run_approved_fixture_validators(
                {"handle": "sample-program"},
                [{"class": kind} for kind in classes], limit=3,
            )

        self.assertEqual(peak_active, 2)
        self.assertEqual(result["execution_mode"], "BOUNDED_PARALLEL_CLASS_VALIDATION")
        self.assertEqual(result["max_workers"], 2)
        self.assertEqual(result["fixture_classes_scheduled"], classes)
        self.assertEqual(result["checks_run"], 3)
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after_seconds"], 90)
        self.assertFalse(result["cycle_complete"])
        self.assertEqual(result["processed_classes"], 0)
        self.assertEqual(result["next_offset"], 0)

    def test_unrelated_unconfigured_fixture_classes_do_not_block_candidate_class(self):
        candidate = min(SUPPORTED_FIXTURES)
        ready = {
            "configured": True,
            "ready_classes": [candidate],
            "blocked_classes": {
                kind: "NOT_CONFIGURED" for kind in SUPPORTED_FIXTURES if kind != candidate
            },
        }
        row = {"url": "https://fixture.example/check", "fixture_id": "fixture",
               "target_url": "https://example.com/api/resource",
               "scope_reference": "scope-a"}
        asset = object()
        with patch("hunter350.approved_fixture_validators.fixture_readiness",
                   return_value=ready), \
             patch("hunter350.approved_fixture_validators._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \
             patch("hunter350.approved_fixture_validators.fetch_structured_scopes",
                   return_value=[]), \
             patch("hunter350.approved_fixture_validators._auto_fixture_row",
                   return_value=(row, asset, "")), \
             patch("hunter350.approved_fixture_validators._current_asset",
                   return_value=(asset, "")), \
             patch("hunter350.approved_fixture_validators._request_fixture",
                   return_value={"status": "FIXTURE_PROOF_CAPTURED",
                                 "proof_status": "EVIDENCE_CAPTURED"}):
            result = run_approved_fixture_validators(
                {"handle": "sample-program"},
                [{"class": candidate}], limit=4,
            )
        self.assertEqual(result["candidate_classes"], 1)
        self.assertEqual(result["processed_classes"], 1)
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["unconfigured_classes"], [])

    def test_every_configured_class_is_attempted_across_pages(self):
        ready = {
            "configured": True,
            "ready_classes": sorted(SUPPORTED_FIXTURES),
            "blocked_classes": {},
        }
        row = {"url": "https://fixture.example/check", "fixture_id": "fixture",
               "target_url": "https://example.com/api/resource",
               "scope_reference": "scope-a"}
        asset = object()

        patches = [
            patch("hunter350.approved_fixture_validators.fixture_readiness",
                  return_value=ready),
            patch("hunter350.approved_fixture_validators._fixture_map",
                  return_value={"service_url": "https://fixture.example"}),
            patch("hunter350.approved_fixture_validators.fetch_structured_scopes",
                  return_value=[]),
            patch("hunter350.approved_fixture_validators._auto_fixture_row",
                  return_value=(row, asset, "")),
            patch("hunter350.approved_fixture_validators._current_asset",
                  return_value=(asset, "")),
            patch("hunter350.approved_fixture_validators._request_fixture",
                  return_value={"status": "FIXTURE_PROOF_CAPTURED",
                                "proof_status": "EVIDENCE_CAPTURED"}),
        ]
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
            first = run_approved_fixture_validators(
                {"handle": "sample-program"}, limit=10,
            )
            second = run_approved_fixture_validators(
                {"handle": "sample-program"}, limit=10,
                start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
            third = run_approved_fixture_validators(
                {"handle": "sample-program"}, limit=10,
                start_offset=second["next_offset"],
                cursor_digest=second["inventory_digest"],
            )

        self.assertEqual(first["processed_classes"], 10)
        self.assertFalse(first["coverage_complete"])
        self.assertEqual(second["processed_classes"], 10)
        self.assertFalse(second["coverage_complete"])
        self.assertEqual(third["processed_classes"], len(SUPPORTED_FIXTURES) - 20)
        self.assertTrue(third["coverage_complete"])


    def test_scanner_only_permission_can_supply_owned_fixture_context(self):
        raw = {"id": "scope-scan", "attributes": {
            "asset_type": "URL", "asset_identifier": "https://example.com/app",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "reference": "scope-scan",
        }}
        program = {"handle": "sample-program", "policy": "automated scanning is permitted; scanning only",
                   "research_eligible": True}
        row, _, reason = _auto_fixture_row(
            "sql_injection", "https://fixture.example", program, [raw]
        )
        self.assertEqual(reason, "")
        self.assertIsNotNone(row)
        current, reason = _current_asset(program, {
            "target_url": "https://example.com/app/api", "scope_reference": "scope-scan"
        }, [raw])
        self.assertEqual(reason, "")
        self.assertIsNotNone(current)

    def test_submission_eligible_vdp_asset_is_accepted_for_fixture_context(self):
        raw = {"id": "scope-vdp", "attributes": {
            "asset_type": "URL", "asset_identifier": "https://example.com/app",
            "eligible_for_submission": True, "eligible_for_bounty": False,
            "instruction": "", "reference": "scope-vdp",
        }}
        program = {"handle": "sample-program", "policy": "automated testing allowed",
                   "research_eligible": True}
        row, asset, reason = _auto_fixture_row(
            "sql_injection", "https://fixture.example", program, [raw]
        )
        self.assertEqual(reason, "")
        self.assertIsNotNone(row)
        self.assertFalse(asset.eligible_for_bounty)
        current, reason = _current_asset(program, {
            "target_url": "https://example.com/app/api", "scope_reference": "scope-vdp"
        }, [raw])
        self.assertEqual(reason, "")
        self.assertIsNotNone(current)
    def test_fixture_batch_refreshes_hackerone_authorization_once(self):
        classes = sorted(SUPPORTED_FIXTURES)[:3]
        ready = {"configured": True, "ready_classes": classes, "blocked_classes": {}}
        row = {"url": "https://fixture.example/check", "fixture_id": "fixture",
               "target_url": "https://example.com/api/resource", "scope_reference": "scope-a"}
        asset = object()
        refresh_flags = []
        permission_levels = []

        def guard_factory(*args, **kwargs):
            permission_levels.append(kwargs.get("required_permission"))
            def check(*, force=False):
                refresh_flags.append(force)
                return True
            return check

        with patch("hunter350.approved_fixture_validators.fixture_readiness", return_value=ready), \
             patch("hunter350.approved_fixture_validators._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \
             patch("hunter350.approved_fixture_validators.fetch_structured_scopes", return_value=[]), \
             patch("hunter350.approved_fixture_validators._auto_fixture_row",
                   return_value=(row, asset, "")), \
             patch("hunter350.approved_fixture_validators._current_asset", return_value=(asset, "")), \
             patch("hunter350.approved_fixture_validators.ScopeAuthorizationGuard",
                   side_effect=guard_factory), \
             patch("hunter350.approved_fixture_validators._request_fixture",
                   return_value={"status": "FIXTURE_REQUEST_FAILED", "proof_status": "NOT_PROVEN"}):
            run_approved_fixture_validators(
                {"handle": "sample-program"}, [{"class": kind} for kind in classes], limit=3
            )

        self.assertEqual(refresh_flags, [True, False, False])
        self.assertEqual(permission_levels, ["SCOPE_ONLY"] * len(classes))

if __name__ == "__main__":
    unittest.main()
