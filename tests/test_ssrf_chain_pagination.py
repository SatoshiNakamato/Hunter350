"""Regression tests for cross-page SSRF and redirector chain validation."""
import unittest
from unittest.mock import patch

from hunter350.autonomous_validation import run_autonomous_ssrf_chain_checks
from hunter350.scope import ScopedAsset


class SSRFChainPaginationTests(unittest.TestCase):
    def setUp(self):
        self.program = {"handle": "sample-program", "policy": "allowed"}
        self.asset = ScopedAsset(
            identifier="https://example.com",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="critical",
            scope_reference="scope-a",
            program_handle="sample-program",
        )
        self.scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [
                {"url": f"https://example.com/api/fetch-{i}",
                 "query_parameter_names": ["url"], "class_hints": ["ssrf"]}
                for i in range(3)
            ]},
        }]}

    def test_fetchers_resume_and_reuse_only_observed_in_scope_redirectors(self):
        fetchers = [{
            "url": f"https://example.com/api/fetch-{i}",
            "scope_reference": "scope-a",
            "query_parameter_names": ["url"],
            "declared_methods": ["GET"],
            "asset": self.asset,
        } for i in range(3)]
        redirector = {
            "url": "https://example.com/redirect",
            "scope_reference": "scope-a",
            "parameter": "next",
            "external_location": True,
            "redirector_destination_owned": True,
            "status": "REDIRECT_SIGNAL_OWNED_CALLBACK",
        }
        fetchers.append({
            "url": redirector["url"],
            "scope_reference": "scope-a",
            "query_parameter_names": [],
            "declared_methods": ["GET"],
            "asset": self.asset,
        })
        patches = [
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._safe_endpoints",
                  return_value=[]),
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._safe_endpoints",
                  return_value=fetchers),
            patch("hunter350.autonomous_validation._run_owned_ssrf_fixture",
                  return_value={"status": "SSRF_CALLBACK_VALIDATED",
                                "proof_status": "EVIDENCE_CAPTURED",
                                "evidence_package": {"callback": "owned"}}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch.dict("os.environ", {
                "H350_SSRF_CALLBACK_URL_TEMPLATE": "https://callback.example/{{token}}",
                "H350_SSRF_VERIFIER_URL_TEMPLATE": "https://callback.example/verify/{{token}}",
            }),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ]
        with patches[0], patches[1], patches[2], patches[3], patches[4] as runner, patches[5], patches[6], patches[7]:
            first = run_autonomous_ssrf_chain_checks(
                self.program, self.scan, [redirector], max_checks=1, delay=0,
            )
            second = run_autonomous_ssrf_chain_checks(
                self.program, self.scan, [redirector], max_checks=1, delay=0,
                start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
            third = run_autonomous_ssrf_chain_checks(
                self.program, self.scan, [redirector], max_checks=1, delay=0,
                start_offset=second["next_offset"],
                cursor_digest=second["inventory_digest"],
            )

        self.assertEqual(first["candidate_fetchers"], 3)
        self.assertFalse(first["cycle_complete"])
        self.assertEqual(second["processed_fetchers"], 1)
        self.assertFalse(second["cycle_complete"])
        self.assertTrue(third["coverage_complete"])
        self.assertEqual(runner.call_count, 3)
        self.assertTrue(all(
            call.args[2] is not None
            and call.args[2]["url"] == redirector["url"]
            and call.args[2]["scope_reference"] == redirector["scope_reference"]
            and call.args[2]["parameter"] == redirector["parameter"]
            for call in runner.call_args_list
        ))

    def test_out_of_scope_redirector_is_not_reused(self):
        fetchers = [{
            "url": "https://example.com/api/fetch",
            "scope_reference": "scope-a",
            "query_parameter_names": ["url"],
            "declared_methods": ["GET"],
            "asset": self.asset,
        }]
        oos_redirector = {
            "url": "https://outside.example/redirect",
            "scope_reference": "scope-outside",
            "parameter": "next",
            "external_location": True,
            "redirector_destination_owned": True,
            "latest_status": "REDIRECT_SIGNAL_OWNED_CALLBACK",
        }
        patches = [
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._safe_endpoints",
                  return_value=[]),
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._safe_endpoints",
                  return_value=fetchers),
            patch("hunter350.autonomous_validation._run_owned_ssrf_fixture",
                  return_value={"status": "SSRF_CALLBACK_VALIDATED",
                                "proof_status": "EVIDENCE_CAPTURED"}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch.dict("os.environ", {
                "H350_SSRF_CALLBACK_URL_TEMPLATE": "https://callback.example/{token}",
                "H350_SSRF_VERIFIER_URL_TEMPLATE": "https://callback.example/verify/{token}",
            }),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ]
        with patches[0], patches[1], patches[2], patches[3], patches[4] as runner, patches[5], patches[6], patches[7]:
            result = run_autonomous_ssrf_chain_checks(
                self.program, self.scan, [oos_redirector], max_checks=1, delay=0,
            )
        self.assertEqual(runner.call_args.args[2], None)
        self.assertTrue(result["coverage_complete"])

    def test_revoked_fetcher_scope_never_counts_as_complete_coverage(self):
        fetchers = [{
            "url": "https://example.com/api/fetch",
            "scope_reference": "scope-a",
            "query_parameter_names": ["url"],
            "declared_methods": ["GET"],
            "asset": self.asset,
        }]
        with (
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._current_assets", return_value=[]),
            patch("hunter350.autonomous_validation._safe_endpoints", return_value=fetchers),
            patch.dict("os.environ", {
                "H350_SSRF_CALLBACK_URL_TEMPLATE": "https://callback.example/{{token}}",
                "H350_SSRF_VERIFIER_URL_TEMPLATE": "https://callback.example/verify/{{token}}",
            }),
        ):
            result = run_autonomous_ssrf_chain_checks(
                self.program, self.scan, max_checks=1, delay=0,
            )

        self.assertEqual(result["results"][0]["status"], "BLOCKED_SCOPE_RECHECK")
        self.assertTrue(result["cycle_complete"])
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["checks_run"], 0)

    def test_reserved_invalid_redirector_signal_is_never_reused_in_chain(self):
        fetchers = [{
            "url": "https://example.com/api/fetch",
            "scope_reference": "scope-a",
            "query_parameter_names": ["url"],
            "declared_methods": ["GET"],
            "asset": self.asset,
        }]
        unowned_redirector = {
            "url": "https://example.com/redirect",
            "scope_reference": "scope-a",
            "parameter": "next",
            "external_location": True,
            "redirector_destination_owned": False,
            "status": "REDIRECT_SIGNAL",
        }
        patches = [
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._safe_endpoints",
                  return_value=[]),
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._safe_endpoints",
                  return_value=fetchers),
            patch("hunter350.autonomous_validation._run_owned_ssrf_fixture",
                  return_value={"status": "SSRF_CALLBACK_VALIDATED",
                                "proof_status": "EVIDENCE_CAPTURED"}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch.dict("os.environ", {
                "H350_SSRF_CALLBACK_URL_TEMPLATE": "https://callback.example/{{token}}",
                "H350_SSRF_VERIFIER_URL_TEMPLATE": "https://callback.example/verify/{{token}}",
            }),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ]
        with patches[0], patches[1], patches[2], patches[3], patches[4] as runner, patches[5], patches[6], patches[7]:
            run_autonomous_ssrf_chain_checks(
                self.program, self.scan, [unowned_redirector], max_checks=1, delay=0,
            )
        self.assertIsNone(runner.call_args.args[2])


if __name__ == "__main__":
    unittest.main()
