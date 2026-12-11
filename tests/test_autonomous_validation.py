import os
import unittest
from unittest.mock import patch

from hunter350.autonomous_validation import (
    run_autonomous_live_checks, _run_owned_auth_fixture, _run_owned_ssrf_fixture, _matches_inventory_endpoint,
)


class FakeAsset:
    scope_reference = "asset-1"
    eligible_for_submission = True
    eligible_for_bounty = True
    instruction = ""


class AutonomousLiveValidationTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "demo",
            "url": "https://hackerone.com/demo",
            "policy": "Automated security testing is permitted within scope.",
        }
        self.scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [
                {"url": "https://app.example.test/api/profile"},
                {"url": "https://app.example.test/api/orders"},
                {"url": "https://outside.example/api/users"},
                {"url": "http://app.example.test/api/insecure"},
            ]},
        }]}

    def test_generates_live_checks_from_discovered_scope_without_plan(self):
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]) as scopes,
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={
                "status": 204, "allow_origin": "https://hunter350.invalid",
                "allow_credentials": True, "observation": "CORS reflection signal",
            }) as probe,
            patch("hunter350.autonomous_validation._request", return_value={"status": 200, "headers": {}, "body": ""}),
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, self.scan, max_checks=2)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["checks_run"], 4)
        self.assertEqual(probe.call_count, 2)
        self.assertGreaterEqual(scopes.call_count, 2)
        self.assertEqual(result["results"][0]["check"], "PASSIVE_HTTP_SECURITY_POSTURE")
        self.assertEqual(result["results"][0]["proof_status"], "NOT_PROVEN")
        self.assertIn("reflected_input_canary", result["adapters"])

    def test_passive_head_validator_records_cache_framing_and_file_metadata_only(self):
        scan = {"observations": [{"scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/download", "query_parameter_names": [],
                "declared_methods": ["GET", "HEAD"],
            }]}}]}
        def fake_request(url, **kwargs):
            if kwargs.get("method") == "HEAD":
                return {"status": 200, "headers": {
                    "Cache-Control": "public, max-age=60",
                    "Vary": "Accept-Encoding", "Age": "12", "X-Cache": "HIT",
                    "Content-Disposition": "attachment; filename=test.txt",
                }, "body": ""}
            return {"status": 200, "headers": {}, "body": ""}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation._request", side_effect=fake_request),
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1)
        row = next(x for x in result["results"] if x["check"] == "PASSIVE_HTTP_SECURITY_POSTURE")
        self.assertIn("SHARED_CACHE_DIRECTIVE_OBSERVED", row["signals"])
        self.assertIn("FRAMING_POLICY_NOT_OBSERVED", row["signals"])
        self.assertIn("FILE_RESPONSE_METADATA_OBSERVED", row["signals"])
        self.assertEqual(row["proof_status"], "NOT_PROVEN")
        self.assertFalse(row["response_body_collected"])

    def test_policy_unclear_or_scanner_only_never_runs_active_check(self):
        for policy in ("Testing within scope is permitted.",
                       "Scanners must be configured to not send more than 5 requests per second."):
            with patch("hunter350.autonomous_validation.probe_cors") as probe:
                result = run_autonomous_live_checks(dict(self.program, policy=policy), self.scan)
            self.assertEqual(result["status"], "BLOCKED_POLICY")
            probe.assert_not_called()

    def test_literal_openapi_path_template_is_not_requested(self):
        scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/api/users/{user_id}",
                "query_parameter_names": [],
                "class_hints": ["authorization"],
                "declared_methods": ["GET"],
            }]},
        }]}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors") as probe,
            patch("hunter350.autonomous_validation._request") as request,
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1)
        template = next(x for x in result["results"] if x["check"] == "OPENAPI_PATH_TEMPLATE")
        self.assertEqual(template["status"], "SKIPPED_NO_OWNED_FIXTURE")
        probe.assert_not_called()
        request.assert_not_called()

    def test_write_only_openapi_endpoint_is_never_sent_generic_get_canaries(self):
        scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/api/transfer",
                "query_parameter_names": ["amount"],
                "declared_methods": ["POST"],
            }]},
        }]}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors") as probe,
            patch("hunter350.autonomous_validation._request") as request,
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1)
        self.assertEqual(result["status"], "NO_ELIGIBLE_ENDPOINTS")
        probe.assert_not_called()
        request.assert_not_called()

    def test_no_endpoints_means_no_scope_api_or_target_request(self):
        with (
            patch("hunter350.autonomous_validation._current_assets") as scopes,
            patch("hunter350.autonomous_validation.probe_cors") as probe,
        ):
            result = run_autonomous_live_checks(self.program, {"observations": []})
        self.assertEqual(result["status"], "NO_ELIGIBLE_ENDPOINTS")
        scopes.assert_not_called()
        probe.assert_not_called()

    def test_rechecks_scope_before_each_request_and_blocks_removed_asset(self):
        with (
            patch("hunter350.autonomous_validation._current_assets", side_effect=[[FakeAsset()], []]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors") as probe,
        ):
            result = run_autonomous_live_checks(self.program, self.scan, max_checks=1)
        self.assertEqual(result["results"][0]["status"], "BLOCKED_SCOPE_RECHECK")
        probe.assert_not_called()

    def test_asset_scanner_limit_blocks_active_testing(self):
        asset = FakeAsset()
        asset.instruction = "Scanners must be configured to not send more than 5 requests per second."
        with patch("hunter350.autonomous_validation.fetch_structured_scopes", return_value=[{
            "attributes": {"asset_type": "URL", "asset_identifier": "https://app.example.test",
                          "eligible_for_submission": True, "eligible_for_bounty": True,
                          "instruction": asset.instruction, "reference": "asset-1"}
        }]):
            from hunter350.autonomous_validation import _current_assets
            self.assertEqual(_current_assets(self.program), [])

    def test_asset_specific_callback_constraint_inherits_program_permission(self):
        raw = {"attributes": {
            "asset_type": "URL", "asset_identifier": "https://app.example.test",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "Use only researcher-owned callback domains for blind testing.",
            "reference": "asset-1",
        }}
        with patch("hunter350.autonomous_validation.fetch_structured_scopes", return_value=[raw]):
            from hunter350.autonomous_validation import _current_assets
            assets = _current_assets(self.program)
        self.assertEqual(len(assets), 1)

    def test_manual_only_asset_instruction_blocks_active_validation(self):
        raw = {"attributes": {
            "asset_type": "URL", "asset_identifier": "https://app.example.test",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "Manual testing only.",
            "reference": "asset-1",
        }}
        with patch("hunter350.autonomous_validation.fetch_structured_scopes", return_value=[raw]):
            from hunter350.autonomous_validation import _current_assets
            assets = _current_assets(self.program)
        self.assertEqual(assets, [])

    def test_reflection_and_redirect_checks_are_inert_and_never_claim_proof(self):
        scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/api/search",
                "query_parameter_names": ["q", "next"],
            }]},
        }]}
        def fake_request(url, **kwargs):
            if kwargs.get("method") == "HEAD":
                return {"status": 200, "headers": {}, "body": ""}
            from urllib.parse import urlsplit, parse_qs
            query = parse_qs(urlsplit(url).query)
            value = next(iter(query.values()))[0]
            headers = {"Location": value} if value == "https://hunter350.invalid/" else {}
            return {"status": 302 if headers else 200, "headers": headers,
                    "body": value, "body_bytes": len(value), "body_truncated": False}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation._request", side_effect=fake_request),
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1)
        checks = {item["check"]: item for item in result["results"]}
        self.assertTrue(checks["REFLECTED_INPUT_CANARY"]["marker_reflected"])
        self.assertEqual(checks["REFLECTED_INPUT_CANARY"]["proof_status"], "NOT_PROVEN")
        self.assertTrue(checks["OPEN_REDIRECT_CANARY"]["external_location"])
        self.assertFalse(checks["OPEN_REDIRECT_CANARY"]["redirects_followed"])

    def test_injection_adapter_uses_single_quote_canary_without_extraction(self):
        scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/api/search",
                "query_parameter_names": ["q"],
            }]},
        }]}
        seen = []
        def fake_request(url, **kwargs):
            if kwargs.get("method") == "HEAD":
                return {"status": 200, "headers": {}, "body": ""}
            from urllib.parse import urlsplit, parse_qs
            seen.append(parse_qs(urlsplit(url).query)["q"][0])
            return {"status": 400, "headers": {}, "body": "invalid request"}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation._request", side_effect=fake_request),
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1)
        self.assertGreaterEqual(len(seen), 2)
        self.assertTrue(any(value.endswith("'") for value in seen))
        check = next(x for x in result["results"] if x["check"] == "SQL_SYNTAX_ERROR_CANARY")
        self.assertEqual(check["proof_status"], "NOT_PROVEN")
        self.assertFalse(check["data_extracted"])

    def test_template_expression_canary_is_inert_and_never_claims_proof(self):
        scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/search", "query_parameter_names": ["q"],
            }]},
        }]}
        seen = []
        def fake_request(url, **kwargs):
            if kwargs.get("method") == "HEAD":
                return {"status": 200, "headers": {}, "body": ""}
            from urllib.parse import urlsplit, parse_qs
            seen.append(parse_qs(urlsplit(url).query)["q"][0])
            return {"status": 200, "headers": {}, "body": "result 512647"}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation._request", side_effect=fake_request),
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1)
        self.assertIn("{{713*719}}", seen)
        check = next(x for x in result["results"] if x["check"] == "TEMPLATE_EXPRESSION_CANARY")
        self.assertTrue(check["arithmetic_result_observed"])
        self.assertEqual(check["proof_status"], "NOT_PROVEN")

    def test_graphql_adapter_sends_only_read_only_typename_query(self):
        scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/graphql", "query_parameter_names": [], "declared_methods": ["POST"],
            }]},
        }]}
        def fake_request(url, **kwargs):
            if kwargs.get("method") == "HEAD":
                return {"status": 200, "headers": {}, "body": ""}
            self.assertEqual(kwargs["method"], "POST")
            self.assertIn("__typename", kwargs["body"].decode())
            self.assertNotIn("mutation", kwargs["body"].decode().lower())
            return {"status": 200, "headers": {}, "body": '{"data":{"__typename":"Query"}}'}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation._request", side_effect=fake_request),
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1)
        gql = next(x for x in result["results"] if x["check"] == "GRAPHQL_TYPENAME_READ_ONLY")
        self.assertTrue(gql["typename_returned"])
        self.assertFalse(gql["mutation_sent"])
        self.assertFalse(gql["introspection_sent"])
        self.assertEqual(gql["proof_status"], "NOT_PROVEN")

    def test_synthetic_resource_matches_observed_openapi_path_template(self):
        self.assertTrue(_matches_inventory_endpoint(
            "https://app.example.test/api/users/test-id",
            "https://app.example.test/api/users/{user_id}",
        ))
        self.assertFalse(_matches_inventory_endpoint(
            "https://outside.example/api/users/test-id",
            "https://app.example.test/api/users/{user_id}",
        ))
        self.assertFalse(_matches_inventory_endpoint(
            "https://app.example.test/api/admin/test-id",
            "https://app.example.test/api/users/{user_id}",
        ))

    def test_owned_auth_fixture_is_generated_from_global_env_not_per_target_plan(self):
        endpoint = {"url": "https://app.example.test/api/users/{user_id}", "scope_reference": "asset-1"}
        env = {
            "H350_SYNTHETIC_RESOURCE_ID": "test-id",
            "H350_SYNTHETIC_MARKER": "synthetic-marker-123",
            "H350_AUTH_TARGET_TEMPLATE": "https://app.example.test/api/users/{{resource_id_b}}",
            "H350_ACCOUNT_A_TOKEN": "account-a-token",
            "H350_ACCOUNT_B_TOKEN": "account-b-token",
        }
        with patch.dict(os.environ, env, clear=False), \
             patch("hunter350.validation.run_validation_plan_data") as run:
            result = _run_owned_auth_fixture(self.program, endpoint)
        self.assertEqual(result["status"], "CROSS_ACCOUNT_FIXTURE_PROCESSED")
        plan = run.call_args.args[0]
        self.assertEqual(plan["program_handle"], "demo")
        self.assertTrue(plan["accounts_are_distinct_researcher_owned"])

    def test_ssrf_and_confirmed_open_redirect_are_dispatched_as_a_chain(self):
        scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [
                {"url": "https://app.example.test/api/fetch", "query_parameter_names": ["url"]},
                {"url": "https://app.example.test/go", "query_parameter_names": ["next"]},
            ]},
        }]}
        def fake_request(url, **kwargs):
            if kwargs.get("method") == "HEAD":
                return {"status": 200, "headers": {}, "body": ""}
            from urllib.parse import urlsplit, parse_qs
            values = parse_qs(urlsplit(url).query)
            value = next(iter(values.values()))[0]
            headers = {"Location": value} if value == "https://hunter350.invalid/" else {}
            return {"status": 302 if headers else 200, "headers": headers, "body": value}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation._request", side_effect=fake_request),
            patch("hunter350.autonomous_validation._run_owned_ssrf_fixture",
                  return_value={"status": "SSRF_FIXTURE_PROCESSED", "proof_status": "EVIDENCE_PIPELINE_DECIDES"}) as ssrf,
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=2)
        ssrf.assert_called_once()
        redirector = ssrf.call_args.args[2]
        self.assertEqual(redirector["url"], "https://app.example.test/go")
        self.assertEqual(redirector["parameter"], "next")
        self.assertTrue(any(x["check"] == "OWNED_SSRF_OPEN_REDIRECT_CHAIN" for x in result["results"]))

    def test_owned_ssrf_fixture_generates_target_from_discovered_param(self):
        endpoint = {"url": "https://app.example.test/api/fetch", "scope_reference": "asset-1",
                    "query_parameter_names": ["url"]}
        env = {
            "H350_SSRF_CALLBACK_URL_TEMPLATE": "https://owned.example/callback/{{token}}",
            "H350_SSRF_VERIFIER_URL_TEMPLATE": "https://owned.example/events/{{token}}",
        }
        import json
        captured = {}
        def read_plan(path):
            with open(path, encoding="utf-8") as handle:
                captured.update(json.load(handle))
        with patch.dict(os.environ, env, clear=False), \
             patch("hunter350.ssrf_validation.run_ssrf_plan", side_effect=read_plan):
            result = _run_owned_ssrf_fixture(self.program, endpoint)
        self.assertEqual(result["status"], "SSRF_FIXTURE_PROCESSED")
        self.assertIn("url={{callback_url}}", captured["target_url"])
        self.assertTrue(captured["researcher_owns_callback_endpoint"])

if __name__ == "__main__":
    unittest.main()
