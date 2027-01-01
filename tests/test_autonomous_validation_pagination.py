"""Regression tests for resumable live endpoint validation."""
import os
import unittest
from unittest.mock import patch

from hunter350.autonomous_validation import _safe_endpoints, run_autonomous_live_checks
from hunter350.scope import ScopedAsset


class LiveValidationPaginationTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "sample-program",
            "policy": "allowed",
            "research_eligible": True,
        }
        self.asset = ScopedAsset(
            identifier="https://example.com",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="critical",
            scope_reference="scope-a",
            program_handle="sample-program",
        )
        self.scan = {
            "observations": [{
                "url": "https://example.com/",
                "scope_reference": "scope-a",
                "surface_manifest": {
                    "inventory_truncated": False,
                    "endpoints": [
                        {"url": f"https://example.com/api/resource-{i}",
                         "declared_methods": ["GET"],
                         "query_parameter_names": [], "class_hints": []}
                        for i in range(3)
                    ],
                },
            }],
        }

    def _patches(self):
        return (
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request",
                  return_value={"status": 200, "headers": {}, "body": "",
                                "has_set_cookie": False}),
            patch("hunter350.autonomous_validation._current_assets",
                  return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request",
                  return_value={"status": 200, "headers": {}, "body": "",
                                "has_set_cookie": False}),
            patch("hunter350.autonomous_validation.probe_cors",
                  return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        )

    def test_inert_expression_expected_result_uses_bounded_arithmetic_only(self):
        from hunter350.autonomous_validation import _expected_inert_expression_result
        self.assertEqual(_expected_inert_expression_result("{{7*7}}"), "49")
        self.assertEqual(_expected_inert_expression_result("{{6*8+1}}"), "49")
        self.assertEqual(_expected_inert_expression_result("{{8/2}}"), "4")
        self.assertEqual(_expected_inert_expression_result("{{1/0}}"), "")
        self.assertEqual(_expected_inert_expression_result("{{__import__('os')}}"), "")
    def test_query_values_are_removed_before_live_validation(self):
        rows = _safe_endpoints({
            "observations": [{
                "scope_reference": "scope-a",
                "surface_manifest": {"endpoints": [{
                    "url": "https://example.com/search?token=secret123&email=user%40example.com#fragment",
                    "query_parameter_names": [],
                    "declared_methods": ["GET"],
                }]},
            }],
        }, [self.asset], 10)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://example.com/search")
        self.assertEqual(rows[0]["query_parameter_names"], ["email", "token"])
        self.assertNotIn("secret123", repr(rows))
        self.assertNotIn("user%40example.com", repr(rows))

    def test_http_domain_observation_is_upgraded_only_with_domain_scope(self):
        domain_asset = ScopedAsset(
            identifier="example.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program",
        )
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [{
                "url": "http://example.com/read?id=1&name=sample", "declared_methods": ["GET"],
            }]},
        }]}
        rows = _safe_endpoints(scan, [domain_asset], 10)
        self.assertEqual([row["url"] for row in rows], ["https://example.com/read"])
        self.assertEqual(rows[0]["query_parameter_names"], ["id", "name"])

    def test_http_only_url_scope_is_not_upgraded(self):
        http_asset = ScopedAsset(
            identifier="http://example.com/", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program",
        )
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [{
                "url": "http://example.com/read", "declared_methods": ["GET"],
            }]},
        }]}
        self.assertEqual(_safe_endpoints(scan, [http_asset], 10), [])

    def test_safe_endpoint_inventory_is_deterministically_sorted(self):
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [
                {"url": "https://example.com/z", "declared_methods": ["GET"]},
                {"url": "https://example.com/a", "declared_methods": ["GET"]},
            ]},
        }]}
        rows = _safe_endpoints(scan, [self.asset], 10)
        self.assertEqual([row["url"] for row in rows], ["https://example.com/a", "https://example.com/z"])

    def test_safe_endpoint_inventory_rejects_userinfo_and_invalid_ports(self):
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [
                {"url": "https://user@example.com/api", "declared_methods": ["GET"]},
                {"url": "https://example.com:99999/api", "declared_methods": ["GET"]},
            ]},
        }]}
        self.assertEqual(_safe_endpoints(scan, [self.asset], 10), [])

    def test_malformed_inventory_is_not_reported_as_complete_empty(self):
        result = run_autonomous_live_checks(
            self.program, {"status": "COMPLETED", "observations": [{"surface_manifest": "bad"}]},
            max_checks=1, delay=0,
        )
        self.assertFalse(result["coverage_complete"])
        self.assertFalse(result["cycle_complete"])
        self.assertTrue(result["inventory_truncated"])
    def test_unknown_or_missing_methods_are_not_assumed_to_be_get(self):
        for methods in (None, [], ["TRACE"], ["POST"]):
            with self.subTest(methods=methods):
                endpoint = {
                    "url": "https://example.com/api/unknown",
                    "query_parameter_names": [],
                    "class_hints": [],
                }
                if methods is not None:
                    endpoint["declared_methods"] = methods
                rows = _safe_endpoints({
                    "observations": [{
                        "scope_reference": "scope-a",
                        "surface_manifest": {"endpoints": [endpoint]},
                    }],
                }, [self.asset], 10)
                self.assertEqual(rows, [])

    def test_post_only_graphql_endpoint_is_admitted_and_typename_checked(self):
        # A POST-only /graphql route declared by a JS call site must enter the
        # safe inventory for the read-only __typename check; previously it
        # vanished from both the safe set and the skip diagnostics while
        # coverage still reported completion.
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [
                {"url": "https://example.com/api/status", "declared_methods": ["GET"],
                 "query_parameter_names": [], "class_hints": []},
                {"url": "https://example.com/graphql", "declared_methods": ["POST"],
                 "query_parameter_names": [], "class_hints": [], "source": "javascript"},
            ]},
        }]}
        rows = _safe_endpoints(scan, [self.asset], 10)
        self.assertEqual([row["url"] for row in rows],
                         ["https://example.com/api/status", "https://example.com/graphql"])

        def fake_request(url, method="GET", **kwargs):
            body = '{"data": {"__typename": "Query"}}' if method == "POST" else ""
            return {"status": 200, "headers": {}, "body": body, "has_set_cookie": False}

        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request", side_effect=fake_request),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        graphql_rows = [row for row in result["results"]
                        if row.get("check") == "GRAPHQL_TYPENAME_READ_ONLY"]
        self.assertEqual(len(graphql_rows), 1)
        self.assertTrue(graphql_rows[0]["typename_returned"])
        self.assertEqual(graphql_rows[0]["status"], "READ_ONLY_QUERY_RESPONDED")
        self.assertTrue(result["coverage_complete"])
        self.assertIn("graphql_read_only", result["adapters"])

    def test_methodless_js_endpoints_get_skip_disposition_and_block_coverage(self):
        # Routes whose HTTP method cannot be established (beyond the bounded
        # OPTIONS discovery budget, or advertising no safe method) must each
        # carry an explicit skip row and block coverage completion, instead of
        # vanishing silently or tainting the whole inventory as malformed.
        endpoints = [{"url": "https://example.com/api/status", "declared_methods": ["GET"],
                      "query_parameter_names": [], "class_hints": []}]
        endpoints += [{"url": f"https://example.com/api/js-route-{i}", "declared_methods": [],
                       "query_parameter_names": [], "class_hints": [], "source": "javascript"}
                      for i in range(13)]
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": endpoints},
        }]}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request",
                  return_value={"status": 200, "headers": {}, "body": "", "has_set_cookie": False}),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        unknown = [row for row in result["results"] if row.get("status") == "SKIPPED_METHOD_UNKNOWN"]
        self.assertEqual(len(unknown), 13)
        self.assertEqual(result["skipped_method_endpoints"], 13)
        self.assertEqual(result["method_unknown_endpoint_count"], 13)
        self.assertFalse(result["coverage_complete"])
        self.assertFalse(result["inventory_truncated"])

    def test_adapters_report_only_checks_actually_executed(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, self.scan, max_checks=2, delay=0,
            )
        # The sample GET endpoints have no query parameters, GraphQL path, or
        # auth hints, so only the CORS preflight and the once-per-host
        # sensitive-path probe actually execute. Adapters owned by other
        # passes (SSRF chain) must never be claimed here.
        self.assertEqual(result["adapters"], ["cors_preflight", "sensitive_path_exposure"])

    def test_missing_or_nonlist_methods_get_explicit_unknown_skip_disposition(self):
        # declared_methods absent/None/non-list is also "method unknown": the
        # endpoint must carry an explicit SKIPPED_METHOD_UNKNOWN row (and stay
        # coverage-blocking via the malformed-inventory path) rather than
        # vanishing from the accounting entirely.
        base = {"url": "https://example.com/api/status", "declared_methods": ["GET"],
                "query_parameter_names": [], "class_hints": []}
        variants = {
            "missing": {"url": "https://example.com/api/mystery",
                        "query_parameter_names": [], "class_hints": []},
            "none": {"url": "https://example.com/api/mystery", "declared_methods": None,
                     "query_parameter_names": [], "class_hints": []},
            "string": {"url": "https://example.com/api/mystery", "declared_methods": "GET",
                       "query_parameter_names": [], "class_hints": []},
        }
        for name, mystery in variants.items():
            with self.subTest(variant=name):
                scan = {"observations": [{
                    "url": "https://example.com/",
                    "scope_reference": "scope-a",
                    "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                         "cycle_complete": True, "endpoints": [base, mystery]},
                }]}
                with (
                    patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
                    patch("hunter350.autonomous_validation._request",
                          return_value={"status": 200, "headers": {}, "body": "", "has_set_cookie": False}),
                    patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
                    patch("hunter350.autonomous_validation.time.sleep"),
                    patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                          side_effect=lambda *args, **kwargs: (lambda: True)),
                ):
                    result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
                rows = [row for row in result["results"]
                        if row.get("url") == "https://example.com/api/mystery"]
                self.assertTrue(any(row.get("status") == "SKIPPED_METHOD_UNKNOWN" for row in rows))
                self.assertEqual(result["skipped_method_endpoints"], 1)
                self.assertEqual(result["method_unknown_endpoint_count"], 1)
                self.assertFalse(result["coverage_complete"])
                self.assertTrue(result["inventory_truncated"])

    def test_auth_adapter_not_claimed_when_no_fixture_configured(self):
        # The owned-auth adapter must be claimed only when the fixture runner
        # actually engages; a pure environment-lookup no-op (returns None,
        # row SKIPPED_NO_OWNED_FIXTURE) must not claim it. A configured but
        # blocked fixture does engage the adapter and may claim it.
        hinted = {"url": "https://example.com/api/profile", "declared_methods": ["GET"],
                  "query_parameter_names": [], "class_hints": ["authorization"]}
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [hinted]},
        }]}
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("H350_")}
        patches = (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request",
                  return_value={"status": 200, "headers": {}, "body": "", "has_set_cookie": False}),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        )
        with patch.dict(os.environ, clean_env, clear=True), patches[0], patches[1], patches[2], patches[3], patches[4]:
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        auth_rows = [row for row in result["results"] if row.get("check") == "OWNED_SYNTHETIC_AUTHORIZATION"]
        self.assertEqual([row.get("status") for row in auth_rows], ["SKIPPED_NO_OWNED_FIXTURE"])
        self.assertNotIn("owned_synthetic_authorization", result["adapters"])

        blocked_env = dict(clean_env, H350_SYNTHETIC_RESOURCE_ID="res-1",
                           H350_SYNTHETIC_MARKER="marker-1",
                           H350_AUTH_TARGET_TEMPLATE="https://example.com/api/profile",
                           H350_ACCOUNT_A_TOKEN="tok-a", H350_ACCOUNT_B_TOKEN="tok-b")
        with patch.dict(os.environ, blocked_env, clear=True), patches[0], patches[1], patches[2], patches[3], patches[4]:
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        auth_rows = [row for row in result["results"] if row.get("check") == "OWNED_SYNTHETIC_AUTHORIZATION"]
        self.assertEqual([row.get("status") for row in auth_rows], ["BLOCKED_FIXTURE_TEMPLATE"])
        self.assertIn("owned_synthetic_authorization", result["adapters"])

    def test_sql_canary_requires_differential_against_negative_control(self):
        # A database-error signature that appears for the benign control value
        # too must NOT be attributed to the quote perturbation. Only a
        # signature present in the quote response and absent in the identical
        # no-quote control counts as ERROR_SIGNAL_ONLY.
        from urllib.parse import parse_qs, urlsplit

        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [{
                                     "url": "https://example.com/search", "declared_methods": ["GET"],
                                     "query_parameter_names": ["id"], "class_hints": []}]},
        }]}

        def make_transport(mode, quoted_calls):
            def fake(url, method="GET", body=None, **kwargs):
                if method != "GET" or urlsplit(url).path != "/search":
                    return {"status": 200, "headers": {}, "body": "", "has_set_cookie": False}
                value = (parse_qs(urlsplit(url).query).get("id") or [""])[0]
                if value.endswith("'"):
                    quoted_calls.append(url)
                if mode == "any_error":
                    return {"status": 500, "headers": {},
                            "body": "You have an error in your SQL syntax; check the manual",
                            "has_set_cookie": False}
                if value.endswith("'"):
                    return {"status": 500, "headers": {},
                            "body": "You have an error in your SQL syntax near ''",
                            "has_set_cookie": False}
                return {"status": 200, "headers": {}, "body": "results for " + value,
                        "has_set_cookie": False}

            return fake

        def run_mode(mode):
            quoted_calls = []
            with (
                patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
                patch("hunter350.autonomous_validation._request", side_effect=make_transport(mode, quoted_calls)),
                patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
                patch("hunter350.autonomous_validation.time.sleep"),
                patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                      side_effect=lambda *args, **kwargs: (lambda: True)),
            ):
                return run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)

        result = run_mode("any_error")
        rows = [row for row in result["results"] if row.get("check") == "SQL_SYNTAX_ERROR_CANARY"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "NOT_OBSERVED")
        self.assertIs(rows[0]["database_error_signal"], False)
        self.assertIs(rows[0]["control_database_error_signal"], True)
        self.assertEqual(rows[0]["control_http_status"], 500)

        result = run_mode("differential")
        rows = [row for row in result["results"] if row.get("check") == "SQL_SYNTAX_ERROR_CANARY"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "ERROR_SIGNAL_ONLY")
        self.assertIs(rows[0]["database_error_signal"], True)
        self.assertIs(rows[0]["control_database_error_signal"], False)
        self.assertEqual(rows[0]["control_http_status"], 200)
        self.assertEqual(rows[0]["http_status"], 500)

    def test_sql_canary_two_params_sibling_preservation_and_repetition(self):
        # Both observed parameters are differentially checked; sibling
        # parameter names are preserved (empty values, never replayed
        # observed values); a detected signal repeats once with a fresh
        # marker pair and must reproduce to count.
        from urllib.parse import parse_qs, urlsplit

        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [{
                                     "url": "https://example.com/search", "declared_methods": ["GET"],
                                     "query_parameter_names": ["id", "lang"], "class_hints": []}]},
        }]}
        seen_urls = []

        def fake(url, method="GET", body=None, **kwargs):
            if method == "GET" and urlsplit(url).path == "/search":
                seen_urls.append(url)
                values = [v for vals in parse_qs(urlsplit(url).query).values() for v in vals]
                if any(v.endswith("'") for v in values):
                    return {"status": 500, "headers": {},
                            "body": "You have an error in your SQL syntax near ''",
                            "has_set_cookie": False}
                return {"status": 200, "headers": {}, "body": "results", "has_set_cookie": False}
            return {"status": 200, "headers": {}, "body": "", "has_set_cookie": False}

        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request", side_effect=fake),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        rows = [row for row in result["results"] if row.get("check") == "SQL_SYNTAX_ERROR_CANARY"]
        self.assertEqual([row["parameter"] for row in rows], ["id", "lang"])
        self.assertTrue(all(row["status"] == "ERROR_SIGNAL_ONLY" for row in rows))
        self.assertTrue(all(row["database_error_signal"] is True for row in rows))
        self.assertTrue(all(row["repetitions"] == 2 for row in rows))
        sql_urls = [u for u in seen_urls if "SQL-CANARY" in u]
        # control + quote + confirmation pair, per parameter.
        self.assertEqual(len(sql_urls), 8)
        for url in sql_urls:
            parsed = parse_qs(urlsplit(url).query, keep_blank_values=True)
            self.assertEqual(set(parsed), {"id", "lang"})
            # Sibling values are preserved by name only, never replayed.
            non_probe = [v for k, vals in parsed.items() for v in vals
                         if "SQL-CANARY" not in v]
            self.assertTrue(all(v == "" for v in non_probe))

    def test_sql_canary_signal_must_reproduce_on_repetition(self):
        from urllib.parse import parse_qs, urlsplit

        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [{
                                     "url": "https://example.com/search", "declared_methods": ["GET"],
                                     "query_parameter_names": ["id"], "class_hints": []}]},
        }]}
        quote_calls = {"count": 0}

        def fake(url, method="GET", body=None, **kwargs):
            if method == "GET" and urlsplit(url).path == "/search":
                value = (parse_qs(urlsplit(url).query).get("id") or [""])[0]
                if value.endswith("'"):
                    quote_calls["count"] += 1
                    if quote_calls["count"] == 1:
                        return {"status": 500, "headers": {},
                                "body": "You have an error in your SQL syntax near ''",
                                "has_set_cookie": False}
                    return {"status": 200, "headers": {}, "body": "results",
                            "has_set_cookie": False}
                return {"status": 200, "headers": {}, "body": "results", "has_set_cookie": False}
            return {"status": 200, "headers": {}, "body": "", "has_set_cookie": False}

        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request", side_effect=fake),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        rows = [row for row in result["results"] if row.get("check") == "SQL_SYNTAX_ERROR_CANARY"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "NOT_OBSERVED")
        self.assertIs(rows[0]["database_error_signal"], False)
        self.assertEqual(rows[0]["repetitions"], 2)

    def test_canary_query_url_reconstruction(self):
        from urllib.parse import parse_qsl, urlsplit

        from hunter350.autonomous_validation import _canary_query_url

        def pairs(url):
            return parse_qsl(urlsplit(url).query, keep_blank_values=True)

        # Duplicates collapse case-sensitively, first-seen order wins, and
        # only the tested parameter carries a value.
        built = _canary_query_url("https://example.com/s", "id", "V", ["id", "id", "lang", "ID"])
        self.assertEqual(pairs(built), [("id", "V"), ("lang", ""), ("ID", "")])
        # Existing query names are unioned in; observed values never replayed.
        built = _canary_query_url("https://example.com:8443/s?lang=en&extra=1#frag", "id", "V", ["id"])
        parsed = urlsplit(built)
        self.assertEqual((parsed.scheme, parsed.hostname, parsed.port, parsed.path, parsed.fragment),
                         ("https", "example.com", 8443, "/s", ""))
        self.assertEqual(pairs(built), [("id", "V"), ("lang", ""), ("extra", "")])
        # Case-sensitive parameter names are distinct parameters.
        built = _canary_query_url("https://example.com/s?ID=9", "id", "V", [])
        self.assertEqual(pairs(built), [("ID", ""), ("id", "V")])
        # Missing inventory / tested param absent: param is still appended.
        built = _canary_query_url("https://example.com/s", "q", "V", [])
        self.assertEqual(pairs(built), [("q", "V")])
        built = _canary_query_url("https://example.com/s", "q", "V", ["lang"])
        self.assertEqual(pairs(built), [("lang", ""), ("q", "V")])
        # Empty-valued existing parameters are preserved by name.
        built = _canary_query_url("https://example.com/s?flag=&id=2", "id", "V", ["id"])
        self.assertEqual(pairs(built), [("id", "V"), ("flag", "")])
        # Values are URL-encoded (quote and space cannot break the query).
        built = _canary_query_url("https://example.com/s", "q", "a'b c", ["q"])
        self.assertEqual(pairs(built), [("q", "a'b c")])
        self.assertNotIn("'", urlsplit(built).query)

    def test_sql_canary_truncated_or_statusless_responses_never_signal(self):
        # A positive SQL signal requires ALL FOUR responses (initial control,
        # initial quote, confirmation control, confirmation quote) to be
        # conclusive: present HTTP status, body captured, not truncated. A
        # truncated control can hide a signature beyond the captured limit,
        # which would fabricate a differential.
        from urllib.parse import parse_qs, urlsplit

        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [{
                                     "url": "https://example.com/search", "declared_methods": ["GET"],
                                     "query_parameter_names": ["id"], "class_hints": []}]},
        }]}
        signature = "You have an error in your SQL syntax near ''"

        def run_mode(mode):
            calls = {"search": 0}

            def fake(url, method="GET", body=None, **kwargs):
                if method != "GET" or urlsplit(url).path != "/search":
                    return {"status": 200, "headers": {}, "body": "", "has_set_cookie": False}
                value = (parse_qs(urlsplit(url).query).get("id") or [""])[0]
                if "SQL-CANARY" not in value:
                    return {"status": 200, "headers": {}, "body": "other check",
                            "has_set_cookie": False}
                calls["search"] += 1
                sequence = calls["search"]
                quoted = value.endswith("'")
                truncated_at = {"control_truncated": 1, "quote_truncated": 2,
                                "confirm_control_truncated": 3, "confirm_quote_truncated": 4,
                                "control_truncated_nosig": 1, "quote_truncated_nosig": 2,
                                "confirm_control_truncated_nosig": 3}
                statusless_at = {"quote_missing_status": 2, "confirm_quote_missing_status": 4,
                                 "quote_missing_status_nosig": 2,
                                 "confirm_quote_missing_status_nosig": 4}
                # Modes ending in _nosig omit the signature at the targeted
                # response: incompleteness must be inconclusive even when no
                # signature appears in the captured portion.
                omit_signature = mode.endswith("_nosig") and (
                    truncated_at.get(mode) == sequence or statusless_at.get(mode) == sequence)
                show_signature = quoted and not omit_signature and mode != "clean_negative"
                resp = {"status": 500 if show_signature else 200,
                        "headers": {}, "has_set_cookie": False}
                # Clean differential by default: quote -> signature, control -> clean.
                resp["body"] = signature if show_signature else "results for " + value
                resp["body_truncated"] = False
                if truncated_at.get(mode) == sequence:
                    resp["body_truncated"] = True
                if statusless_at.get(mode) == sequence:
                    resp["status"] = None
                return resp

            with (
                patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
                patch("hunter350.autonomous_validation._request", side_effect=fake),
                patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
                patch("hunter350.autonomous_validation.time.sleep"),
                patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                      side_effect=lambda *args, **kwargs: (lambda: True)),
            ):
                result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
            rows = [row for row in result["results"] if row.get("check") == "SQL_SYNTAX_ERROR_CANARY"]
            self.assertEqual(len(rows), 1, mode)
            return rows[0], calls["search"], result["coverage_complete"]

        for mode, expected_status, expected_repetitions in (
            ("control_truncated", "INCONCLUSIVE_TRUNCATED", 1),
            ("quote_truncated", "INCONCLUSIVE_TRUNCATED", 1),
            ("confirm_control_truncated", "INCONCLUSIVE_TRUNCATED", 2),
            ("confirm_quote_truncated", "INCONCLUSIVE_TRUNCATED", 2),
            ("quote_missing_status", "INCONCLUSIVE_RESPONSE", 1),
            ("confirm_quote_missing_status", "INCONCLUSIVE_RESPONSE", 2),
            # No signature captured, but attribution is still incomplete:
            # inconclusive, never a completed negative test.
            ("control_truncated_nosig", "INCONCLUSIVE_TRUNCATED", 1),
            ("quote_truncated_nosig", "INCONCLUSIVE_TRUNCATED", 1),
            ("confirm_control_truncated_nosig", "INCONCLUSIVE_TRUNCATED", 2),
            ("quote_missing_status_nosig", "INCONCLUSIVE_RESPONSE", 1),
            ("confirm_quote_missing_status_nosig", "INCONCLUSIVE_RESPONSE", 2),
        ):
            with self.subTest(mode=mode):
                row, search_calls, coverage_complete = run_mode(mode)
                self.assertIs(row["database_error_signal"], False)
                self.assertEqual(row["status"], expected_status)
                self.assertNotEqual(row["status"], "ERROR_SIGNAL_ONLY")
                self.assertNotEqual(row["status"], "NOT_OBSERVED")
                self.assertEqual(row["repetitions"], expected_repetitions)
                self.assertIs(row["response_truncated"], expected_status == "INCONCLUSIVE_TRUNCATED")
                # Coverage must agree: an inconclusive differential is incomplete.
                self.assertIs(coverage_complete, False)
                if expected_repetitions == 1:
                    # Blocked before confirmation: no budget spent on repeats.
                    self.assertEqual(search_calls, 2, mode)

        # A complete, conclusive pair with no differential remains a
        # completed negative observation (NOT_OBSERVED -> EXECUTED downstream).
        row, search_calls, _coverage = run_mode("clean_negative")
        self.assertEqual(row["status"], "NOT_OBSERVED")
        self.assertIs(row["database_error_signal"], False)
        self.assertIs(row["response_truncated"], False)
        self.assertEqual(row["repetitions"], 1)
        self.assertEqual(search_calls, 2)

        # Control-truncated row records WHICH response was truncated.
        row, _, _ = run_mode("control_truncated")
        self.assertIs(row["control_response_truncated"], True)
        self.assertIs(row["quote_response_truncated"], False)
        row, _, _ = run_mode("confirm_quote_truncated")
        self.assertIs(row["confirmation_quote_response_truncated"], True)
        self.assertIs(row["confirmation_control_response_truncated"], False)

    def test_sql_canary_control_rate_limit_stops_before_quote(self):
        from urllib.parse import parse_qs, urlsplit

        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [{
                                     "url": "https://example.com/search", "declared_methods": ["GET"],
                                     "query_parameter_names": ["id"], "class_hints": []}]},
        }]}
        quoted_calls = []

        def fake(url, method="GET", body=None, **kwargs):
            if method == "GET" and urlsplit(url).path == "/search":
                value = (parse_qs(urlsplit(url).query).get("id") or [""])[0]
                if value.endswith("'"):
                    quoted_calls.append(url)
                    return {"status": 500, "headers": {}, "body": "SQL syntax", "has_set_cookie": False}
                if "SQL-CANARY" in value:
                    return {"status": 429, "headers": {"Retry-After": "30"}, "body": "",
                            "has_set_cookie": False}
                return {"status": 200, "headers": {}, "body": "results", "has_set_cookie": False}
            return {"status": 200, "headers": {}, "body": "", "has_set_cookie": False}

        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request", side_effect=fake),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        self.assertTrue(result["rate_limited"])
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(quoted_calls, [])
        self.assertTrue(any(row.get("status") == "RATE_LIMITED_STOP" for row in result["results"]))

    def test_reflection_contexts_classify_html_locations(self):
        from hunter350.autonomous_validation import _reflection_contexts

        marker = "H350MARKER123"
        cases = {
            f"<p>{marker}</p>": ["html_text"],
            f"<script>var q='{marker}';</script>": ["script_block"],
            f'<a href="https://x.test/?q={marker}">x</a>': ["attribute_double_quoted"],
            f"<input value='{marker}'>": ["attribute_single_quoted"],
            f"<div id={marker}>x</div>": ["attribute_unquoted"],
            f"<!-- {marker} -->": ["html_comment"],
            f"<p>{marker}</p><script>{marker}</script>": ["html_text", "script_block"],
            "<p>nothing here</p>": [],
            f"<textarea>{marker}</textarea>": ["rcdata_text"],
            f"<title>{marker}</title>": ["rcdata_text"],
            f"<style>.x{{content:'{marker}'}}</style>": ["style_block"],
            f"<script>var q='{marker}';": ["script_block"],
            f'<a title="a > b" href="/?q={marker}">x</a>': ["attribute_double_quoted"],
            f'<div onclick="f(\'{marker}\')">x</div>': ["event_handler_attribute"],
            f'<script src="https://x.test/{marker}.js"></script>': ["attribute_double_quoted"],
            f"<SCRIPT>var q='{marker}';</SCRIPT>": ["script_block"],
        }
        for body, expected in cases.items():
            with self.subTest(body=body[:48]):
                self.assertEqual(_reflection_contexts(body, marker), expected)

    def test_reflected_canary_records_script_context(self):
        def fake(url, method="GET", body=None, **kwargs):
            if method == "GET" and "example.com/search" in url:
                from urllib.parse import parse_qs, urlsplit

                value = (parse_qs(urlsplit(url).query).get("id") or [""])[0]
                return {"status": 200, "headers": {},
                        "body": f"<html><script>var q = '{value}';</script></html>",
                        "has_set_cookie": False}
            return {"status": 200, "headers": {}, "body": "", "has_set_cookie": False}

        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                                 "cycle_complete": True, "endpoints": [{
                                     "url": "https://example.com/search", "declared_methods": ["GET"],
                                     "query_parameter_names": ["id"], "class_hints": []}]},
        }]}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request", side_effect=fake),
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(self.program, scan, max_checks=10, delay=0)
        rows = [row for row in result["results"] if row.get("check") == "REFLECTED_INPUT_CANARY"]
        self.assertTrue(rows)
        self.assertTrue(all(row["marker_reflected"] for row in rows))
        self.assertTrue(all(row["reflection_contexts"] == ["script_block"] for row in rows))
        self.assertTrue(all(row["proof_status"] == "NOT_PROVEN" for row in rows))

    def test_methodless_javascript_route_uses_only_options_advertised_safe_methods(self):
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/api/discovered-route",
                "source": "javascript",
                "query_parameter_names": ["q"],
                "class_hints": ["search"],
            }]},
        }]}
        response = {
            "status": 204, "headers": {"Allow": "GET, HEAD, OPTIONS"},
            "body": "", "has_set_cookie": False,
        }
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request", return_value=response) as request,
            patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}),
            patch("hunter350.autonomous_validation.time.sleep"),
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(
                self.program, scan, max_checks=1, delay=0,
            )
        self.assertEqual(request.call_args_list[0].kwargs.get("method"), "OPTIONS")
        self.assertTrue(any(
            row.get("status") == "SAFE_METHODS_CONFIRMED"
            and row.get("methods") == ["GET", "HEAD", "OPTIONS"]
            for row in result["results"]
        ))
        self.assertGreaterEqual(result["checks_run"], 1)

    def test_methodless_javascript_route_is_not_guessed_when_allow_header_missing(self):
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/api/unknown-route",
                "source": "javascript",
                "query_parameter_names": [],
                "class_hints": [],
            }]},
        }]}
        response = {"status": 403, "headers": {}, "body": "",
                    "has_set_cookie": False}
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[self.asset]),
            patch("hunter350.autonomous_validation._request", return_value=response) as request,
            patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                  side_effect=lambda *args, **kwargs: (lambda: True)),
        ):
            result = run_autonomous_live_checks(
                self.program, scan, max_checks=1, delay=0,
            )
        request.assert_called_once()
        self.assertEqual(request.call_args.kwargs.get("method"), "OPTIONS")
        self.assertEqual(result["status"], "NO_SAFE_METHOD_ENDPOINTS")
        self.assertTrue(any(
            row.get("status") == "ACCESS_DENIED"
            and row.get("http_status") == 403
            for row in result["results"]
        ))

    def test_stale_scope_reference_rebinds_only_to_current_eligible_asset(self):
        rows = _safe_endpoints({
            "observations": [{
                "scope_reference": "old-scope-reference",
                "surface_manifest": {"endpoints": [{
                    "url": "https://example.com/api/health",
                    "query_parameter_names": [],
                    "declared_methods": ["GET"],
                }]},
            }],
        }, [self.asset], 10)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["scope_reference"], "scope-a")
        self.assertIs(rows[0]["asset"], self.asset)

    def test_current_assets_includes_submission_eligible_non_bounty_vdp_assets(self):
        from hunter350.autonomous_validation import _current_assets
        raw = {
            "id": "vdp-scope",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "vdp.example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "",
                "max_severity": "high",
                "reference": "vdp-scope-ref",
            },
        }
        with patch("hunter350.autonomous_validation.fetch_structured_scopes", return_value=[raw]):
            assets = _current_assets({
                "handle": "sample-program",
                "policy": "automated testing is permitted",
                "research_eligible": True,
            })
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].scope_reference, "vdp-scope-ref")
        self.assertFalse(assets[0].eligible_for_bounty)

    def test_scanner_only_policy_runs_only_scanner_permitted_checks(self):
        patches = list(self._patches())
        patches[6] = patch(
            "hunter350.autonomous_validation.ScopeAuthorizationGuard",
            side_effect=lambda *args, **kwargs: (
                lambda: kwargs.get("required_permission") == "AUTOMATED_SCANNING_ALLOWED"
            ),
        )
        program = dict(self.program, policy="automated scanning only")
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(program, self.scan, max_checks=1, delay=0)
        checks = {row.get("check") for row in result["results"]}
        self.assertIn("PASSIVE_HTTP_SECURITY_POSTURE", checks)
        self.assertIn("CORS_PREFLIGHT", checks)
        self.assertNotIn("HOST_HEADER_ORIGIN_CANARY", checks)
        self.assertNotIn("REFLECTED_INPUT_CANARY", checks)
        self.assertEqual(result["checks_run"], 2)
        self.assertEqual(result["processed_endpoints"], 1)

    def test_scanner_policy_recheck_failure_does_not_advance_coverage_cursor(self):
        patches = list(self._patches())
        patches[6] = patch(
            "hunter350.autonomous_validation.ScopeAuthorizationGuard",
            side_effect=lambda *args, **kwargs: (lambda: False),
        )
        program = dict(self.program, policy="automated scanning only")
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(program, self.scan, max_checks=1, delay=0)
        self.assertEqual(result["checks_run"], 0)
        self.assertEqual(result["processed_endpoints"], 0)
        self.assertEqual(result["next_offset"], 0)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["results"][0]["status"], "BLOCKED_SCANNER_POLICY_OR_SCOPE")

    def test_endpoint_cursor_resumes_until_all_endpoints_are_checked(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            first = run_autonomous_live_checks(
                self.program, self.scan, max_checks=2, delay=0,
            )
            second = run_autonomous_live_checks(
                self.program, self.scan, max_checks=2, delay=0,
                start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
        self.assertFalse(first["coverage_complete"])
        self.assertEqual(first["processed_endpoints"], 2)
        self.assertEqual(first["next_offset"], 2)
        self.assertTrue(second["coverage_complete"])
        self.assertEqual(second["processed_endpoints"], 1)
        self.assertEqual(second["candidate_endpoints"], 3)

    def test_host_header_origin_reflection_is_detected_without_following_redirects(self):
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/auth/reset",
                "declared_methods": ["GET"],
                "query_parameter_names": [], "class_hints": ["authentication"],
            }]},
        }]}
        responses = [
            {"status": 200, "headers": {}, "body": "", "has_set_cookie": False},
            {"status": 302, "headers": {
                "Location": "https://hunter350.invalid/reset"
            }, "body": "", "has_set_cookie": False},
            # Sensitive-path probes (once per host) see inert 404s.
            {"status": 404, "headers": {}, "body": "", "has_set_cookie": False},
            {"status": 404, "headers": {}, "body": "", "has_set_cookie": False},
            {"status": 404, "headers": {}, "body": "", "has_set_cookie": False},
        ]
        patches = list(self._patches())
        patches[3] = patch("hunter350.autonomous_validation._request", side_effect=responses)
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, scan, max_checks=1, delay=0,
            )
        row = next(item for item in result["results"]
                   if item.get("check") == "HOST_HEADER_ORIGIN_CANARY")
        self.assertEqual(row["status"], "ORIGIN_INPUT_REFLECTED_SIGNAL_ONLY")
        self.assertFalse(row["redirects_followed"])
        self.assertFalse(row["password_reset_triggered"])
        self.assertEqual(row["proof_status"], "NOT_PROVEN")

    def test_private_route_cache_suffix_is_a_non_mutating_signal(self):
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/account/profile",
                "declared_methods": ["GET"],
                "query_parameter_names": [], "class_hints": ["authorization"],
            }]},
        }]}
        responses = [
            {"status": 200, "headers": {}, "body": "", "has_set_cookie": False},
            {"status": 200, "headers": {}, "body": "", "has_set_cookie": False},
            {"status": 200, "headers": {
                "Cache-Control": "public, max-age=60", "Age": "2",
                "X-Cache": "HIT",
            }, "body": "", "has_set_cookie": False},
            # Sensitive-path probes (once per host) see inert 404s.
            {"status": 404, "headers": {}, "body": "", "has_set_cookie": False},
            {"status": 404, "headers": {}, "body": "", "has_set_cookie": False},
            {"status": 404, "headers": {}, "body": "", "has_set_cookie": False},
        ]
        patches = list(self._patches())
        patches[3] = patch("hunter350.autonomous_validation._request", side_effect=responses)
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, scan, max_checks=1, delay=0,
            )
        row = next(item for item in result["results"]
                   if item.get("check") == "CACHE_DECEPTION_SUFFIX_CANARY")
        self.assertTrue(row["cacheable_suffix_observed"])
        self.assertFalse(row["response_body_collected"])
        self.assertFalse(row["shared_cache_modified"])
        self.assertEqual(row["proof_status"], "NOT_PROVEN")

    def test_wordlist_candidate_is_actively_checked_as_non_mutating_endpoint(self):
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/admin",
                "query_parameter_names": [], "class_hints": [],
                "declared_methods": ["GET", "HEAD"],
                "wordlist_candidate": True,
                "source": "hunter350_wordlist",
            }]},
        }]}
        patches = list(self._patches())
        with patches[0], patches[1], patches[2], patches[3] as request, patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, scan, max_checks=1, delay=0,
            )
        self.assertTrue(any(
            row.get("check") == "PASSIVE_HTTP_SECURITY_POSTURE"
            for row in result["results"]
        ))
        methods = [call.kwargs.get("method", "GET") for call in request.call_args_list]
        self.assertIn("HEAD", methods)
        self.assertIn("GET", methods)
        self.assertTrue(any(row.get("check") == "WORDLIST_PATH_GET_CANARY" for row in result["results"]))
        self.assertFalse(any(method in {"POST", "PUT", "PATCH", "DELETE"} for method in methods))

    def test_active_validator_rechecks_and_allows_in_scope_non_bounty_vdp_asset(self):
        raw = {
            "id": "vdp-scope",
            "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "vdp.example.com",
                "eligible_for_submission": True, "eligible_for_bounty": False,
                "instruction": "", "max_severity": "high", "reference": "vdp-scope-ref",
            },
        }
        scan = {"observations": [{
            "url": "https://vdp.example.com/",
            "scope_reference": "vdp-scope-ref",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://vdp.example.com/admin",
                "query_parameter_names": [], "class_hints": [],
                "declared_methods": ["GET", "HEAD"],
                "wordlist_candidate": True, "source": "hunter350_wordlist",
            }]},
        }]}
        response = {"status": 200, "headers": {}, "body": "", "body_bytes": 0,
                    "body_truncated": False, "has_set_cookie": False}
        with patch("hunter350.autonomous_validation.fetch_structured_scopes", return_value=[raw]), \
             patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                   side_effect=lambda *args, **kwargs: (lambda: True)), \
             patch("hunter350.autonomous_validation._request", return_value=response) as request, \
             patch("hunter350.autonomous_validation.time.sleep"):
            result = run_autonomous_live_checks(self.program, scan, max_checks=1, delay=0)
        self.assertTrue(any(row.get("check") == "WORDLIST_PATH_GET_CANARY"
                            for row in result["results"]))
        self.assertTrue(any(call.kwargs.get("method") == "GET"
                            for call in request.call_args_list))

    def test_changed_inventory_resets_stale_cursor(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, self.scan, max_checks=1, delay=0,
                start_offset=2, cursor_digest="old-inventory",
            )
        self.assertEqual(result["start_offset"], 0)

    def test_complete_empty_surface_is_not_mistaken_for_pending_work(self):
        result = run_autonomous_live_checks(
                self.program,
                {"observations": [{
                    "url": "https://example.com/",
                    "scope_reference": "scope-a",
                    "surface_manifest": {"endpoints": [], "inventory_truncated": False},
                }]},
                max_checks=1, delay=0,
            )
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["candidate_endpoints"], 0)


    def test_empty_completed_scope_page_can_rotate_but_is_not_clean(self):
        result = run_autonomous_live_checks(
            self.program, {"status": "COMPLETED", "observations": []},
            max_checks=1, delay=0,
        )
        self.assertTrue(result["cycle_complete"])
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["candidate_endpoints"], 0)

    def test_owned_auth_fixture_never_mixes_program_tokens_with_global_config(self):
        from hunter350.autonomous_validation import _run_owned_auth_fixture
        names = {
            "resource_id": "H350_PROGRAM_SAMPLE_RESOURCE_ID",
            "marker": "H350_PROGRAM_SAMPLE_MARKER",
            "target_template": "H350_PROGRAM_SAMPLE_TARGET_TEMPLATE",
            "account_a": "H350_PROGRAM_SAMPLE_ACCOUNT_A_TOKEN",
            "account_b": "H350_PROGRAM_SAMPLE_ACCOUNT_B_TOKEN",
            "owner": "H350_PROGRAM_SAMPLE_OWNER_TOKEN",
        }
        env = {
            "H350_SYNTHETIC_RESOURCE_ID": "global-resource",
            "H350_SYNTHETIC_MARKER": "global-marker",
            "H350_AUTH_TARGET_TEMPLATE": "https://example.com/api/resources/{{resource_id_b}}",
            names["account_a"]: "program-account-a-token",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.account_access.credential_env_names", return_value=names), \
             patch("hunter350.account_access.load_program_bearer_tokens",
                   return_value=("program-account-a-token", "")):
            result = _run_owned_auth_fixture(
                self.program, {"url": "https://example.com/api/resources/123"}
            )
        self.assertEqual(result["status"], "BLOCKED_MIXED_CREDENTIAL_SCOPE")

    def test_incomplete_fixture_configuration_returns_none(self):
        # Incomplete operator fixture configuration (any of resource/marker/
        # template missing) keeps the legacy fail-closed no-op: callers record
        # SKIPPED_NO_OWNED_FIXTURE and no request is ever made.
        from hunter350.autonomous_validation import _run_owned_auth_fixture

        endpoint = {"url": "https://example.com/api/resources/123",
                    "scope_reference": "scope-a"}
        with patch.dict(os.environ, {"H350_SYNTHETIC_RESOURCE_ID": "res-only"},
                        clear=True):
            result = _run_owned_auth_fixture(self.program, endpoint)
        self.assertIsNone(result)

    def test_complete_configuration_without_identities_is_distinctly_blocked(self):
        # Complete fixture configuration but no bearer pair, no verified SSO
        # sessions, and no owner token must be distinguishable in logs from
        # incomplete configuration -- without leaking any fixture values.
        from hunter350.autonomous_validation import _run_owned_auth_fixture

        endpoint = {"url": "https://example.com/api/resources/123",
                    "scope_reference": "scope-a"}
        env = {
            "H350_SYNTHETIC_RESOURCE_ID": "secret-resource-value",
            "H350_SYNTHETIC_MARKER": "secret-marker-value",
            "H350_AUTH_TARGET_TEMPLATE":
                "https://example.com/api/resources/{{resource_id_b}}",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.account_access.sso_sessions_present",
                   return_value=False):
            result = _run_owned_auth_fixture(self.program, endpoint)
        self.assertEqual(result["status"], "BLOCKED_IDENTITIES_NOT_CONFIGURED")
        self.assertEqual(result["proof_status"], "NOT_PROVEN")
        self.assertNotIn("secret-resource-value", str(result))
        self.assertNotIn("secret-marker-value", str(result))

    def test_partial_program_config_never_falls_back_to_global_config(self):
        # Any program-scoped fixture value disables the global fallback by
        # design (anti-mixing): partial program configuration is incomplete,
        # never silently completed from globals.
        from hunter350.autonomous_validation import _run_owned_auth_fixture

        names = {
            "resource_id": "H350_PROGRAM_SAMPLE_RESOURCE_ID",
            "marker": "H350_PROGRAM_SAMPLE_MARKER",
            "target_template": "H350_PROGRAM_SAMPLE_TARGET_TEMPLATE",
            "account_a": "H350_PROGRAM_SAMPLE_ACCOUNT_A_TOKEN",
            "account_b": "H350_PROGRAM_SAMPLE_ACCOUNT_B_TOKEN",
            "owner": "H350_PROGRAM_SAMPLE_OWNER_TOKEN",
        }
        env = {
            names["resource_id"]: "program-resource-only",
            "H350_SYNTHETIC_RESOURCE_ID": "global-resource",
            "H350_SYNTHETIC_MARKER": "global-marker",
            "H350_AUTH_TARGET_TEMPLATE":
                "https://example.com/api/resources/{{resource_id_b}}",
            "H350_ACCOUNT_A_TOKEN": "global-token-a",
            "H350_ACCOUNT_B_TOKEN": "global-token-b",
        }
        endpoint = {"url": "https://example.com/api/resources/123",
                    "scope_reference": "scope-a"}
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.account_access.credential_env_names",
                   return_value=names), \
             patch("hunter350.validation.run_validation_plan_data") as execute:
            result = _run_owned_auth_fixture(self.program, endpoint)
        self.assertIsNone(result)
        execute.assert_not_called()

    def test_owner_token_with_wrong_template_placeholder_is_blocked(self):
        # An owner-only fixture whose template lacks {{resource_id}} is a
        # template defect, not a missing-identity condition.
        from hunter350.autonomous_validation import _run_owned_auth_fixture

        endpoint = {"url": "https://example.com/api/resources/123",
                    "scope_reference": "scope-a"}
        env = {
            "H350_SYNTHETIC_RESOURCE_ID": "res-1",
            "H350_SYNTHETIC_MARKER": "marker-1",
            "H350_AUTH_TARGET_TEMPLATE": "https://example.com/api/resources/fixed",
            "H350_OWNER_TOKEN": "owner-token-value",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.account_access.sso_sessions_present",
                   return_value=False):
            result = _run_owned_auth_fixture(self.program, endpoint)
        self.assertEqual(result["status"], "BLOCKED_FIXTURE_TEMPLATE")
        self.assertEqual(result["proof_status"], "NOT_PROVEN")
        self.assertNotIn("owner-token-value", str(result))

    def test_missing_owned_auth_fixture_cannot_be_counted_as_complete(self):
        scan = {
            "observations": [{
                "url": "https://example.com/",
                "scope_reference": "scope-a",
                "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                    "url": "https://example.com/api/users",
                    "declared_methods": ["GET"],
                    "query_parameter_names": [], "class_hints": ["authorization"],
                }]},
            }],
        }
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], \
             patch("hunter350.autonomous_validation._has_auth_fixture_hint", return_value=True), \
             patch("hunter350.autonomous_validation._run_owned_auth_fixture", return_value=None):
            result = run_autonomous_live_checks(
                self.program, scan, max_checks=1, delay=0,
            )
        self.assertFalse(result["coverage_complete"])
        self.assertTrue(any(
            row.get("status") == "SKIPPED_NO_OWNED_FIXTURE"
            for row in result["results"]
        ))

    def test_unsafe_method_only_inventory_is_not_reported_as_empty_clean(self):
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/api/mutate",
                "declared_methods": ["POST"],
                "query_parameter_names": [],
                "class_hints": [],
            }]},
        }]}
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, scan, max_checks=1, delay=0,
            )
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["status"], "NO_SAFE_METHOD_ENDPOINTS")
        self.assertEqual(result["deferred_endpoints"], 0)
        self.assertEqual(result["skipped_method_endpoints"], 1)
        self.assertEqual(result["results"][0]["status"], "SKIPPED_UNSAFE_METHODS")

    def test_no_undeclared_post_is_sent_for_push_token_or_graphql_hints(self):
        scan = {"observations": [{
            "url": "https://example.com/", "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [
                {"url": "https://example.com/api/device-token",
                 "declared_methods": ["GET"], "query_parameter_names": [],
                 "class_hints": ["push_token_registration"]},
                {"url": "https://example.com/graphql",
                 "declared_methods": ["GET"], "query_parameter_names": [],
                 "class_hints": ["graphql_or_api"]},
            ]},
        }]}
        patches = list(self._patches())
        with patches[0], patches[1], patches[2], patches[3] as request, patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(self.program, scan, max_checks=2, delay=0)
        self.assertTrue(any(row.get("status") == "SKIPPED_UNSAFE_STATE_CHANGE" for row in result["results"]))
        self.assertTrue(all(call.kwargs.get("method", "GET") != "POST" for call in request.call_args_list))
    def test_exact_request_budget_exhaustion_never_marks_last_endpoint_complete(self):
        scan = {"observations": [{
            "url": "https://example.com/", "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/admin/graphql",
                "declared_methods": ["GET", "POST"],
                "query_parameter_names": ["q", "url", "next"],
                "class_hints": ["xss", "sqli", "ssti", "open_redirect", "authorization"],
                "wordlist_candidate": True,
            }]},
        }]}
        patches = list(self._patches())
        with patch("hunter350.autonomous_validation.REQUESTS_PER_ENDPOINT_BUDGET", 10), \
             patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(self.program, scan, max_checks=1, delay=0)
        self.assertEqual(result["request_budget"], 10)
        self.assertEqual(result["checks_run"], 10)
        self.assertTrue(result["request_budget_exhausted"])
        self.assertFalse(result["coverage_complete"])
    def test_http_domain_endpoint_is_upgraded_for_https_only_validation(self):
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "http://example.com/read", "declared_methods": ["GET"],
            }]},
        }]}
        domain_asset = ScopedAsset(
            identifier="example.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program",
        )
        patches = list(self._patches())
        patches[0] = patch("hunter350.autonomous_validation._current_assets",
                           return_value=[domain_asset])
        patches[2] = patch("hunter350.autonomous_validation._current_assets",
                           return_value=[domain_asset])
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(self.program, scan, max_checks=1, delay=0)
        self.assertGreater(result["checks_run"], 0)
        self.assertEqual(result["safe_candidate_endpoints"], 1)
        self.assertFalse(any(
            row.get("status") == "SKIPPED_UNSUPPORTED_SCHEME"
            for row in result["results"] if isinstance(row, dict)
        ))

    def test_options_only_endpoint_remains_available_for_safe_cors_check(self):
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [{
                "url": "https://example.com/options", "declared_methods": ["OPTIONS"],
            }]},
        }]}
        patches = list(self._patches())
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(self.program, scan, max_checks=1, delay=0)
        self.assertEqual(result["checks_run"], 1)
        self.assertTrue(result["coverage_complete"])
    def test_truncated_http_response_cannot_count_as_complete(self):
        patches = list(self._patches())
        patches[3] = patch(
            "hunter350.autonomous_validation._request",
            return_value={"status": 200, "headers": {}, "body": "x" * 10,
                          "body_bytes": 10, "body_truncated": True,
                          "has_set_cookie": False},
        )
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, self.scan, max_checks=1, delay=0,
            )
        self.assertFalse(result["coverage_complete"])
        self.assertTrue(result["response_incomplete"])

    def test_http_429_stops_all_further_probes_and_preserves_retry_after(self):
        patches = list(self._patches())
        patches[3] = patch(
            "hunter350.autonomous_validation._request",
            return_value={"status": 429, "headers": {"Retry-After": "120"},
                          "body": "", "body_bytes": 0, "body_truncated": False,
                          "has_set_cookie": False},
        )
        with patches[0], patches[1], patches[2], patches[3] as request, patches[4], patches[5], patches[6]:
            result = run_autonomous_live_checks(
                self.program, self.scan, max_checks=3, delay=0,
            )
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after_seconds"], 120)
        self.assertEqual(request.call_count, 1)
        self.assertFalse(result["cycle_complete"])
        self.assertFalse(result["coverage_complete"])


if __name__ == "__main__":
    unittest.main()


class JsTemplateInventoryMatchingTests(unittest.TestCase):
    """JS-discovered ``${...}`` template segments (already persisted in
    production inventory) must match concrete fixture URLs exactly like
    canonical ``{...}`` OpenAPI templates, so the scheduled
    OWNED_SYNTHETIC_AUTHORIZATION path can execute against SPA routes."""

    def test_inventory_matcher_accepts_js_template_literal_segments(self):
        from hunter350.autonomous_validation import _matches_inventory_endpoint

        self.assertTrue(_matches_inventory_endpoint(
            "https://example.com/api/sites/abc-123",
            "https://example.com/api/sites/${siteId}"))
        self.assertTrue(_matches_inventory_endpoint(
            "https://example.com/api/sites/abc-123",
            "https://example.com/api/sites/{siteId}"))
        self.assertFalse(_matches_inventory_endpoint(
            "https://example.com/api/accounts/abc-123",
            "https://example.com/api/sites/${siteId}"))
        self.assertFalse(_matches_inventory_endpoint(
            "https://example.com/api/sites/abc-123",
            "https://example.com/api/sites/${siteId}/extra"))

    def test_owned_auth_fixture_executes_against_js_template_inventory(self):
        from hunter350.autonomous_validation import _run_owned_auth_fixture

        program = {"handle": "sample-program", "name": "sample", "url": "https://example.com"}
        endpoint = {
            "url": "https://example.com/api/sites/${siteId}",
            "scope_reference": "scope-a",
            "class_hints": ["graphql_or_api"],
        }
        env = {
            "H350_SYNTHETIC_RESOURCE_ID": "b-owned-resource-1",
            "H350_SYNTHETIC_MARKER": "marker-12345",
            "H350_AUTH_TARGET_TEMPLATE": "https://example.com/api/sites/{{resource_id_b}}",
            "H350_ACCOUNT_A_TOKEN": "global-account-a-token",
            "H350_ACCOUNT_B_TOKEN": "global-account-b-token",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.validation.run_validation_plan_data") as execute:
            result = _run_owned_auth_fixture(program, endpoint)
        self.assertEqual(result["status"], "CROSS_ACCOUNT_FIXTURE_PROCESSED")
        execute.assert_called_once()
