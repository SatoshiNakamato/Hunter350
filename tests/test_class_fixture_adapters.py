import os
import unittest
from unittest.mock import patch

from hunter350.class_fixture_adapters import (
    FIXTURE_GROUPS, _fixture_base, fixture_class_catalog, run_class_fixture_suite,
)


class ClassFixtureAdapterTests(unittest.TestCase):
    def test_nine_groups_cover_all_registered_advanced_families(self):
        catalog = fixture_class_catalog()
        self.assertEqual(len(catalog), 9)
        required = {
            "sql_injection", "nosql_injection", "command_injection", "dom_xss",
            "xxe", "path_traversal", "file_handling", "business_logic",
            "race_condition", "cache_poisoning", "cache_deception",
            "request_smuggling", "http_host_header", "jwt", "oauth",
            "websocket", "csrf", "privilege_escalation", "information_disclosure",
            "prototype_pollution", "deserialization", "clickjacking",
        }
        found = {row["class"] for group in catalog.values() for row in group}
        self.assertTrue(required.issubset(found))

    def test_remote_fixture_url_is_rejected(self):
        with patch.dict(os.environ, {"H350_CLASS_FIXTURE_URL": "https://example.com"}):
            self.assertIsNone(_fixture_base())
        with patch.dict(os.environ, {"H350_CLASS_FIXTURE_URL": "http://example.com"}):
            self.assertIsNone(_fixture_base())

    def test_loopback_fixture_is_required(self):
        with patch.dict(os.environ, {"H350_CLASS_FIXTURE_URL": "http://127.0.0.1:8765"}):
            self.assertEqual(_fixture_base(), "http://127.0.0.1:8765")

    def test_fixture_suite_skips_without_local_lab(self):
        with patch.dict(os.environ, {}, clear=True):
            result = run_class_fixture_suite()
        self.assertEqual(result["status"], "SKIPPED_NO_LOCAL_FIXTURE")
        self.assertEqual(result["reportable_findings"], 0)

    def test_self_hosted_fixture_runs_all_registered_class_contracts(self):
        from hunter350.fixture_service import start_fixture_service, stop_fixture_service
        try:
            with patch.dict(os.environ, {}, clear=True):
                os.environ["H350_CLASS_FIXTURE_URL"] = start_fixture_service()
                result = run_class_fixture_suite(program_authorized=True, scope_rechecked=True)
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(result["mode"], "synthetic_contract_self_test")
            self.assertEqual(result["classes_tested"], sum(len(v) for v in FIXTURE_GROUPS.values()))
            self.assertEqual(result["classes_contracts_passed"], result["classes_tested"])
            self.assertEqual(result["reportable_findings"], 0)
            self.assertTrue(all(row["status"] == "FIXTURE_CONTRACT_PASSED" for row in result["results"]))
        finally:
            stop_fixture_service()

    def test_fixture_suite_requires_authorization_context(self):
        with patch.dict(os.environ, {"H350_CLASS_FIXTURE_URL": "http://127.0.0.1:8765"}):
            result = run_class_fixture_suite(program_authorized=False, scope_rechecked=True)
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION_CONTEXT")


if __name__ == "__main__":
    unittest.main()
