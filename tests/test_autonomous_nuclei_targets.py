"""Tests for root-scope and discovered-endpoint Nuclei inventory coverage."""
import unittest

from hunter350.autonomous import _NucleiStageError, _nuclei_stage, _nuclei_target_inventory


class NucleiTargetInventoryTests(unittest.TestCase):
    def test_nuclei_failure_reports_safe_stage_and_cause_type(self):
        def fail():
            raise ValueError("sensitive runtime detail must not be logged")

        with self.assertRaises(_NucleiStageError) as raised:
            _nuclei_stage("template_fingerprint", fail)
        self.assertEqual(raised.exception.stage, "template_fingerprint")
        self.assertEqual(raised.exception.cause_type, "ValueError")
        self.assertNotIn("sensitive runtime detail", str(raised.exception))

    def test_includes_scope_root_when_no_endpoints_were_discovered(self):
        scan = {"observations": [{
            "url": "https://example.com/app/",
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": []},
        }]}
        self.assertEqual(_nuclei_target_inventory(scan), [{
            "url": "https://example.com/app/", "scope_reference": "scope-a",
        }])

    def test_combines_root_and_endpoints_without_duplicates(self):
        scan = {"observations": [{
            "url": "https://example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [
                {"url": "https://example.com/api/users"},
                {"url": "https://example.com/"},
                {"url": "https://example.com/search?q=x", "source": "browser_xhr"},
                {"url": "https://example.com/wordlist", "source": "hunter350_wordlist"},
            ]},
        }]}
        self.assertEqual(_nuclei_target_inventory(scan), [
            {"url": "https://example.com/", "scope_reference": "scope-a"},
            {"url": "https://example.com/api/users", "scope_reference": "scope-a"},
            {"url": "https://example.com/search?q=x", "scope_reference": "scope-a"},
        ])

    def test_ignores_observations_without_scope_reference(self):
        self.assertEqual(_nuclei_target_inventory({"observations": [
            {"url": "https://example.com/"}
        ]}), [])


if __name__ == "__main__":
    unittest.main()
