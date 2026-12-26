"""Tests for root-scope and discovered-endpoint Nuclei inventory coverage."""
import unittest

from hunter350 import autonomous


class NucleiTargetInventoryTests(unittest.TestCase):
    def test_remote_credentials_do_not_enable_nuclei_by_default(self):
        from unittest.mock import patch

        with patch.dict("os.environ", {
            "HUNTER350_GITHUB_TOKEN": "configured",
            "HUNTER350_HEAVY_RESULT_KEY": "configured",
        }, clear=True):
            self.assertFalse(autonomous._nuclei_stage_enabled())

    def test_explicit_enable_requires_remote_credentials_or_local_binary(self):
        from unittest.mock import patch

        for value in ("1", "true", "yes", "on"):
            with self.subTest(value=value), patch.dict("os.environ", {
                "HUNTER350_NUCLEI_ENABLED": value,
            }, clear=True), patch("hunter350.autonomous.shutil.which", return_value=None):
                self.assertFalse(autonomous._nuclei_stage_enabled())

        with patch.dict("os.environ", {
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_GITHUB_TOKEN": "configured",
            "HUNTER350_HEAVY_RESULT_KEY": "configured",
        }, clear=True):
            self.assertTrue(autonomous._nuclei_stage_enabled())

    def test_explicit_disable_overrides_remote_credentials(self):
        from unittest.mock import patch

        with patch.dict("os.environ", {
            "HUNTER350_NUCLEI_ENABLED": "false",
            "HUNTER350_GITHUB_TOKEN": "configured",
            "HUNTER350_HEAVY_RESULT_KEY": "configured",
        }, clear=True):
            self.assertFalse(autonomous._nuclei_stage_enabled())

    def test_local_nuclei_requires_explicit_enable_and_binary(self):
        from unittest.mock import patch

        with patch.dict("os.environ", {"HUNTER350_NUCLEI_ENABLED": "true"}, clear=True), \
             patch("hunter350.autonomous.shutil.which", return_value="/usr/bin/nuclei"):
            self.assertTrue(autonomous._nuclei_stage_enabled())

    def test_nuclei_failure_reports_safe_stage_and_cause_type(self):
        def fail():
            raise ValueError("sensitive runtime detail must not be logged")

        with self.assertRaises(autonomous._NucleiStageError) as raised:
            autonomous._nuclei_stage("template_fingerprint", fail)
        self.assertEqual(raised.exception.stage, "template_fingerprint")
        self.assertEqual(raised.exception.cause_type, "ValueError")
        self.assertNotIn("sensitive runtime detail", str(raised.exception))

    def test_includes_scope_root_when_no_endpoints_were_discovered(self):
        scan = {"observations": [{
            "url": "https://example.com/app/",
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": []},
        }]}
        self.assertEqual(autonomous._nuclei_target_inventory(scan), [{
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
        self.assertEqual(autonomous._nuclei_target_inventory(scan), [
            {"url": "https://example.com/", "scope_reference": "scope-a"},
            {"url": "https://example.com/api/users", "scope_reference": "scope-a"},
            {"url": "https://example.com/search?q=x", "scope_reference": "scope-a"},
        ])

    def test_ignores_observations_without_scope_reference(self):
        self.assertEqual(autonomous._nuclei_target_inventory({"observations": [
            {"url": "https://example.com/"}
        ]}), [])


if __name__ == "__main__":
    unittest.main()
