"""Tests for the persistent, privacy-minimal recon relationship graph."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import ai_analysis, recon_map


class ReconMapTests(unittest.TestCase):
    def test_records_provenance_edges_without_secrets_or_identifier_values(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "map.sqlite3"
            with patch("hunter350.recon_map._db_path", return_value=database):
                count = recon_map.record_browser_observations(
                    "hcaptcha", "https://app.example/dashboard?session=secret",
                    [
                        {"url": "https://app.example/api/v1/users/987654?token=secret",
                         "source": "browser_xhr"},
                        {"url": "https://static.example/assets/app.js?key=secret",
                         "source": "browser_script"},
                    ],
                )
                snapshot = recon_map.recon_map_snapshot("hcaptcha")
            self.assertEqual(count, 2)
            self.assertEqual(len(snapshot["nodes"]), 3)
            self.assertEqual(len(snapshot["edges"]), 2)
            serialized = json.dumps(snapshot)
            for value in ("secret", "987654", "dashboard?"):
                self.assertNotIn(value, serialized)

    def test_programs_are_isolated_and_limits_are_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "map.sqlite3"
            with patch("hunter350.recon_map._db_path", return_value=database):
                recon_map.record_browser_observations(
                    "hcaptcha", "https://app.example/",
                    [{"url": "https://app.example/api/v1"}],
                )
                self.assertEqual(recon_map.recon_map_snapshot("other")["nodes"], [])
                self.assertEqual(recon_map.recon_map_snapshot("hcaptcha", limit=0)["status"], "OK")

    def test_recon_map_is_included_in_live_ai_context(self):
        sample = {
            "status": "OK",
            "nodes": [{"host": "app.example", "path_template": "/api/v1/users/{id}",
                       "provenance": "browser_xhr"}],
            "edges": [{"relation": "same_host_request"}],
        }
        with patch("hunter350.recon_map.recon_map_snapshot", return_value=sample):
            section = ai_analysis._operator_tips_section([], "hcaptcha")
        self.assertIn("Persistent browser recon map", section)
        self.assertIn("browser_xhr", section)


if __name__ == "__main__":
    unittest.main()
