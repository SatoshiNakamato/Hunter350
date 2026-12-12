import tempfile
import unittest
from pathlib import Path

from hunter350.research_memory import ResearchMemory


class OriginAssetRateLimitTests(unittest.TestCase):
    def test_backoff_isolated_by_program_phase_origin_and_asset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_origin_rate_limit(
                "program-a", "live_validation", "https://api.example.com",
                "scope-a", 120, "HTTP_429",
            )
            restarted = ResearchMemory(path)
            self.assertTrue(restarted.origin_rate_limited(
                "program-a", "live_validation", "api.example.com", "scope-a"
            ))
            self.assertFalse(restarted.origin_rate_limited(
                "program-a", "live_validation", "api.example.com", "scope-b"
            ))
            self.assertFalse(restarted.origin_rate_limited(
                "program-a", "browser_recon", "api.example.com", "scope-a"
            ))
            self.assertFalse(restarted.origin_rate_limited(
                "program-a", "live_validation", "other.example.com", "scope-a"
            ))
            self.assertFalse(restarted.origin_rate_limited(
                "program-b", "live_validation", "api.example.com", "scope-a"
            ))

    def test_host_wide_backoff_applies_to_all_assets_on_that_origin(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.set_origin_rate_limit(
                "program-a", "live_validation", "api.example.com", "*", 90, "HTTP_429"
            )
            self.assertTrue(memory.origin_rate_limited(
                "program-a", "live_validation", "api.example.com", "scope-x"
            ))

    def test_invalid_or_non_https_origin_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            with self.assertRaises(Exception):
                memory.set_origin_rate_limit(
                    "program-a", "live_validation", "http://api.example.com",
                    "scope-a", 60,
                )


if __name__ == "__main__":
    unittest.main()
