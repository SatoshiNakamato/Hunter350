import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


class EngineOriginRateLimitTests(unittest.TestCase):
    def test_surface_scan_skips_only_the_backed_off_origin_and_asset(self):
        from hunter350 import engine
        assets = [
            SimpleNamespace(
                scope_reference=f"scope-{i}", identifier=f"asset-{i}",
                asset_type="URL", eligible_for_submission=True,
                eligible_for_bounty=True, instruction="", max_severity="high",
                url=f"https://asset-{i}.example/",
            )
            for i in range(3)
        ]

        with patch.object(engine, "automation_policy_status",
                          return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[0, 1, 2]), \
             patch.object(engine, "scope_asset_from_api", side_effect=lambda i, _h: assets[i]), \
             patch.object(engine, "_automation_prohibited", return_value=False), \
             patch.object(engine, "observation_targets", side_effect=lambda asset: [asset.url]), \
             patch.object(engine, "observe_url", side_effect=lambda url: {
                 "url": url, "status": 200, "rate_limited": False
             }), \
             patch.object(engine, "discover_surface", return_value={
                 "requests": 0, "endpoints": [], "surface_complete": True
             }), \
             patch("hunter350.terminal.run_terminal_recon", return_value={"commands": []}), \
             patch.object(engine.time, "sleep"):
            result = engine.scan_program(
                {"handle": "p", "policy": "allowed", "research_eligible": True},
                max_assets=10,
                origin_rate_limits={"asset-0.example": ["scope-0"]},
            )

        self.assertEqual(result["scanned"], [
            "https://asset-1.example/", "https://asset-2.example/"
        ])
        coverage = result["scope_coverage"]
        self.assertEqual(coverage["rate_limited_asset_count"], 1)
        self.assertFalse(coverage["coverage_complete"])


if __name__ == "__main__":
    unittest.main()
