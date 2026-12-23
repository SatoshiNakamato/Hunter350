"""Nuclei target preparation must honor each asset's scanner instructions."""
import unittest
from unittest.mock import patch

from hunter350.nuclei_runner import _safe_targets
from hunter350.scope import scope_asset_from_api


class NucleiAssetPolicyTests(unittest.TestCase):
    def _asset(self, instruction):
        return scope_asset_from_api({
            "id": "asset-1",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": instruction,
                "reference": "asset-1",
            },
        }, "wickr")

    def test_explicit_no_scanner_instruction_excludes_asset(self):
        asset = self._asset("No automated scanning.")
        with patch("hunter350.nuclei_runner._current_assets", return_value=[asset]):
            safe, _assets = _safe_targets(
                {"handle": "wickr"},
                [{"url": "https://example.com/", "scope_reference": "asset-1"}],
            )
        self.assertEqual(safe, [])

    def test_scanner_only_instruction_remains_eligible_for_safe_scanning(self):
        asset = self._asset("Scanner-only. Active testing prohibited.")
        with patch("hunter350.nuclei_runner._current_assets", return_value=[asset]):
            safe, _assets = _safe_targets(
                {"handle": "wickr"},
                [{"url": "https://example.com/", "scope_reference": "asset-1"}],
            )
        self.assertEqual(len(safe), 1)
        self.assertEqual(safe[0]["instruction"], "Scanner-only. Active testing prohibited.")


if __name__ == "__main__":
    unittest.main()
