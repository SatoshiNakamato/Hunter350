"""Legacy validation adapters must accept submission-eligible VDP assets."""
import unittest

from hunter350.scope import ScopedAsset
from hunter350.validation import _asset_matches_submission_scope


class ValidationVDPScopeTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="high",
            scope_reference="scope-vdp",
            program_handle="sample-program",
        )

    def test_vdp_asset_is_eligible_when_submission_scope_matches(self):
        self.assertTrue(_asset_matches_submission_scope(
            self.asset, "https://example.com/app/api", "scope-vdp"
        ))

    def test_wrong_scope_or_out_of_scope_target_is_rejected(self):
        self.assertFalse(_asset_matches_submission_scope(
            self.asset, "https://example.com/app/api", "different-scope"
        ))
        self.assertFalse(_asset_matches_submission_scope(
            self.asset, "https://outside.example/api", "scope-vdp"
        ))

    def test_non_submission_eligible_asset_is_rejected_even_if_bounty_eligible(self):
        from dataclasses import replace
        asset = replace(self.asset, eligible_for_submission=False, eligible_for_bounty=True)
        self.assertFalse(_asset_matches_submission_scope(
            asset, "https://example.com/app/api", "scope-vdp"
        ))


if __name__ == "__main__":
    unittest.main()
