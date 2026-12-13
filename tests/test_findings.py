"""Legacy lead persistence must not halt research or send unproven alerts."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from hunter350.findings import report_candidate
from hunter350.scope import ScopedAsset


class FindingsPersistenceTests(unittest.TestCase):
    def test_vdp_lead_is_saved_without_bounty_gate_or_automatic_alert(self):
        asset = ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="high",
            scope_reference="scope-vdp",
            program_handle="sample-program",
        )
        original = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                result = report_candidate(
                    title="Potential access-control issue",
                    target="https://example.com/app/api",
                    description="A lead requiring independent validation.",
                    evidence="Synthetic marker observation only.",
                    scope_asset=asset,
                )
                self.assertEqual(result["proof_status"], "NOT_PROVEN")
                self.assertFalse(result["alert_sent"])
                self.assertFalse(Path("data/HALT").exists())
                rows = [json.loads(line) for line in Path("data/findings.jsonl").read_text().splitlines()]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["scope_reference"], "scope-vdp")
            finally:
                os.chdir(original)

    def test_out_of_scope_lead_is_rejected(self):
        asset = ScopedAsset(
            identifier="https://example.com/app", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=False,
            instruction="", max_severity="high", scope_reference="scope-vdp",
            program_handle="sample-program",
        )
        with self.assertRaises(ValueError):
            report_candidate(
                title="Out of scope", target="https://outside.example/",
                description="x", evidence="y", scope_asset=asset,
            )


if __name__ == "__main__":
    unittest.main()
