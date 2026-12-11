import json
import tempfile
import unittest
from pathlib import Path
from hunter350.correlation import record_observations, format_correlation_summary


class CorrelationTests(unittest.TestCase):
    def test_deduplicates_across_runs_and_strips_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "state.json")
            scan = {"program": {"handle": "sample"}, "observations": [{
                "url": "https://app.example.test/page?token=secret",
                "scope_reference": "scope-1",
                "observations": [{"type": "cors_posture", "detail": "CORS reflection"}],
            }]}
            first = record_observations(scan, path)
            second = record_observations(scan, path)
            self.assertEqual(first["new_count"], 1)
            self.assertEqual(second["recurring_count"], 1)
            saved = json.loads(Path(path).read_text())
            item = next(iter(saved["observations"].values()))
            self.assertNotIn("secret", item["target"])
            self.assertEqual(item["seen_count"], 2)

    def test_correlations_never_claim_chain(self):
        summary = format_correlation_summary({
            "new_count": 0, "recurring_count": 0, "total_tracked": 0,
            "new_items": [], "recurring_items": [],
        })
        self.assertIn("not proof of a vulnerability", summary)
        self.assertIn("not treated as exploit chains", summary)


if __name__ == "__main__":
    unittest.main()
