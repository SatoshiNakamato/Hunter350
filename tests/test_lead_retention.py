"""Lead retention: recorded leads are never pruned, expired, or lost."""
import os
import tempfile
import unittest

from hunter350.research_memory import ResearchMemory


class LeadRetentionTests(unittest.TestCase):
    def test_leads_survive_cycles_reloads_and_updates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "research.json")
            memory = ResearchMemory(path)
            for index in range(5):
                memory.record_lead({
                    "program": "sample-program",
                    "target": f"https://example.test/api/item/{index}",
                    "class": "idor",
                    "scope_reference": "scope-a",
                    "status": "OBSERVED",
                    "signal_summary": f"lead {index}",
                })
            # A later cycle updates one lead and records unrelated state; the
            # ledger must retain every lead with its provenance intact.
            memory.record_lead({
                "program": "sample-program",
                "target": "https://example.test/api/item/0?id=1",
                "class": "idor",
                "scope_reference": "scope-a",
                "status": "HYPOTHESIS_CONFIRMED",
                "proof_status": "PARTIAL",
            })
            memory.record_checkpoint("sample-program", "PROGRAM_STARTED")
            memory.record_run("CYCLE_COMPLETE")
            reloaded = ResearchMemory(path)
            leads = reloaded.open_leads("sample-program")
            self.assertEqual(len(leads), 5)
            first = next(row for row in leads
                         if row["target_url"] == "https://example.test/api/item/0")
            self.assertEqual(first["latest_status"], "HYPOTHESIS_CONFIRMED")
            self.assertEqual(first["proof_status"], "PARTIAL")
            self.assertEqual(first["class"], "idor")
            self.assertEqual(first["seen_count"], 2)
            self.assertEqual(first["investigation_status"], "RETAINED_FOR_FOLLOW_UP")

    def test_updates_never_shrink_the_lead_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "research.json")
            memory = ResearchMemory(path)
            for index in range(8):
                for _round in range(3):
                    memory.record_lead({
                        "program": "sample-program",
                        "target": f"https://example.test/api/item/{index}",
                        "class": "idor",
                        "status": "OBSERVED",
                    })
            reloaded = ResearchMemory(path)
            self.assertEqual(len(reloaded.open_leads("sample-program")), 8)
            stored = reloaded.state["leads"]
            self.assertEqual(len(stored), 8)
            for row in stored.values():
                self.assertEqual(row["seen_count"], 3)


if __name__ == "__main__":
    unittest.main()
