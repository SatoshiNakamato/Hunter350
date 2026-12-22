"""Self-evolution: scope watching, coverage heat-map, evidence-to-tip learning."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.research_memory import ResearchMemory
from hunter350.research_tips import load_research_tips
from hunter350.self_evolution import (
    coverage_heatmap,
    draft_tips_from_proven_findings,
    watch_scope_changes,
)


def _memory(tmp: str) -> ResearchMemory:
    return ResearchMemory(str(Path(tmp) / "state.json"))


def _scope_asset(identifier, instruction="", asset_type="url"):
    return {"asset_identifier": identifier, "asset_type": asset_type,
            "instruction": instruction}


class ScopeWatchTests(unittest.TestCase):
    def test_first_snapshot_is_not_a_change(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)

            def fetch(handle):
                return [_scope_asset("https://app.example.com")]

            result = watch_scope_changes(memory, "sample-program", fetch_scopes=fetch)
            self.assertFalse(result["changed"])
            self.assertTrue(result.get("first_snapshot"))

    def test_new_asset_is_detected_and_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)
            watch_scope_changes(memory, "sample-program", fetch_scopes=lambda h: [
                _scope_asset("https://app.example.com")])
            result = watch_scope_changes(memory, "sample-program", fetch_scopes=lambda h: [
                _scope_asset("https://app.example.com"),
                _scope_asset("https://admin.example.com"),
            ], force=True)
            self.assertTrue(result["changed"])
            self.assertEqual(result["added"], ["https://admin.example.com"])
            state_text = json.dumps(memory.state)
            self.assertIn("scope watch", state_text)

    def test_removed_and_reinstructed_assets_are_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)
            watch_scope_changes(memory, "sample-program", fetch_scopes=lambda h: [
                _scope_asset("https://app.example.com", instruction="active testing allowed")])
            result = watch_scope_changes(memory, "sample-program", fetch_scopes=lambda h: [
                _scope_asset("https://app.example.com", instruction="scanner only")], force=True)
            self.assertTrue(result["changed"])
            self.assertEqual(len(result["reinstructed"]), 1)
            self.assertEqual(len(result["added"]), 0)

    def test_second_call_within_a_day_is_throttled(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)
            watch_scope_changes(memory, "sample-program", fetch_scopes=lambda h: [
                _scope_asset("https://app.example.com")])
            result = watch_scope_changes(memory, "sample-program", fetch_scopes=lambda h: [
                _scope_asset("https://changed.example.com")])
            self.assertFalse(result["changed"])
            self.assertTrue(result.get("throttled"))

    def test_fetch_failure_fails_closed_without_raising(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)
            def broken(handle):
                raise ConnectionError("h1 down")
            result = watch_scope_changes(memory, "sample-program", fetch_scopes=broken)
            self.assertFalse(result["changed"])
            self.assertEqual(result.get("error"), "ConnectionError")


class CoverageHeatmapTests(unittest.TestCase):
    def test_inventory_endpoints_and_ledger_intersection(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)
            from hunter350.self_evolution import _endpoint_fingerprint
            inventory = {"observations": [{"surface_manifest": {"endpoints": [
                {"url": "https://app.example.com/api/a"},
                {"url": "https://app.example.com/api/b"},
            ]}}]}
            tested_fingerprint = _endpoint_fingerprint("https://app.example.com/api/a")

            class FakeStore:
                path = Path(directory)  # exists() is True so the ledger is consulted

                def tested_endpoint_fingerprints(self, program, *, channel="live"):
                    self.assertEqual(channel, "live")
                    return {tested_fingerprint}

            with patch("hunter350.research_knowledge.KnowledgeStore", FakeStore):
                coverage = coverage_heatmap(memory, "sample-program", inventory)
        self.assertEqual(coverage["endpoints"], 2)
        self.assertEqual(coverage["tested"], 1)
        self.assertEqual(coverage["coverage_pct"], 50.0)
        self.assertIn("coverage_pct", memory.state["coverage_history"]["sample-program"][-1])

    def test_coverage_denominator_is_cumulative_across_paginated_inventories(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)
            from hunter350.self_evolution import _endpoint_fingerprint
            a = "https://app.example.com/api/a"
            b = "https://app.example.com/api/b"
            c = "https://app.example.com/api/c"
            tested = {_endpoint_fingerprint(a), _endpoint_fingerprint(b)}

            class FakeStore:
                path = Path(directory)
                def tested_endpoint_fingerprints(self, program, *, channel="live"):
                    return tested

            with patch("hunter350.research_knowledge.KnowledgeStore", FakeStore):
                first = coverage_heatmap(memory, "sample-program", {
                    "observations": [{"surface_manifest": {"endpoints": [{"url": a}, {"url": b}]}}]
                })
                second = coverage_heatmap(memory, "sample-program", {
                    "observations": [{"surface_manifest": {"endpoints": [{"url": c}]}}]
                })
                third = coverage_heatmap(memory, "sample-program", {
                    "observations": [{"surface_manifest": {"endpoints": [{"url": a}]}}]
                })
            self.assertEqual(first["endpoints"], 2)
            self.assertEqual(second["endpoints"], 3)
            self.assertEqual(second["tested"], 2)
            self.assertEqual(second["coverage_pct"], 66.7)
            self.assertEqual(third["endpoints"], 3)
            self.assertEqual(third["tested"], 2)
            self.assertEqual(third["coverage_pct"], 66.7)
            stored = memory.state["coverage_endpoint_fingerprints"]["sample-program"]
            self.assertTrue(all(len(value) == 64 for value in stored))
            self.assertNotIn("app.example.com", str(stored))

    def test_missing_knowledge_database_yields_zero_tested_not_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = _memory(directory)
            with patch("hunter350.research_knowledge.KnowledgeStore") as store:
                store.return_value.path.exists.return_value = False
                coverage = coverage_heatmap(memory, "sample-program", {"observations": []})
        self.assertEqual(coverage["tested"], 0)


class EvidenceToTipTests(unittest.TestCase):
    def _proven_row(self, klass="csrf", endpoint="https://app.example.com/api/transfer"):
        return {"class": klass, "endpoint": endpoint, "proof_status": "EVIDENCE_CAPTURED",
                "detail": "Cross-identity transfer accepted without ownership check.",
                "signals": ["state changed on owned synthetic record"]}

    def test_proven_outcomes_become_guardrailed_runtime_tips(self):
        with tempfile.TemporaryDirectory() as outer:
            with tempfile.TemporaryDirectory() as directory:
                memory = _memory(directory)
                store = Path(outer) / "tips-store"
                with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                    drafted = draft_tips_from_proven_findings(
                        memory, "sample-program", [self._proven_row()])
                self.assertEqual(drafted, 1)
                stored = json.loads((store / "auto-generated.json").read_text())
                self.assertEqual(len(stored["tips"]), 1)
                tip = stored["tips"][0]
                self.assertTrue(tip["id"].startswith("AUTO-SAMPLE-PROGRAM-CSRF"))
                self.assertIn("csrf", tip["classes"])
                self.assertTrue(len(tip["guardrails"]) > 50)
                self.assertIn("non-destructive", tip["guardrails"])
                # Immediately usable in prompts
                with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                    tips = load_research_tips()
                self.assertTrue(any(t["id"] == tip["id"] for t in tips))

    def test_same_class_and_host_is_never_drafted_twice(self):
        with tempfile.TemporaryDirectory() as outer:
            with tempfile.TemporaryDirectory() as directory:
                memory = _memory(directory)
                store = Path(outer) / "tips-store"
                with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                    first = draft_tips_from_proven_findings(
                        memory, "sample-program", [self._proven_row()])
                    second = draft_tips_from_proven_findings(
                        memory, "sample-program", [self._proven_row()])
                self.assertEqual(first, 1)
                self.assertEqual(second, 0)

    def test_unproven_rows_never_become_tips(self):
        with tempfile.TemporaryDirectory() as outer:
            with tempfile.TemporaryDirectory() as directory:
                memory = _memory(directory)
                store = Path(outer) / "tips-store"
                row = self._proven_row()
                row["proof_status"] = "NOT_PROVEN"
                with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                    drafted = draft_tips_from_proven_findings(memory, "sample-program", [row])
                self.assertEqual(drafted, 0)
                self.assertFalse((store / "auto-generated.json").exists())

    def test_tip_ids_do_not_leak_endpoint_urls(self):
        with tempfile.TemporaryDirectory() as outer:
            with tempfile.TemporaryDirectory() as directory:
                memory = _memory(directory)
                store = Path(outer) / "tips-store"
                with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                    draft_tips_from_proven_findings(memory, "sample-program", [self._proven_row()])
                raw = (store / "auto-generated.json").read_text()
        self.assertNotIn("https://app.example.com/api/transfer", raw)


if __name__ == "__main__":
    unittest.main()
