"""Public technique-tip intelligence: external store merge, daily refresh,
and the engineering agent's tip-conversion mandate."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.research_tips import (
    _valid_tip,
    load_research_tips,
    refresh_public_research_tips,
    tips_for_classes,
    tips_prompt_block,
)

COMMITTED_COUNT = 24

GOOD_TIP = {
    "id": "EXT-001-sample-technique",
    "title": "Sample harvested technique",
    "category": "recon",
    "classes": ["xss"],
    "technique": "A bounded description of the technique.",
    "how_to_test": ["Step one on researcher-owned context only."],
    "impact_signals": ["marker executed"],
    "guardrails": "Researcher-owned context only; inert payload; single attempt.",
}


class ExternalStoreTests(unittest.TestCase):
    def test_external_store_merges_without_shadowing_committed_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory)
            (store / "harvest.json").write_text(json.dumps({"tips": [GOOD_TIP]}), encoding="utf-8")
            shadow = {**GOOD_TIP, "id": "TIP-001-graphql-alias-otp",
                      "technique": "Shadowed version must never load."}
            (store / "shadow.json").write_text(json.dumps({"tips": [shadow]}), encoding="utf-8")
            with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                tips = load_research_tips()
        self.assertEqual(len(tips), COMMITTED_COUNT + 1)
        first = next(t for t in tips if t["id"] == "TIP-001-graphql-alias-otp")
        self.assertNotIn("Shadowed", first["technique"])
        self.assertTrue(any(t["id"] == "EXT-001-sample-technique" for t in tips))


class RefreshTests(unittest.TestCase):
    def _sources_file(self, root: Path, sources: list[dict]) -> Path:
        path = root / "sources.json"
        path.write_text(json.dumps({"sources": sources}), encoding="utf-8")
        return path

    def test_json_tips_source_is_ingested_into_the_runtime_store(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "tips-store"
            sources = self._sources_file(Path(directory), [
                {"url": "https://public.example/tips.json", "kind": "json_tips"}])
            body = json.dumps({"tips": [GOOD_TIP]}).encode()

            class FakeResponse:
                status = 200
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self, limit=-1): return body

            with patch("hunter350.research_tips._external_tips_dir", return_value=store), \
                 patch("hunter350.safe_http.safe_https_opener",
                       new=lambda *a, **k: type("O", (), {"open": lambda s, r, timeout=0: FakeResponse()})()):
                result = refresh_public_research_tips(force=True,
                                                      sources_file=sources)
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(result["ingested"], 1)
            status = next(iter(result["source_statuses"].values()))
            self.assertTrue(status.startswith("INGESTED"))
            stored_file = next(store.glob("*-tips-*.json"))
            merged = json.loads(stored_file.read_text())
            self.assertEqual(merged["tips"][0]["id"], "EXT-001-sample-technique")
            with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                self.assertTrue(any(t["id"] == "EXT-001-sample-technique"
                                    for t in load_research_tips()))

    def test_pending_review_sources_are_left_for_the_engineering_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "tips-store"
            sources = self._sources_file(Path(directory), [
                {"url": "https://portswigger.example/research", "kind": "pending_review"}])
            with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                result = refresh_public_research_tips(force=True, sources_file=sources)
        status = next(iter(result["source_statuses"].values()))
        self.assertEqual(status, "PENDING_ENGINEERING_REVIEW")
        self.assertEqual(result["ingested"], 0)

    def test_invalid_tip_payloads_are_rejected_fail_closed(self):
        bad = {"id": "EXT-002-bad", "title": "no guardrails", "technique": "x",
               "classes": ["xss"]}
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "tips-store"
            sources = self._sources_file(Path(directory), [
                {"url": "https://public.example/bad.json", "kind": "json_tips"}])
            body = json.dumps({"tips": [bad]}).encode()

            class FakeResponse:
                status = 200
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self, limit=-1): return body

            with patch("hunter350.research_tips._external_tips_dir", return_value=store), \
                 patch("hunter350.safe_http.safe_https_opener",
                       new=lambda *a, **k: type("O", (), {"open": lambda s, r, timeout=0: FakeResponse()})()):
                result = refresh_public_research_tips(force=True, sources_file=sources)
            self.assertEqual(result["ingested"], 0)
            self.assertEqual(next(iter(result["source_statuses"].values())), "NO_NEW_VALID_TIPS")

    def test_second_refresh_within_a_day_is_throttled(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "tips-store"
            sources = self._sources_file(Path(directory), [])
            with patch("hunter350.research_tips._external_tips_dir", return_value=store):
                _unused = None
                first = refresh_public_research_tips(force=True, sources_file=sources)
                second = refresh_public_research_tips(sources_file=sources)
            self.assertEqual(first["status"], "COMPLETED")
            self.assertEqual(second["status"], "DAILY_REFRESH_NOT_DUE")
            self.assertGreater(second["retry_in_seconds"], 0)

    def test_non_https_sources_are_skipped_before_any_fetch(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "tips-store"
            sources = self._sources_file(Path(directory), [
                {"url": "http://insecure.example/tips.json", "kind": "json_tips"}])
            with patch("hunter350.research_tips._external_tips_dir", return_value=store), \
                 patch("hunter350.safe_http.safe_https_opener") as opener:
                result = refresh_public_research_tips(force=True, sources_file=sources)
        opener.assert_not_called()
        self.assertEqual(next(iter(result["source_statuses"].values())), "SKIPPED_NOT_HTTPS")


class PromptWiringTests(unittest.TestCase):
    def test_committed_library_includes_core_skills_with_guardrails(self):
        tips = load_research_tips()
        self.assertEqual(len(tips), COMMITTED_COUNT)
        self.assertTrue(all(t["guardrails"] for t in tips))
        for identifier in ("TIP-012-recon-pipeline-leaked-unsubscribe-tokens",
                           "TIP-013-learning-roadmap-mindset",
                           "TIP-014-subdomain-takeover-subjack",
                           "TIP-015-otp-response-manipulation",
                           "TIP-016-csp-bypass-trusted-cdn-jsonp",
                           "TIP-017-sqli-json-xml-function-injection",
                           "TIP-020-progressive-vulnerability-chaining"):
            self.assertTrue(any(t["id"] == identifier for t in tips), identifier)

    def test_class_filtered_prompt_block_carries_new_tips(self):
        auth_block = tips_prompt_block(classes=["authentication"], limit=12)
        self.assertIn("TIP-015-otp-response-manipulation", auth_block)
        sqli_block = tips_prompt_block(classes=["sqli"], limit=12)
        self.assertIn("TIP-017-sqli-json-xml-function-injection", sqli_block)

    def test_engineering_prompt_includes_tip_conversion_mandate(self):
        import hunter350.engineering_agent as agent
        # The mandate lives in the propose prompt body; assert via source text.
        module_source = Path(agent.__file__).read_text()
        self.assertIn("resources/research_tips/*.json", module_source)
        self.assertIn("sources.json", module_source)
        self.assertIn("guardrails are required", module_source)


    def test_tip_fields_are_redacted_and_marked_untrusted(self):
        token = "sk_live_" + "a" * 24
        tip = {
            **GOOD_TIP,
            "title": "Leaked credential " + token,
            "technique": "api_key=private-secret and https://example.test/path?token=query-secret",
            "how_to_test": ["Cookie: session=step-secret"],
            "impact_signals": ["Authorization: Basic dXNlcjpwYXNz"],
        }
        clean = _valid_tip(tip)
        self.assertIsNotNone(clean)
        serialized = json.dumps(clean)
        for secret in (token, "private-secret", "query-secret", "step-secret", "dXNlcjpwYXNz"):
            self.assertNotIn(secret, serialized)
        self.assertEqual(clean["trust_tier"], "untrusted_methodology_only")

    def test_tip_with_non_list_fields_is_rejected_without_crashing(self):
        malformed = {
            **GOOD_TIP,
            "classes": "xss",
            "how_to_test": "not-a-list",
        }
        self.assertIsNone(_valid_tip(malformed))


if __name__ == "__main__":
    unittest.main()
