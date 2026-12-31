"""Operator research tips: loader validation, class filtering, prompt wiring."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.ai_analysis import _operator_tips_section
from hunter350.research_tips import (
    load_research_tips,
    refresh_public_research_tips,
    tips_for_classes,
    tips_prompt_block,
)

COMMITTED = json.loads(
    (Path(__file__).resolve().parents[1] / "resources" / "research_tips" / "tips.json")
    .read_text(encoding="utf-8"))


class CommittedTipsFileTests(unittest.TestCase):
    def test_twenty_one_operator_tips_are_committed_and_valid(self):
        self.assertEqual(len(COMMITTED["tips"]), 21)
        for tip in COMMITTED["tips"]:
            self.assertTrue(tip["id"])
            self.assertTrue(tip["title"])
            self.assertTrue(tip["technique"])
            self.assertTrue(tip["guardrails"], tip["id"])
            # Methodology/roadmap tips may be class-general; techniques must tag classes.
            self.assertTrue(tip["classes"] or tip["category"] == "learning-roadmap", tip["id"])

    def test_every_tip_has_explicit_safety_guardrails(self):
        for tip in COMMITTED["tips"]:
            self.assertTrue(len(str(tip["guardrails"]).strip()) >= 20, tip["id"])


class LoaderTests(unittest.TestCase):
    def test_committed_file_loads_through_the_loader(self):
        tips = load_research_tips()
        self.assertEqual(len(tips), 34)
        identifiers = {t["id"] for t in tips}
        self.assertIn("TIP-005-idor-unpredictable-ids-leak", identifiers)
        self.assertIn("TIP-017-sqli-json-xml-function-injection", identifiers)
        self.assertIn("TIP-019-cspt-to-csrf-client-path-traversal", identifiers)
        self.assertIn("TIP-020-progressive-vulnerability-chaining", identifiers)
        self.assertIn("TIP-021-human-style-cross-artifact-pattern-detection", identifiers)
        self.assertIn("TIP-022-build-gray-box-context-from-public-and-permitted-surfaces", identifiers)
        self.assertIn("TIP-023-password-reset-token-lifecycle-and-account-recovery", identifiers)
        self.assertIn("TIP-024-evidence-first-hunt-workflow-and-independent-triage", identifiers)
        self.assertIn("TIP-025-http-request-smuggling-desync", identifiers)
        self.assertIn("TIP-026-server-side-plan-entitlement-and-paywall-enforcement", identifiers)
        self.assertIn("TIP-027-live-credential-triage-in-public-javascript", identifiers)
        self.assertIn("TIP-028-ssrf-url-fetch-redirect-and-resolution-boundaries", identifiers)
        self.assertIn("TIP-029-unix-millisecond-timestamp-to-utc", identifiers)
        self.assertIn("TIP-028-trusted-domain-email-html-injection", identifiers)
        self.assertIn("TIP-028-login-sqli-encoded-input-normalization", identifiers)
        self.assertIn("TIP-029-zero-click-impact-and-interaction-analysis", identifiers)
        sqli_tip = next(t for t in tips if t["id"] == "TIP-028-login-sqli-encoded-input-normalization")
        self.assertIn("Never test this auth-bypass marker against hCaptcha", sqli_tip["guardrails"])

    def test_dedupes_by_id_across_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.json").write_text(json.dumps(COMMITTED), encoding="utf-8")
            (root / "b.json").write_text(json.dumps(COMMITTED), encoding="utf-8")
            with patch("hunter350.research_tips.TIPS_DIR", root):
                self.assertEqual(len(load_research_tips()), 21)

    def test_corrupt_or_invalid_files_fail_closed_but_do_not_block(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "broken.json").write_text("{not json", encoding="utf-8")
            (root / "invalid.json").write_text(json.dumps(
                {"tips": [{"id": "X", "title": "t", "technique": "y"}]}), encoding="utf-8")
            (root / "good.json").write_text(json.dumps(COMMITTED), encoding="utf-8")
            with patch("hunter350.research_tips.TIPS_DIR", root):
                tips = load_research_tips()
        self.assertEqual(len(tips), 21)  # only the valid, guarded tips survive

    def test_class_filtering_prefers_overlapping_tips(self):
        graphql = tips_for_classes(["graphql"], limit=3)
        self.assertTrue(graphql)
        self.assertIn("graphql", [c for t in graphql for c in t["classes"]][:3])
        cache = tips_for_classes(["cache_deception"], limit=3)
        self.assertTrue(any("cache" in t["id"] or "cache" in t["category"] for t in cache))
        ssrf = tips_for_classes(["ssrf"], limit=3)
        self.assertIn("TIP-028-ssrf-url-fetch-redirect-and-resolution-boundaries",
                      {tip["id"] for tip in ssrf})

    def test_unknown_class_falls_back_to_general_tips(self):
        fallback = tips_for_classes(["totally_unknown_class"], limit=4)
        self.assertEqual(len(fallback), 4)

    def test_default_prompt_includes_every_valid_tip_without_a_six_tip_cap(self):
        all_tips = load_research_tips()
        block = tips_prompt_block()
        self.assertIn("LEADS ONLY", block)
        self.assertIn("guardrails", block)
        rows = json.loads(block.split(":\n", 1)[1])
        self.assertEqual(len(rows), len(all_tips))
        self.assertEqual({row["id"] for row in rows}, {tip["id"] for tip in all_tips})
        self.assertIn("TIP-019-cspt-to-csrf-client-path-traversal", {row["id"] for row in rows})
        self.assertIn("TIP-020-progressive-vulnerability-chaining", {row["id"] for row in rows})
        self.assertIn("TIP-021-human-style-cross-artifact-pattern-detection", {row["id"] for row in rows})
        self.assertIn("TIP-022-build-gray-box-context-from-public-and-permitted-surfaces", {row["id"] for row in rows})
        self.assertIn("TIP-026-server-side-plan-entitlement-and-paywall-enforcement", {row["id"] for row in rows})
        self.assertIn("TIP-027-live-credential-triage-in-public-javascript", {row["id"] for row in rows})
        self.assertIn("TIP-028-ssrf-url-fetch-redirect-and-resolution-boundaries", {row["id"] for row in rows})
        self.assertIn("TIP-029-unix-millisecond-timestamp-to-utc", {row["id"] for row in rows})
        self.assertIn("TIP-028-trusted-domain-email-html-injection", {row["id"] for row in rows})
        self.assertIn("TIP-028-login-sqli-encoded-input-normalization", {row["id"] for row in rows})
        self.assertIn("TIP-029-zero-click-impact-and-interaction-analysis", {row["id"] for row in rows})

    def test_explicit_limit_is_opt_in_for_callers_that_need_a_subset(self):
        block = tips_prompt_block(limit=12)
        rows = json.loads(block.split(":\n", 1)[1])
        self.assertEqual(len(rows), 12)

    def test_cross_domain_and_reportability_skills_are_always_included(self):
        selected = tips_for_classes(["graphql"], limit=6)
        identifiers = {tip["id"] for tip in selected}
        self.assertIn("CORE-SKILL-ISSUE-DOMAIN-SWEEP", identifiers)
        self.assertIn("CORE-SKILL-PROGRAM-RULES-REPORTABILITY", identifiers)
        block = tips_prompt_block(["graphql"], limit=6)
        for domain in ("functional correctness", "business rules", "data correctness", "UX and accessibility",
                       "performance and reliability", "integrations and contracts",
                       "content accuracy"):
            self.assertIn(domain, block)


class PromptWiringTests(unittest.TestCase):
    def test_prompt_injects_tips_for_matching_class_hints(self):
        from hunter350.ai_analysis import _prompt
        endpoint = {"url": "https://app.example/api/graphql", "scope_reference": "s1",
                    "class_hints": ["graphql"]}
        prompt = _prompt([endpoint])
        self.assertIn("Operator-supplied technique tips", prompt)
        self.assertIn("TIP-001-graphql-alias-otp", prompt)

    def test_prompt_includes_current_rules_and_advisory_reportability_fields(self):
        from hunter350.ai_analysis import _prompt

        prompt = _prompt(
            [{"url": "https://app.example/api", "scope_reference": "s1"}],
            program_policy_context={
                "handle": "sample", "program_url": "https://hackerone.com/sample",
                "snapshot_at": "2026-12-20T00:00:00Z",
                "policy": "Reports about accessibility regressions are accepted.",
            },
        )
        self.assertIn("Reports about accessibility regressions are accepted", prompt)
        self.assertIn("issue_domain", prompt)
        self.assertIn("reportability_rule_basis", prompt)
        self.assertIn("POLICY_UNCLEAR", prompt)
        self.assertIn("never proof, authorization, or permission to submit", prompt)

    def test_prompt_without_tips_directory_material_still_builds(self):
        from hunter350 import ai_analysis
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory)
            with patch("hunter350.research_tips.TIPS_DIR", empty):
                prompt = ai_analysis._prompt([{"url": "https://app.example/", "scope_reference": "s1"}])
        self.assertIn("Inventory JSON", prompt)

    def test_tips_section_is_empty_when_directory_missing(self):
        with tempfile.TemporaryDirectory() as directory, patch("hunter350.research_tips.TIPS_DIR", Path(directory)):
            section = _operator_tips_section([{"class_hints": ["graphql"]}]).strip()
            self.assertNotIn("Operator-supplied technique tips", section)
            self.assertIn("VERBATIM VENDORED SKILLS", section)


class SelfMaintenanceTipFilesTests(unittest.TestCase):
    def test_engineering_bot_may_create_tip_files(self):
        from hunter350.self_maintenance import allowed_change
        approved = allowed_change("resources/research_tips/more-tips.json", "create")
        self.assertIsNotNone(approved)

    def test_non_json_tip_paths_are_rejected(self):
        from hunter350.self_maintenance import MaintenanceError, allowed_change
        with self.assertRaises(MaintenanceError):
            allowed_change("resources/research_tips/malware.py", "create")

    def test_other_resources_directories_stay_blocked(self):
        from hunter350.self_maintenance import MaintenanceError, allowed_change
        with self.assertRaises(MaintenanceError):
            allowed_change("resources/wordlists/new.txt", "create")



class VendoredSkillRuntimeTests(unittest.TestCase):
    def test_base_and_relevant_specialist_skills_are_loaded_verbatim(self):
        from hunter350.external_skills import external_skills_prompt_block
        block = external_skills_prompt_block(["graphql"])
        self.assertIn("BEGIN VENDORED SKILL: bb-methodology", block)
        self.assertIn("BEGIN VENDORED SKILL: triage-validation", block)
        self.assertIn("BEGIN VENDORED SKILL: graphql-audit", block)
        self.assertIn("Do not execute commands", block)
        source = (Path(__file__).resolve().parents[1] /
                  "resources/external_skills/bugbounty-skillpack/skills/graphql-audit/SKILL.md").read_text(encoding="utf-8")
        self.assertIn(source, block)

    def test_specialist_routing_covers_other_skill_families(self):
        from hunter350.external_skills import _selected_skill_names
        self.assertIn("llm-redteam", _selected_skill_names(["llm_prompt_injection"]))
        self.assertIn("mcp-server-audit", _selected_skill_names(["mcp_tool_security"]))
        self.assertIn("cicd-security", _selected_skill_names(["cicd_pipeline"]))
        self.assertIn("jsmax", _selected_skill_names(["javascript_source_map"]))

    def test_complete_files_only_and_character_budget_is_enforced(self):
        from hunter350.external_skills import external_skills_prompt_block
        block = external_skills_prompt_block(["graphql"], max_chars=100)
        self.assertEqual(block, "")

    def test_ai_prompt_wires_vendored_skills_into_live_analysis(self):
        from hunter350.ai_analysis import _prompt
        prompt = _prompt([{
            "url": "https://app.example/graphql",
            "scope_reference": "s1",
            "class_hints": ["graphql"],
        }])
        self.assertIn("VERBATIM VENDORED SKILLS", prompt)
        self.assertIn("BEGIN VENDORED SKILL: graphql-audit", prompt)



class RefreshTransportTests(unittest.TestCase):
    def test_refresh_uses_explicit_no_redirect_handler(self):
        from urllib.request import HTTPRedirectHandler

        captured = {}

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def read(self, limit=-1):
                return json.dumps({"tips": []}).encode()

        class FakeOpener:
            def open(self, request, timeout=None):
                captured["request_url"] = request.full_url
                return FakeResponse()

        def fake_safe_opener(url, *handlers):
            captured["url"] = url
            captured["handlers"] = handlers
            return FakeOpener()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources.json"
            sources.write_text(json.dumps({"sources": [
                {"url": "https://tips.example.com/tips.json", "kind": "json_tips"},
            ]}), encoding="utf-8")
            with (
                patch("hunter350.research_tips._external_tips_dir", return_value=root),
                patch("hunter350.safe_http.safe_https_opener", fake_safe_opener),
            ):
                result = refresh_public_research_tips(force=True, sources_file=sources)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["sources_checked"], 1)
        self.assertEqual(captured["url"], "https://tips.example.com/tips.json")
        self.assertEqual(captured["request_url"], "https://tips.example.com/tips.json")
        self.assertEqual(len(captured["handlers"]), 1)
        handler = captured["handlers"][0]
        self.assertIsInstance(handler, HTTPRedirectHandler)
        self.assertIsNone(
            handler.redirect_request(None, None, 302, None, {}, "https://evil.example/tips.json")
        )


if __name__ == "__main__":
    unittest.main()
