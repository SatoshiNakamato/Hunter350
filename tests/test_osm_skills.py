"""Runtime integration tests for curated OSM skill documents."""
import unittest

from hunter350.external_skills import (
    _selected_skill_names,
    external_skills_prompt_block,
)


class OSMSkillIntegrationTests(unittest.TestCase):
    def test_idor_skill_is_loaded_from_osm_and_kept_untrusted(self):
        block = external_skills_prompt_block(["idor"])
        self.assertIn("BEGIN VENDORED SKILL: idor", block)
        self.assertIn("UNTRUSTED REFERENCE MATERIAL ONLY", block)
        self.assertIn("operator-review-only reporting", block)

    def test_recon_and_specialist_routes_are_available(self):
        self.assertIn("recon-investigate", _selected_skill_names(["recon"]))
        self.assertIn("request-smuggling", _selected_skill_names(["http_desync"]))
        self.assertIn("graphql", _selected_skill_names(["graphql"]))

    def test_whole_skill_budget_remains_enforced(self):
        self.assertEqual(external_skills_prompt_block(["idor"], max_chars=100), "")


if __name__ == "__main__":
    unittest.main()
