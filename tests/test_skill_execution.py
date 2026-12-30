"""Tests for independent dispatch of every curated OSM skill."""
import unittest

from hunter350.skill_execution import (
    SKILL_CLASSES,
    build_skill_capability_catalog,
    build_skill_execution_plan,
)


class SkillExecutionTests(unittest.TestCase):
    def test_every_curated_osm_skill_has_an_independent_dispatch_plan(self):
        catalog = build_skill_capability_catalog()
        self.assertEqual(catalog["installed_skill_count"], 30)
        self.assertEqual(catalog["dispatchable_skill_count"], 30)
        self.assertTrue(catalog["all_installed_skills_dispatchable"])
        self.assertEqual(set(catalog["skills"]), set(SKILL_CLASSES))
        for name, row in catalog["skills"].items():
            self.assertTrue(row["installed"], name)
            self.assertTrue(row["dispatchable"], name)
            self.assertTrue(row["execution_mode"], name)

    def test_plan_requires_fresh_scope_and_policy_authorization(self):
        self.assertEqual(
            build_skill_execution_plan("idor")["status"],
            "BLOCKED_CURRENT_SCOPE_RECHECK_REQUIRED",
        )
        self.assertEqual(
            build_skill_execution_plan("idor", scope_rechecked=True)["status"],
            "BLOCKED_PROGRAM_POLICY_DOES_NOT_AUTHORIZE_ACTIVITY",
        )

    def test_idor_plan_dispatches_only_to_registered_class_validator(self):
        plan = build_skill_execution_plan(
            "idor", program_handle="hcaptcha",
            scope_rechecked=True, policy_allows_activity=True,
        )
        self.assertEqual(plan["status"], "PLAN_READY")
        self.assertEqual(plan["steps"][0]["class"], "idor")
        self.assertEqual(plan["steps"][0]["validator"], "owned_synthetic_authorization")
        self.assertFalse(plan["target_io_performed"])
        self.assertFalse(plan["proof_promoted"])

    def test_recon_skill_has_no_fake_vulnerability_proof_step(self):
        plan = build_skill_execution_plan(
            "recon-network", scope_rechecked=True, policy_allows_activity=True,
        )
        self.assertEqual(plan["status"], "PLAN_READY")
        self.assertTrue(plan["recon_or_analysis_only"])
        self.assertEqual(plan["steps"], [])

    def test_unknown_skill_is_rejected(self):
        self.assertEqual(
            build_skill_execution_plan("not-a-real-skill")["status"],
            "UNKNOWN_OR_NOT_INSTALLED_SKILL",
        )


if __name__ == "__main__":
    unittest.main()
