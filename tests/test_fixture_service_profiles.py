"""Regression tests for the worker/fixture-service class protocol contract."""
import unittest

from fixture_service.server import CLASS_PROFILES, _synthetic_proof
from hunter350.approved_fixture_validators import SUPPORTED_FIXTURES


class FixtureServiceProfileTests(unittest.TestCase):
    def test_fixture_service_profiles_match_every_worker_supported_class(self):
        self.assertEqual(
            CLASS_PROFILES,
            {kind: profile for kind, (profile, _description) in SUPPORTED_FIXTURES.items()},
        )

    def test_clickjacking_fixture_emits_a_valid_typed_conformance_proof(self):
        proof = _synthetic_proof(
            "clickjacking", "fixture-clickjacking", "correlation-clickjacking", "scope-a",
        )
        self.assertTrue(proof["framing_policy_observed"])
        self.assertTrue(proof["sensitive_action_context_verified"])
        self.assertFalse(proof["real_action_triggered"])


if __name__ == "__main__":
    unittest.main()
