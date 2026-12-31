"""Registry integrity tests for vulnerability class metadata."""
import ast
import unittest
from pathlib import Path
from unittest.mock import patch


class ClassRegistryIntegrityTests(unittest.TestCase):
    def test_class_specs_has_no_duplicate_dictionary_keys(self):
        source = Path("hunter350/class_validators.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        registry = next(node for node in ast.walk(tree)
                        if isinstance(node, ast.AnnAssign)
                        and isinstance(node.target, ast.Name)
                        and node.target.id == "CLASS_SPECS")
        keys = [node.value for node in registry.value.keys]
        self.assertEqual(len(keys), len(set(keys)))

    def test_every_fixture_adapter_has_a_typed_class_contract(self):
        from hunter350.approved_fixture_validators import SUPPORTED_FIXTURES
        from hunter350.class_proof_contracts import contract_catalog
        from hunter350.class_validators import CLASS_SPECS
        from hunter350.validation_engine import AUTOMATED_ADAPTERS, CLASS_REQUIREMENTS

        contracts = contract_catalog()
        for kind in SUPPORTED_FIXTURES:
            self.assertIn(kind, CLASS_SPECS, kind)
            self.assertIn(CLASS_SPECS[kind].mode, {"approved_fixture", "owned_fixture", "owned_live_proof"}, kind)
            self.assertIsNotNone(CLASS_SPECS[kind].adapter, kind)
            self.assertIn(kind, contracts, kind)
        self.assertTrue(set(CLASS_REQUIREMENTS).issubset(AUTOMATED_ADAPTERS))
        self.assertTrue(set(CLASS_SPECS).issubset(AUTOMATED_ADAPTERS))
        for kind, spec in CLASS_SPECS.items():
            self.assertTrue(set(spec.evidence).issubset(set(contracts[kind])), kind)

    def test_authentication_coverage_uses_session_boundary_fixture_readiness(self):
        from hunter350.class_validators import CLASS_SPECS, coverage_catalog
        from hunter350.validation_engine import AUTOMATED_ADAPTERS

        spec = CLASS_SPECS["authentication"]
        self.assertEqual(AUTOMATED_ADAPTERS["authentication"], "approved_class_fixture")
        self.assertEqual(spec.mode, "approved_fixture")
        self.assertEqual(spec.adapter, "approved_class_fixture")
        with patch(
            "hunter350.approved_fixture_validators.fixture_readiness",
            return_value={"ready_classes": ["authentication"], "blocked_classes": {}},
        ):
            catalog = coverage_catalog()
        self.assertTrue(catalog["authentication"]["runtime_ready"])
        with patch(
            "hunter350.approved_fixture_validators.fixture_readiness",
            return_value={"ready_classes": [], "blocked_classes": {
                "authentication": "FIXTURE_MAPPING_MISSING",
            }},
        ):
            blocked = coverage_catalog()
        self.assertFalse(blocked["authentication"]["runtime_ready"])
        self.assertEqual(
            blocked["authentication"]["runtime_status"], "FIXTURE_MAPPING_MISSING"
        )

    def test_owned_authorization_adapter_uses_program_scoped_vault_readiness(self):
        from hunter350.class_validators import coverage_catalog

        readiness = {
            "program_scoped_two_account_ready": True,
            "program_scoped_one_account_ready": True,
        }
        with patch("hunter350.account_access.account_credentials_status",
                   return_value=readiness):
            catalog = coverage_catalog("sample-program")
        self.assertTrue(catalog["authorization"]["runtime_ready"])
        self.assertTrue(catalog["idor"]["runtime_ready"])
        self.assertEqual(catalog["authorization"]["mode"], "owned_live_proof")


if __name__ == "__main__":
    unittest.main()
