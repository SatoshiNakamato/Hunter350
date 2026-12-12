"""Registry integrity tests for vulnerability class metadata."""
import ast
import unittest
from pathlib import Path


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


if __name__ == "__main__":
    unittest.main()
