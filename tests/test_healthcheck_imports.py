"""The Docker liveness command must not eagerly import the research stack."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path


class HealthcheckImportTests(unittest.TestCase):
    def test_module_scope_imports_are_lightweight(self):
        source = (Path(__file__).resolve().parents[1] / "hunter350" / "__main__.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        eager_imports = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                eager_imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                eager_imports.add(node.module or "")

        self.assertEqual(eager_imports, {"__future__", "argparse", "os"})

    def test_health_command_import_is_inside_dispatch(self):
        source = (Path(__file__).resolve().parents[1] / "hunter350" / "__main__.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        health_imports = [
            node for node in ast.walk(main)
            if isinstance(node, ast.ImportFrom) and node.module == "runtime_health"
        ]
        self.assertEqual(len(health_imports), 1)


if __name__ == "__main__":
    unittest.main()
