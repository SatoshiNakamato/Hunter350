"""Regression tests for scope coverage state surviving optional telemetry."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from hunter350 import autonomous


class ScopeCoverageShadowingTests(unittest.TestCase):
    def test_coverage_heatmap_result_uses_a_distinct_local_name(self):
        source = Path(autonomous.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        assignments = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
                continue
            function = node.value.func
            if not isinstance(function, ast.Name) or function.id != "coverage_heatmap":
                continue
            names = [
                target.id for target in node.targets
                if isinstance(target, ast.Name)
            ]
            assignments.append(names)
        self.assertEqual(assignments, [["heatmap"]])


if __name__ == "__main__":
    unittest.main()
