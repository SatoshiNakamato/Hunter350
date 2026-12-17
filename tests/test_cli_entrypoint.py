"""Regression tests for the production CLI entrypoint."""
import subprocess
import sys
import unittest


class CLIEntrypointTests(unittest.TestCase):
    def test_module_help_starts_without_retired_provider_imports(self):
        result = subprocess.run(
            [sys.executable, "-m", "hunter350", "--help"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--worker", result.stdout)
        self.assertNotIn("Lebrel", result.stdout)
        self.assertNotIn("--test-groq", result.stdout)
        self.assertIn("--test-ai", result.stdout)


if __name__ == "__main__":
    unittest.main()
