"""Engineering workflow annotations: outcomes surface via GitHub annotations."""
import os
import unittest
from io import StringIO
from unittest.mock import patch

from hunter350.engineering_agent import _emit_annotation


class AnnotationTests(unittest.TestCase):
    def test_annotation_prints_only_on_github_actions(self):
        with patch("sys.stdout", new=StringIO()) as output, patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            _emit_annotation("error", "engineering blocked: all providers failed")
        self.assertIn("::error::", output.getvalue())
        self.assertIn("all providers failed", output.getvalue())

        with patch("sys.stdout", new=StringIO()) as output, patch.dict(os.environ, {"GITHUB_ACTIONS": ""}):
            _emit_annotation("error", "local run is not annotated")
        self.assertEqual(output.getvalue(), "")

    def test_annotation_redacts_secrets_and_collapses_lines(self):
        env = {
            "GITHUB_ACTIONS": "true",
            "FREEPI_API_KEY": "ak-secret-value",
            "GH_TOKEN": "gh-token-value",
        }
        with patch("sys.stdout", new=StringIO()) as output, \
             patch.dict(os.environ, env):
            _emit_annotation(
                "error",
                "HTTP 401 for ak-secret-value\nwith gh-token-value present",
            )
        emitted = output.getvalue().rstrip("\n")
        self.assertNotIn("ak-secret-value", emitted)
        self.assertNotIn("gh-token-value", emitted)
        self.assertIn("[FREEPI_API_KEY REDACTED]", emitted)
        self.assertIn("[GH_TOKEN REDACTED]", emitted)
        self.assertNotIn("\n", emitted)

    def test_annotation_redacts_bearer_and_token_shapes(self):
        bearer = "abcdef123456"
        token = "sk-1234567890abcdef123456"
        with patch("sys.stdout", new=StringIO()) as output, \
             patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            _emit_annotation("error", f"provider failed Bearer {bearer} token {token} end")
        emitted = output.getvalue()
        self.assertNotIn(bearer, emitted)
        self.assertNotIn(token, emitted)
        self.assertIn("provider failed", emitted)
        self.assertIn("Bearer", emitted)

    def test_annotation_is_bounded(self):
        with patch("sys.stdout", new=StringIO()) as output, \
             patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            _emit_annotation("error", "x" * 5000)
        self.assertLessEqual(len(output.getvalue().strip()), 510)


if __name__ == "__main__":
    unittest.main()
