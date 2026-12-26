import unittest

from hunter350.ai_analysis import _prompt


class PublicPocPromptTests(unittest.TestCase):
    def test_public_patterns_are_learning_context_not_authorization_or_proof(self):
        prompt = _prompt(
            [{"url": "https://in-scope.example/api", "scope_reference": "scope-1"}],
            public_patterns=[{
                "source_url": "https://portswigger.net/web-security/access-control/idor",
                "title": "Public disclosure example",
                "vulnerability_classes": ["idor_bola"],
                "proof_status": "LEARNING_REFERENCE_NOT_TARGET_PROOF",
            }],
        )
        self.assertIn("https://portswigger.net/web-security/access-control/idor", prompt)
        self.assertIn("never proof or authorization", prompt)
        self.assertIn("Use public PoCs as technical research", prompt)
        self.assertIn("Adapt only to the exact in-scope asset", prompt)
        self.assertIn("https://in-scope.example/api", prompt)

if __name__ == "__main__":
    unittest.main()
