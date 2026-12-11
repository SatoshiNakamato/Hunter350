import json
import unittest
from unittest.mock import patch

from hunter350.ai_analysis import analyze_surface


class GeminiSurfaceTriageTests(unittest.TestCase):
    def sample(self):
        return {
            "observations": [{
                "scope_reference": "asset-1",
                "surface_manifest": {"endpoints": [{
                    "url": "https://app.example.test/api/users",
                    "source": "javascript",
                    "query_parameter_names": ["account"],
                    "class_hints": ["authorization", "graphql_or_api"],
                }]}
            }]
        }

    def test_missing_key_skips_without_network(self):
        with patch("hunter350.ai_analysis.urlopen") as request:
            result = analyze_surface(self.sample(), api_key="")
        request.assert_not_called()
        self.assertEqual(result["status"], "SKIPPED_NO_API_KEY")

    def test_model_output_is_restricted_to_discovered_endpoints(self):
        model_reply = {"recommendations": [
            {"endpoint": "https://app.example.test/api/users", "priority": "P1",
             "class": "authorization", "confidence": "medium",
             "rationale": "User route may expose object-level authorization checks.",
             "manual_validation_plan": "Use two researcher-owned accounts and a synthetic marker."},
            {"endpoint": "https://evil.example/api/admin", "priority": "P1",
             "class": "ssrf", "confidence": "high",
             "rationale": "invented", "manual_validation_plan": "invented"},
        ]}
        response = {"candidates": [{"content": {"parts": [{"text": json.dumps(model_reply)}]}}]}
        class FakeResponse:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size): return json.dumps(response).encode()
        with patch("hunter350.ai_analysis.urlopen", return_value=FakeResponse()) as request:
            result = analyze_surface(self.sample(), api_key="test-key")
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(len(result["recommendations"]), 1)
        self.assertEqual(result["recommendations"][0]["status"], "HYPOTHESIS_ONLY")
        self.assertEqual(result["network_actions_from_model"], 0)
        req = request.call_args.args[0]
        self.assertEqual(req.get_header("X-goog-api-key"), "test-key")

    def test_invalid_json_response_fails_closed(self):
        class FakeResponse:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size): return b"not-json"
        with patch("hunter350.ai_analysis.urlopen", return_value=FakeResponse()):
            result = analyze_surface(self.sample(), api_key="test-key")
        self.assertEqual(result["status"], "INVALID_MODEL_RESPONSE")
        self.assertEqual(result["recommendations"], [])


if __name__ == "__main__":
    unittest.main()
