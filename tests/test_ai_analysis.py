import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from hunter350.ai_analysis import analyze_surface, _endpoint_rows, _environment_rows, _prompt


class MultiProviderAnalysisTests(unittest.TestCase):
    def sample(self):
        return {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/api/users", "source": "javascript",
                "query_parameter_names": ["account"], "class_hints": ["authorization", "graphql_or_api"],
            }]}
        }]}

    def recommendation(self):
        return {"recommendations": [{
            "endpoint": "https://app.example.test/api/users", "priority": "P1",
            "class": "authorization", "confidence": "medium", "severity": "high",
            "rationale": "Object route may need authorization review.",
            "root_cause_hypothesis": "Possible missing object ownership check.",
            "impact_hypothesis": "A second account might access a synthetic resource if access control is absent.",
            "validation_steps": ["Create two researcher-owned accounts and a synthetic object."],
            "evidence_needed": ["Owner versus non-owner response comparison."],
            "remediation": "Enforce server-side ownership authorization on every object lookup.",
            "patch_example": "Framework-specific patch unavailable until source framework is known.",
            "regression_tests": ["Non-owner receives 403 or 404 for the synthetic object."],
        }]}

    def response(self, payload):
        class FakeResponse:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size): return json.dumps(payload).encode()
        return FakeResponse()

    def test_browser_and_terminal_metadata_reaches_ai_without_sensitive_values(self):
        scan = self.sample()
        endpoint = scan["observations"][0]["surface_manifest"]["endpoints"][0]
        endpoint.update({"browser_discovered": True, "form_field_names": ["email"],
                         "form_field_types": ["email"]})
        scan["observations"][0]["terminal_recon"] = {
            "status": "COMPLETED", "resolved_addresses": ["1.1.1.1"],
            "tls": {"protocol": "TLSv1.3", "verification": "OK"},
        }
        scan["observations"][0]["browser_manifest"] = {
            "status": 200, "xhr_fetch_requests": 3, "console_error_count": 2,
            "endpoints_added": 4,
        }
        rows = _endpoint_rows(scan)
        self.assertTrue(rows[0]["browser_discovered"])
        self.assertEqual(rows[0]["form_field_types"], ["email"])
        environment = _environment_rows(scan)
        self.assertEqual(environment[0]["tls_protocol"], "TLSv1.3")
        self.assertEqual(environment[0]["browser_xhr_fetch_requests"], 3)
        prompt = _prompt(rows, environment)
        self.assertIn("TLSv1.3", prompt)
        self.assertNotIn("1.1.1.1", prompt)

    def test_missing_keys_skip_without_network(self):
        with patch.dict("os.environ", {}, clear=True), patch("hunter350.ai_analysis.urlopen") as request:
            result = analyze_surface(self.sample(), api_key="", groq_api_key="")
        request.assert_not_called()
        self.assertEqual(result["status"], "SKIPPED_NO_API_KEY")

    def test_gemini_output_is_sanitized_and_limited_to_inventory(self):
        model_reply = self.recommendation()
        model_reply["recommendations"].append({
            "endpoint": "https://outside.test/admin", "priority": "P1", "class": "ssrf",
            "confidence": "high", "rationale": "invented",
        })
        response = {"candidates": [{"content": {"parts": [{"text": json.dumps(model_reply)}]}}]}
        with patch("hunter350.ai_analysis.urlopen", return_value=self.response(response)) as request:
            result = analyze_surface(self.sample(), api_key="test-key", provider="gemini")
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["provider"], "gemini")
        self.assertEqual(len(result["recommendations"]), 1)
        rec = result["recommendations"][0]
        self.assertEqual(rec["status"], "HYPOTHESIS_ONLY")
        self.assertEqual(rec["proof_status"], "NOT_PROVEN")
        self.assertEqual(rec["severity"], "high")
        self.assertIn("ownership", rec["remediation"])
        self.assertEqual(result["network_actions_from_model"], 0)
        self.assertEqual(request.call_args.args[0].get_header("X-goog-api-key"), "test-key")

    def test_groq_request_uses_openai_compatible_endpoint_and_parses_remediation(self):
        payload = {"choices": [{"message": {"content": json.dumps(self.recommendation())}}]}
        with patch("hunter350.ai_analysis.urlopen", return_value=self.response(payload)) as request:
            result = analyze_surface(self.sample(), api_key="", groq_api_key="groq-test", provider="groq")
        req = request.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(req.get_header("Authorization"), "Bearer groq-test")
        self.assertEqual(result["provider"], "groq")
        self.assertEqual(result["model"], "openai/gpt-oss-120b")
        self.assertTrue(result["recommendations"][0]["regression_tests"])

    def test_gemini_failure_falls_back_to_groq(self):
        groq_payload = {"choices": [{"message": {"content": json.dumps(self.recommendation())}}]}
        with patch("hunter350.ai_analysis.urlopen", side_effect=[
            HTTPError("https://gemini.invalid", 429, "quota", {"Retry-After": "0"}, None),
            HTTPError("https://gemini.invalid", 429, "quota", {"Retry-After": "0"}, None),
            self.response(groq_payload),
        ]) as request, patch("hunter350.ai_analysis.time.sleep"):
            result = analyze_surface(self.sample(), api_key="gemini-test", groq_api_key="groq-test")
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["provider"], "groq")
        self.assertEqual(result["providers_attempted"], ["gemini", "groq"])
        self.assertEqual(request.call_count, 3)

    def test_gemini_rate_limit_retries_then_falls_back_to_groq(self):
        groq_payload = {"choices": [{"message": {"content": json.dumps(self.recommendation())}}]}
        with patch("hunter350.ai_analysis.time.sleep") as sleep, patch("hunter350.ai_analysis.urlopen", side_effect=[
            HTTPError("https://gemini.invalid", 429, "quota", {"Retry-After": "0"}, None),
            HTTPError("https://gemini.invalid", 429, "quota", {"Retry-After": "0"}, None),
            self.response(groq_payload),
        ]) as request:
            result = analyze_surface(self.sample(), api_key="gemini-test", groq_api_key="groq-test")
        self.assertEqual(result["provider"], "groq")
        self.assertEqual(result["provider_attempts"], {"gemini": 2, "groq": 1})
        self.assertEqual(request.call_count, 3)
        self.assertEqual(sleep.call_count, 1)

    def test_invalid_model_json_fails_closed(self):
        with patch("hunter350.ai_analysis.urlopen", return_value=self.response({"choices": [{"message": {"content": "not-json"}}]})):
            result = analyze_surface(self.sample(), api_key="", groq_api_key="groq-test", provider="groq")
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        self.assertEqual(result["recommendations"], [])


if __name__ == "__main__":
    unittest.main()
