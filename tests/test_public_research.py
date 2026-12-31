import unittest
from unittest.mock import patch

from hunter350 import public_research


class PublicResearchTests(unittest.TestCase):
    def test_query_is_sanitized_and_bounded(self):
        self.assertEqual(public_research._clean_query("SSRF; $(id)"), "SSRF id")
        self.assertLessEqual(len(public_research._clean_query("x" * 500)), 120)

    def test_research_searches_github_code_repositories_and_nvd(self):
        responses = [
            {"items": [{
                "full_name": "researcher/example-poc",
                "html_url": "https://github.com/researcher/example-poc",
                "description": "Public PoC reference",
                "updated_at": "2026-01-01T00:00:00Z",
                "stargazers_count": 12,
            }]},
            {"items": [{
                "repository": {"full_name": "researcher/example-poc"},
                "path": "poc.py",
                "html_url": "https://github.com/researcher/example-poc/blob/main/poc.py",
                "text_matches": [{"fragment": "example matching source excerpt"}],
            }]},
            {"vulnerabilities": [{
                "cve": {
                    "id": "CVE-2025-12345",
                    "descriptions": [{"lang": "en", "value": "Example advisory"}],
                    "references": [{"url": "https://example.com/advisory"}],
                    "published": "2025-01-01T00:00:00Z",
                }
            }]},
        ]
        with patch.object(public_research, "_request_json", side_effect=responses) as request, \
             patch.object(public_research.time, "sleep"), \
             patch("hunter350.research_knowledge.KnowledgeStore"):
            result = public_research.search_public_research(["SSRF"], github_token="test-token")
        self.assertEqual(result["status"], "COMPLETE")
        self.assertEqual(result["github_repositories"][0]["name"], "researcher/example-poc")
        self.assertEqual(result["github_code_references"][0]["path"], "poc.py")
        self.assertEqual(result["nvd_cves"][0]["id"], "CVE-2025-12345")
        self.assertEqual(request.call_count, 3)

    def test_search_deduplicates_queries_and_limits_to_three(self):
        with patch.object(public_research, "_request_json", side_effect=RuntimeError("offline")), \
             patch.object(public_research.time, "sleep"), \
             patch("hunter350.research_knowledge.KnowledgeStore"):
            result = public_research.search_public_research(["SSRF", "ssrf", "XSS", "IDOR", "SQLi"])
        self.assertEqual(result["queried_terms"], ["SSRF", "XSS", "IDOR"])
        self.assertEqual(result["status"], "NO_RESULTS")
        self.assertEqual(len(result["source_errors"]), 9)

    def test_request_json_uses_safe_pinned_opener(self):
        class FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _size):
                return b'{"ok": true}'

        class FakeOpener:
            def __init__(self):
                self.request = None

            def open(self, request, timeout):
                self.request = request
                return FakeResponse()

        opener = FakeOpener()
        url = "https://api.github.com/search/repositories?q=SSRF"
        with patch.object(public_research, "safe_https_opener", return_value=opener) as make_opener:
            result = public_research._request_json(url, token="test-token")
        self.assertEqual(result, {"ok": True})
        self.assertEqual(make_opener.call_args.args[0], url)
        self.assertIsInstance(make_opener.call_args.args[1], public_research._NoRedirect)
        self.assertEqual(opener.request.get_header("Authorization"), "Bearer test-token")

    def test_rejects_non_allowlisted_research_host(self):
        with self.assertRaises(ValueError):
            public_research._request_json("http://example.com/search")


if __name__ == "__main__":
    unittest.main()
