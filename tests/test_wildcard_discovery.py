"""Regression tests for passive, paginated wildcard scope discovery."""
import json
import os
import unittest
from email.message import Message
from urllib.error import HTTPError
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from hunter350.wildcard_discovery import discover_wildcard_hosts


class FakeResponse:
    def __init__(self, payload, status=200, headers=None):
        self.status = status
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value
        self.body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        return self.body[:size]


def _issuance(identifier, names):
    return {"id": identifier, "dns_names": names}


class WildcardDiscoveryTests(unittest.TestCase):
    def setUp(self):
        approval = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        approval.start()
        self.addCleanup(approval.stop)

    def test_extracts_only_concrete_descendants_and_paginates(self):
        payload = [
            _issuance("101", [
                "api.example.com", "deep.api.example.com", "*.example.com",
                "example.com", "evil-example.com", "other.test",
                "API.EXAMPLE.COM.",
            ]),
            _issuance("102", ["files.example.com", "bad_name.example.com"]),
        ]
        response = FakeResponse(payload)
        opener = Mock()
        opener.open.return_value = response
        with patch("hunter350.wildcard_discovery.safe_https_opener", return_value=opener):
            result = discover_wildcard_hosts("*.example.com")
        self.assertEqual(result["status"], "PAGE_FETCHED")
        self.assertFalse(result["page_complete"])
        self.assertEqual(result["after"], "102")
        self.assertEqual(result["hosts"], [
            "api.example.com", "deep.api.example.com", "files.example.com",
        ])

    def test_uses_opaque_after_cursor_for_next_page(self):
        response = FakeResponse([])
        opener = Mock()
        opener.open.return_value = response
        with patch("hunter350.wildcard_discovery.safe_https_opener", return_value=opener):
            result = discover_wildcard_hosts(
                "*.example.com", {"after": "opaque-issuance-id"}
            )
        request = opener.open.call_args.args[0]
        query = parse_qs(urlsplit(request.full_url).query)
        self.assertEqual(query["after"], ["opaque-issuance-id"])
        self.assertEqual(result["status"], "INDEX_CAUGHT_UP")
        self.assertTrue(result["page_complete"])
        self.assertEqual(result["after"], "opaque-issuance-id")

    def test_supports_optional_bearer_api_key_without_persisting_it(self):
        opener = Mock()
        opener.open.return_value = FakeResponse([])
        with patch("hunter350.wildcard_discovery.safe_https_opener", return_value=opener) as safe_opener:
            result = discover_wildcard_hosts("*.example.com", api_key="test-secret")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer test-secret")
        self.assertEqual(type(safe_opener.call_args.args[1]).__name__, "_NoRedirect")
        self.assertNotIn("test-secret", json.dumps(result))

    def test_429_keeps_cursor_and_honors_retry_after(self):
        headers = Message()
        headers["Retry-After"] = "120"
        opener = Mock()
        opener.open.side_effect = HTTPError(
            "https://api.certspotter.com/", 429, "rate limited", headers, None
        )
        with patch("hunter350.wildcard_discovery.safe_https_opener", return_value=opener):
            result = discover_wildcard_hosts("*.example.com", {"after": "77"})
        self.assertEqual(result["status"], "RATE_LIMITED")
        self.assertEqual(result["after"], "77")
        self.assertEqual(result["retry_after_seconds"], 120)
        self.assertFalse(result["page_complete"])

    def test_invalid_json_does_not_advance_cursor_or_claim_completion(self):
        opener = Mock()
        opener.open.return_value = FakeResponse(b"not-json")
        with patch("hunter350.wildcard_discovery.safe_https_opener", return_value=opener):
            result = discover_wildcard_hosts("*.example.com", {"after": "88"})
        self.assertEqual(result["status"], "INVALID_JSON")
        self.assertEqual(result["after"], "88")
        self.assertFalse(result["page_complete"])

    def test_oversized_response_does_not_claim_complete_inventory(self):
        from hunter350 import wildcard_discovery
        opener = Mock()
        opener.open.return_value = FakeResponse(b"x" * (wildcard_discovery.MAX_RESPONSE_BYTES + 1))
        with patch("hunter350.wildcard_discovery.safe_https_opener", return_value=opener):
            result = discover_wildcard_hosts("*.example.com")
        self.assertEqual(result["status"], "RESPONSE_TOO_LARGE")
        self.assertFalse(result["page_complete"])

    def test_waits_until_saved_retry_deadline_without_network_request(self):
        from datetime import datetime, timedelta, timezone
        deadline = (datetime.now(timezone.utc) + timedelta(minutes=3)).isoformat()
        with patch("hunter350.wildcard_discovery.safe_https_opener") as opener:
            result = discover_wildcard_hosts(
                "*.example.com",
                {"after": "90", "page_complete": False, "retry_after_until": deadline},
            )
        opener.assert_not_called()
        self.assertEqual(result["status"], "WAITING_RETRY")
        self.assertEqual(result["after"], "90")
        self.assertFalse(result["page_complete"])

    def test_waiting_retry_returns_the_original_absolute_deadline(self):
        from datetime import datetime, timedelta, timezone
        deadline = (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()
        with patch("hunter350.wildcard_discovery.safe_https_opener") as opener:
            result = discover_wildcard_hosts(
                "*.example.com",
                {"after": "90", "page_complete": False, "retry_after_until": deadline},
            )
        opener.assert_not_called()
        self.assertEqual(result["retry_after_until"], deadline)
        self.assertGreater(result["retry_after_seconds"], 0)

    def test_rejects_invalid_wildcard_and_outside_names(self):
        with self.assertRaises(ValueError):
            discover_wildcard_hosts("example.com")
        with self.assertRaises(ValueError):
            discover_wildcard_hosts("*.example.com/path")


if __name__ == "__main__":
    unittest.main()
